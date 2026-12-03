//! Managed command execution (design §3.3 "명령 실행", "cwd", "취소"; request §6).
//!
//! - One exec channel per command, **no PTY**, stdin closed (EOF) right after `exec`, so
//!   interactive programs end instead of waiting for input.
//! - The string sent is one wrapper line, then the user's text byte for byte:
//!   `cd -- '<managed cwd>' || exit 97` `\n` `<text>`. Exit status 97 therefore may mean "the
//!   managed cwd is gone"; the session then marks its cwd stale (a user command can also exit
//!   97, so this is "maybe", and a refresh re-verifies).
//! - The managed cwd changes only through [`SshSession::change_dir`] (the folder UI and a plain
//!   `cd <path>`, see [`parse_managed_cd`]). It is reported only from `pwd -P` output of a
//!   probe this module runs itself, after a POSIX marker line; never from a prompt or from a
//!   user command's output. A `cd` inside a compound command (`cd /x && ls`) applies to that
//!   command only.
//! - Supported shells: POSIX-family login shells (bash, dash, zsh, ksh). The connect probe
//!   needs POSIX arithmetic expansion; other shells get [`RemoteError::ShellUnsupported`].
//! - Output: chunks of at most `chunk_bytes`, at most `max_output_bytes` per command. Past
//!   that, output is counted and discarded, a single [`ExecEvent::Truncated`] is emitted, and
//!   past `max_discard_bytes` the channel is closed (status `Unknown`).
//! - Cancel: `signal INT` on the channel, then close it after `cancel_grace`. The result is
//!   `Cancelled` only if the server reported an exit after the cancel request; otherwise
//!   `Unknown`. Either way remote processes may survive (servers may ignore the signal
//!   request; background, `nohup` or `setsid` children are never reached).
//!   `remote_may_survive` is set accordingly. An exit reported **before** the cancel request
//!   is the real result and is reported as such.
//! - Time limits ([`ExecLimits`]): opening the channel and sending the exec request are bounded
//!   by `ConnectOptions::channel_timeout`; a running command ends as `Unknown` with
//!   `remote_may_survive` after `idle_timeout` without any channel message (this also covers
//!   a server that never answers the exec request) or after `max_duration` in total. The
//!   busy flag and the channel slot are released when the command finishes or is dropped.
//! - Probes run within `ConnectOptions::probe_timeout`. Each probe prints a fresh random
//!   marker; only the text after the first marker line counts, and it must be exactly one
//!   clean absolute path on one line.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_rooms::query::{MAX_PATH_BYTES, check_path, normalize_path};
use bridge_rooms::wire::limits;
use russh::client::Msg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::chan::ChannelSlot;
use crate::error::RemoteError;
use crate::ssh::{BusyGuard, SshSession};
use crate::target::Purpose;

/// Exit status the wrapper uses when `cd` into the managed cwd fails.
pub const EXIT_CWD_MISSING: u32 = 97;
/// Largest command text accepted (same as `input.submit` text).
pub const MAX_COMMAND_BYTES: usize = limits::MAX_INPUT_TEXT_BYTES;
/// Probe output bound.
const PROBE_OUTPUT_BYTES: usize = 8 * 1024;

/// A fresh probe marker: the line the probe prints right before `pwd -P`, and the command
/// that prints it. The command needs POSIX `$((...))`, and the expected line exists only in
/// our output (the command text has `%s` where the line has `42`), so neither an echo of the
/// command nor a planted file or directory name can produce it.
fn probe_marker() -> Result<(String, String), RemoteError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| RemoteError::Internal)?;
    let nonce: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok((
        format!("agettalk-posix-42-{nonce}"),
        format!("printf 'agettalk-posix-%s-{nonce}\\n' \"$((6*7))\""),
    ))
}

/// `t + d`, saturating at about a year for absurd durations.
fn later(t: Instant, d: Duration) -> Instant {
    t.checked_add(d)
        .unwrap_or_else(|| t + Duration::from_secs(365 * 24 * 3600))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecLimits {
    pub chunk_bytes: usize,
    pub max_output_bytes: usize,
    pub max_discard_bytes: u64,
    pub cancel_grace: Duration,
    /// No channel message for this long: the command ends as `Unknown` (channel closed,
    /// `remote_may_survive`). Default 10 min (a quiet build step still fits).
    pub idle_timeout: Duration,
    /// Total run time, output or not: the command ends as `Unknown` (channel closed,
    /// `remote_may_survive`). Default 60 min.
    pub max_duration: Duration,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            chunk_bytes: limits::MAX_OUTPUT_CHUNK_BYTES,
            max_output_bytes: limits::MAX_OUTPUT_PER_COMMAND_BYTES,
            max_discard_bytes: 16 * 1024 * 1024,
            cancel_grace: Duration::from_secs(3),
            idle_timeout: Duration::from_secs(10 * 60),
            max_duration: Duration::from_secs(60 * 60),
        }
    }
}

/// Managed working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CwdState {
    /// Never verified (or verification failed with nothing earlier to show).
    Unknown,
    /// From `pwd -P` of our own probe.
    Verified(String),
    /// Last verified path, but a later check failed or exit 97 was seen: "이전 정보".
    Stale(String),
}

impl CwdState {
    pub fn path(&self) -> Option<&str> {
        match self {
            CwdState::Unknown => None,
            CwdState::Verified(p) | CwdState::Stale(p) => Some(p),
        }
    }
    pub fn is_verified(&self) -> bool {
        matches!(self, CwdState::Verified(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellState {
    Unchecked,
    Posix,
    Unsupported,
}

/// Target of a managed `cd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdTarget {
    Home,
    Path(String),
}

/// Recognise a plain `cd` that moves the managed cwd: exactly `cd` or `cd <one token>`, one
/// space, token made of `A-Z a-z 0-9 . _ / , : = + @ % -` and not starting with `-`. Anything
/// else (`cd`, then `&&`, `;`, quotes, `~`, `$VAR`, `cd -`) is an ordinary command whose `cd`
/// lasts for that command only.
pub fn parse_managed_cd(command: &str) -> Option<CdTarget> {
    if command == "cd" {
        return Some(CdTarget::Home);
    }
    let arg = command.strip_prefix("cd ")?;
    let ok = !arg.is_empty()
        && !arg.starts_with('-')
        && arg.len() <= MAX_PATH_BYTES
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/,:=+@%-".contains(&b));
    ok.then(|| CdTarget::Path(arg.to_owned()))
}

/// POSIX single-quote: `'` + text with every `'` as `'\''` + `'`.
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The exact string sent for a user command (shown in the approval preview).
pub fn wrap_command(cwd: &str, command: &str) -> String {
    format!(
        "cd -- {} || exit {EXIT_CWD_MISSING}\n{command}",
        shell_quote(cwd)
    )
}

fn check_command(command: &str) -> Result<(), RemoteError> {
    if command.is_empty() || command.len() > MAX_COMMAND_BYTES || command.contains('\0') {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

/// Everything after the first line equal to `marker` must be exactly one line: an absolute,
/// clean (normalised) path. Anything printed before the marker (rc files, CDPATH echo) is
/// ignored. A path with a newline in it (a symlink target such as `"/x\n<marker>\n/etc"`)
/// spans several lines and is refused.
fn parse_probe(stdout: &[u8], marker: &str) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut rest = text;
    loop {
        let (line, tail) = rest.split_once('\n')?;
        rest = tail;
        if line == marker {
            break;
        }
    }
    let path = rest.strip_suffix('\n')?;
    let clean = path == "/" || normalize_path("/", path).is_ok_and(|n| n == path);
    if path.contains('\n') || !path.starts_with('/') || check_path(path).is_err() || !clean {
        return None;
    }
    Some(path.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStatus {
    /// Exit status reported by the server.
    Exited(u32),
    /// Killed by a signal (name only, e.g. `INT`, `KILL`).
    Signalled(String),
    /// Cancel was requested and the server then reported the end of the process.
    Cancelled,
    /// The server refused the exec request.
    Refused,
    /// No exit report: cancel grace elapsed, output overflow, or the connection ended.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub status: ExecStatus,
    /// Bytes delivered in `Output` events.
    pub output_bytes: u64,
    /// Bytes received after the output limit and discarded.
    pub dropped_bytes: u64,
    pub truncated: bool,
    /// Exit 97 from the wrapper: the managed cwd may be gone (now marked stale).
    pub cwd_missing: bool,
    /// Remote processes may still be running (cancel, overflow close, unknown end).
    pub remote_may_survive: bool,
}

/// `Debug` never shows output bytes (remote text), only their length.
#[derive(Clone, PartialEq, Eq)]
pub enum ExecEvent {
    /// Raw bytes (may split UTF-8 sequences). S5 sanitises before sending `output.chunk`.
    Output {
        stream: OutputStream,
        seq: u64,
        data: Vec<u8>,
    },
    /// Emitted once, when the output limit is first exceeded (`result.truncated`).
    Truncated {
        kept_bytes: u64,
    },
    Finished(ExecResult),
}

impl std::fmt::Debug for ExecEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecEvent::Output { stream, seq, data } => f
                .debug_struct("Output")
                .field("stream", stream)
                .field("seq", seq)
                .field("len", &data.len())
                .finish(),
            ExecEvent::Truncated { kept_bytes } => f
                .debug_struct("Truncated")
                .field("kept_bytes", kept_bytes)
                .finish(),
            ExecEvent::Finished(r) => f.debug_tuple("Finished").field(r).finish(),
        }
    }
}

/// Requests cancellation of a running command. Cloneable, usable from another task.
#[derive(Debug, Clone)]
pub struct CancelHandle(Arc<watch::Sender<bool>>);

impl CancelHandle {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
}

enum Wake {
    Msg(Option<ChannelMsg>),
    CancelRequested,
    GraceOver,
    /// `idle_timeout` or `max_duration` reached.
    LimitHit,
}

/// A command running on an exec channel. Drive it with [`RunningCommand::next_event`] until
/// it returns `None`. Dropping it closes the channel (remote processes may survive).
pub struct RunningCommand {
    read: ChannelReadHalf,
    write: Option<ChannelWriteHalf<Msg>>,
    limits: ExecLimits,
    seq: u64,
    kept: u64,
    dropped: u64,
    truncated: bool,
    exit: Option<ExecStatus>,
    /// The exit report arrived before any cancel request: it is the real result.
    exit_before_cancel: bool,
    refused: bool,
    queue: VecDeque<ExecEvent>,
    cancel_tx: Arc<watch::Sender<bool>>,
    cancel_rx: watch::Receiver<bool>,
    cancel_deadline: Option<Instant>,
    /// `started + max_duration`.
    end_deadline: Instant,
    last_activity: Instant,
    done: bool,
    wrapped: bool,
    cwd: Arc<Mutex<CwdState>>,
    /// Released by `finish` (or on drop).
    busy: Option<BusyGuard>,
    slot: Option<ChannelSlot>,
}

impl std::fmt::Debug for RunningCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningCommand")
            .field("kept", &self.kept)
            .field("dropped", &self.dropped)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

/// russh does not close a channel when its halves are dropped, so an abandoned command (WS
/// gone, task cancelled) closes it here. The remote process may still survive.
impl Drop for RunningCommand {
    fn drop(&mut self) {
        if let Some(w) = self.write.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = w.close().await;
            });
        }
    }
}

impl RunningCommand {
    pub fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(Arc::clone(&self.cancel_tx))
    }

    pub async fn next_event(&mut self) -> Option<ExecEvent> {
        loop {
            if let Some(ev) = self.queue.pop_front() {
                return Some(ev);
            }
            if self.done {
                return None;
            }
            let wake = {
                let deadline = self.cancel_deadline;
                let waiting_cancel = deadline.is_none();
                let limit = self
                    .end_deadline
                    .min(later(self.last_activity, self.limits.idle_timeout));
                tokio::select! {
                    m = self.read.wait() => Wake::Msg(m),
                    r = self.cancel_rx.changed(), if waiting_cancel => {
                        if r.is_ok() && *self.cancel_rx.borrow_and_update() {
                            Wake::CancelRequested
                        } else {
                            continue;
                        }
                    }
                    () = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)),
                        if deadline.is_some() => Wake::GraceOver,
                    () = tokio::time::sleep_until(limit) => Wake::LimitHit,
                }
            };
            match wake {
                Wake::Msg(m) => {
                    self.last_activity = Instant::now();
                    self.on_msg(m).await;
                }
                Wake::CancelRequested => {
                    if let Some(w) = &self.write {
                        let send = w.signal(Sig::INT);
                        let _ = tokio::time::timeout(self.limits.cancel_grace, send).await;
                    }
                    self.cancel_deadline = Some(Instant::now() + self.limits.cancel_grace);
                }
                Wake::GraceOver => {
                    if !self.exit_before_cancel {
                        self.exit = None;
                    }
                    self.finish().await;
                }
                Wake::LimitHit => {
                    self.exit = None;
                    self.finish().await;
                }
            }
        }
    }

    fn set_exit(&mut self, status: ExecStatus) {
        self.exit_before_cancel = self.cancel_deadline.is_none();
        self.exit = Some(status);
    }

    async fn on_msg(&mut self, m: Option<ChannelMsg>) {
        match m {
            None | Some(ChannelMsg::Close) => self.finish().await,
            Some(ChannelMsg::Data { data }) => self.push(OutputStream::Stdout, &data).await,
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                self.push(OutputStream::Stderr, &data).await;
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => self.discard(data.len() as u64).await,
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                self.set_exit(ExecStatus::Exited(exit_status));
            }
            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                let name = match signal_name {
                    Sig::Custom(s)
                        if s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                    {
                        s
                    }
                    Sig::Custom(_) => "OTHER".to_owned(),
                    other => format!("{other:?}"),
                };
                self.set_exit(ExecStatus::Signalled(name));
            }
            Some(ChannelMsg::Failure) => {
                self.refused = true;
                self.finish().await;
            }
            Some(_) => {}
        }
    }

    async fn push(&mut self, stream: OutputStream, data: &[u8]) {
        let room = (self.limits.max_output_bytes as u64).saturating_sub(self.kept);
        let take = usize::try_from(room.min(data.len() as u64)).unwrap_or(0);
        for piece in data[..take].chunks(self.limits.chunk_bytes.max(1)) {
            self.queue.push_back(ExecEvent::Output {
                stream,
                seq: self.seq,
                data: piece.to_vec(),
            });
            self.seq += 1;
        }
        self.kept += take as u64;
        let rest = (data.len() - take) as u64;
        if rest > 0 {
            self.discard(rest).await;
        }
    }

    async fn discard(&mut self, n: u64) {
        if !self.truncated {
            self.truncated = true;
            self.queue.push_back(ExecEvent::Truncated {
                kept_bytes: self.kept,
            });
        }
        self.dropped = self.dropped.saturating_add(n);
        if self.dropped > self.limits.max_discard_bytes && !self.done {
            self.exit = None;
            self.finish().await;
        }
    }

    async fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(w) = self.write.take() {
            // Not awaited here: a stalled connection must not keep the command (and busy).
            tokio::spawn(async move {
                let _ = w.close().await;
            });
        }
        // The command is over for this session: free it for the next one.
        self.busy = None;
        self.slot = None;
        let cancel_requested = self.cancel_deadline.is_some();
        // An exit reported before the cancel request is the real result.
        let cancel_effective = cancel_requested && !self.exit_before_cancel;
        let status = if self.refused {
            ExecStatus::Refused
        } else {
            match self.exit.take() {
                Some(_) if cancel_effective => ExecStatus::Cancelled,
                Some(s) => s,
                None => ExecStatus::Unknown,
            }
        };
        let cwd_missing = self.wrapped && status == ExecStatus::Exited(EXIT_CWD_MISSING);
        if cwd_missing
            && let Ok(mut g) = self.cwd.lock()
            && let CwdState::Verified(p) = &*g
        {
            *g = CwdState::Stale(p.clone());
        }
        let remote_may_survive =
            cancel_effective || matches!(status, ExecStatus::Unknown | ExecStatus::Cancelled);
        self.queue.push_back(ExecEvent::Finished(ExecResult {
            status,
            output_bytes: self.kept,
            dropped_bytes: self.dropped,
            truncated: self.truncated,
            cwd_missing,
            remote_may_survive,
        }));
    }

    /// Run to the end, collecting stdout (bounded) for probes.
    async fn collect_stdout(mut self) -> (ExecResult, Vec<u8>) {
        let mut out = Vec::new();
        let mut result = None;
        while let Some(ev) = self.next_event().await {
            match ev {
                ExecEvent::Output {
                    stream: OutputStream::Stdout,
                    data,
                    ..
                } => out.extend_from_slice(&data),
                ExecEvent::Finished(r) => result = Some(r),
                _ => {}
            }
        }
        let result = result.unwrap_or(ExecResult {
            status: ExecStatus::Unknown,
            output_bytes: 0,
            dropped_bytes: 0,
            truncated: false,
            cwd_missing: false,
            remote_may_survive: true,
        });
        (result, out)
    }
}

impl SshSession {
    /// Managed cwd as last known.
    pub fn cwd(&self) -> CwdState {
        self.cwd
            .lock()
            .map(|g| g.clone())
            .unwrap_or(CwdState::Unknown)
    }

    fn set_cwd(&self, state: CwdState) {
        if let Ok(mut g) = self.cwd.lock() {
            *g = state;
        }
    }

    fn require_shell_purpose(&self) -> Result<(), RemoteError> {
        match self.target.purpose() {
            Purpose::Shell { .. } => Ok(()),
            Purpose::DbTunnel { .. } => Err(RemoteError::ProfileMismatch),
        }
    }

    async fn start(
        &self,
        script: String,
        limits: ExecLimits,
        wrapped: bool,
        busy: BusyGuard,
    ) -> Result<RunningCommand, RemoteError> {
        let (channel, slot) = self.open_session_channel().await?;
        let (read, write) = channel.split();
        let (tx, rx) = watch::channel(false);
        let now = Instant::now();
        // Built first, so that any failure below drops it: channel closed, busy and slot freed.
        let rc = RunningCommand {
            read,
            write: Some(write),
            limits,
            seq: 0,
            kept: 0,
            dropped: 0,
            truncated: false,
            exit: None,
            exit_before_cancel: false,
            refused: false,
            queue: VecDeque::new(),
            cancel_tx: Arc::new(tx),
            cancel_rx: rx,
            cancel_deadline: None,
            end_deadline: later(now, limits.max_duration),
            last_activity: now,
            done: false,
            wrapped,
            cwd: Arc::clone(&self.cwd),
            busy: Some(busy),
            slot: Some(slot),
        };
        let send = async {
            let w = rc.write.as_ref().ok_or(RemoteError::Internal)?;
            w.exec(true, script.into_bytes())
                .await
                .map_err(|e| crate::error::from_russh(&e))?;
            w.eof().await.map_err(|e| crate::error::from_russh(&e))
        };
        tokio::time::timeout(self.opts.channel_timeout, send)
            .await
            .map_err(|_| RemoteError::Unreachable)??;
        Ok(rc)
    }

    /// `Verified(p)` becomes `Stale(p)`: a check could not finish.
    fn mark_cwd_stale(&self) {
        if let Ok(mut g) = self.cwd.lock()
            && let CwdState::Verified(p) = &*g
        {
            *g = CwdState::Stale(p.clone());
        }
    }

    /// Run `<cd> && <marker> && pwd -P` within `probe_timeout`. `Ok(None)`: the probe ran but
    /// did not produce a verified path. A probe that does not finish in time (or cannot start)
    /// is an error; its channel is closed, busy is released and the cwd becomes stale.
    async fn probe(&self, cd: &str) -> Result<Option<String>, RemoteError> {
        let busy = self.acquire()?;
        let (marker, marker_cmd) = probe_marker()?;
        let script = format!("{cd} && {marker_cmd} && pwd -P");
        let limits = ExecLimits {
            max_output_bytes: PROBE_OUTPUT_BYTES,
            max_discard_bytes: PROBE_OUTPUT_BYTES as u64,
            ..ExecLimits::default()
        };
        let run = async {
            let cmd = self.start(script, limits, false, busy).await?;
            Ok::<_, RemoteError>(cmd.collect_stdout().await)
        };
        let (result, stdout) = match tokio::time::timeout(self.opts.probe_timeout, run).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.mark_cwd_stale();
                return Err(e);
            }
            Err(_) => {
                self.mark_cwd_stale();
                return Err(RemoteError::Unreachable);
            }
        };
        if result.status != ExecStatus::Exited(0) || result.truncated {
            return Ok(None);
        }
        Ok(parse_probe(&stdout, &marker))
    }

    /// Check the login shell (POSIX probe) and set the managed cwd to the verified home
    /// directory. Call once after authentication; direct commands need it.
    pub async fn init_shell(&mut self) -> Result<String, RemoteError> {
        self.require_shell_purpose()?;
        match self.probe("cd").await? {
            Some(path) => {
                self.shell = ShellState::Posix;
                self.set_cwd(CwdState::Verified(path.clone()));
                Ok(path)
            }
            None => {
                self.shell = ShellState::Unsupported;
                self.set_cwd(CwdState::Unknown);
                Err(RemoteError::ShellUnsupported)
            }
        }
    }

    fn require_posix(&self) -> Result<(), RemoteError> {
        self.require_shell_purpose()?;
        match self.shell {
            ShellState::Posix => Ok(()),
            ShellState::Unsupported => Err(RemoteError::ShellUnsupported),
            ShellState::Unchecked => Err(RemoteError::CwdUnknown),
        }
    }

    /// Move the managed cwd. Relative paths are taken from the current managed cwd. The new
    /// cwd is `pwd -P` after the move (symlinks resolved). On failure the cwd is unchanged and
    /// [`RemoteError::CdFailed`] is returned; a probe that times out marks it stale instead.
    pub async fn change_dir(&mut self, target: &CdTarget) -> Result<String, RemoteError> {
        self.require_posix()?;
        let cd = match target {
            CdTarget::Home => "cd".to_owned(),
            CdTarget::Path(p) => {
                check_path(p).map_err(|_| RemoteError::Invalid)?;
                let abs = if p.starts_with('/') {
                    normalize_path("/", p)
                } else {
                    let base = self
                        .cwd()
                        .path()
                        .map(str::to_owned)
                        .ok_or(RemoteError::CwdUnknown)?;
                    normalize_path(&base, p)
                }
                .map_err(|_| RemoteError::Invalid)?;
                format!("cd -- {}", shell_quote(&abs))
            }
        };
        match self.probe(&cd).await? {
            Some(path) => {
                self.set_cwd(CwdState::Verified(path.clone()));
                Ok(path)
            }
            None => Err(RemoteError::CdFailed),
        }
    }

    /// Re-verify the managed cwd (`새로고침`). On failure it becomes `Stale`.
    pub async fn refresh_cwd(&mut self) -> Result<String, RemoteError> {
        self.require_posix()?;
        let Some(cur) = self.cwd().path().map(str::to_owned) else {
            return Err(RemoteError::CwdUnknown);
        };
        let cd = format!("cd -- {}", shell_quote(&cur));
        match self.probe(&cd).await {
            Ok(Some(path)) => {
                self.set_cwd(CwdState::Verified(path.clone()));
                Ok(path)
            }
            Ok(None) => {
                self.set_cwd(CwdState::Stale(cur));
                Err(RemoteError::CwdUnknown)
            }
            Err(e) => Err(e),
        }
    }

    /// Run one user command in the verified managed cwd. Refused while another command or
    /// probe runs on this session (`room.busy`). The command text is never logged.
    pub async fn exec(
        &self,
        command: &str,
        limits: ExecLimits,
    ) -> Result<RunningCommand, RemoteError> {
        self.require_posix()?;
        check_command(command)?;
        let CwdState::Verified(cwd) = self.cwd() else {
            return Err(RemoteError::CwdUnknown);
        };
        let busy = self.acquire()?;
        self.start(wrap_command(&cwd, command), limits, true, busy)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_cd_parsing() {
        assert_eq!(parse_managed_cd("cd"), Some(CdTarget::Home));
        assert_eq!(
            parse_managed_cd("cd /var/log"),
            Some(CdTarget::Path("/var/log".into()))
        );
        assert_eq!(
            parse_managed_cd("cd ../x"),
            Some(CdTarget::Path("../x".into()))
        );
        for not in [
            "cd /x && ls",
            "cd  /x",
            "cd -",
            "cd ~",
            "cd $HOME",
            "cd '/x'",
            "cd /x;rm",
            "cd /a /b",
            "cdx",
            " cd /x",
        ] {
            assert_eq!(parse_managed_cd(not), None, "{not}");
        }
    }

    #[test]
    fn wrapper_and_quoting() {
        assert_eq!(shell_quote("/a'b"), "'/a'\\''b'");
        assert_eq!(
            wrap_command("/home/it's", "ls -al"),
            "cd -- '/home/it'\\''s' || exit 97\nls -al"
        );
    }

    #[test]
    fn probe_parsing_needs_marker_and_clean_path() {
        let m = "agettalk-posix-42-n1";
        let p = |s: &[u8]| parse_probe(s, m);
        assert_eq!(
            p(b"motd\nagettalk-posix-42-n1\n/home/t\n"),
            Some("/home/t".into())
        );
        assert_eq!(p(b"agettalk-posix-42-n1\n/\n"), Some("/".into()));
        assert_eq!(p(b"/home/t\n"), None);
        assert_eq!(p(b"agettalk-posix-%s-n1\n/home/t\n"), None);
        assert_eq!(p(b"agettalk-posix-42\n/home/t\n"), None, "other marker");
        assert_eq!(p(b"agettalk-posix-42-n1\nhome\n"), None);
        assert_eq!(p(b"agettalk-posix-42-n1\n/home/t"), None);
        assert_eq!(p(b"agettalk-posix-42-n1\n/a\x1b[0m\n"), None);
        assert_eq!(p(b"agettalk-posix-42-n1\n/a/../etc\n"), None, "not clean");
        // Only the text after the first marker counts, and it must be one line.
        assert_eq!(
            p(b"agettalk-posix-42-n1\n/x\nagettalk-posix-42-n1\n/etc\n"),
            None
        );
        assert_eq!(p(b"agettalk-posix-42-n1\n"), None);
        let (a, cmd_a) = probe_marker().unwrap();
        let (b, _) = probe_marker().unwrap();
        assert_ne!(a, b, "fresh marker per probe");
        assert!(
            !cmd_a.contains(&a),
            "the command text never contains the marker line"
        );
    }
}
