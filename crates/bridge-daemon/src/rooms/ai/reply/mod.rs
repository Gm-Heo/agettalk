//! Reply sources (design `ai-cli-rooms.md` §6.1a, PROTOCOL §11.2 "응답 출처"): what a room's CLI
//! shows in its conversation, read from the session log the CLI writes, instead of the screen.
//!
//! The screen of a full-screen CLI (Claude Code, Codex) is its whole UI: input box, footer,
//! spinner, tips, the echo of the prompt, borders. `bridge_pty::assemble` can only post that
//! screen. The CLIs also write each conversation to a JSON-lines log of their own; a
//! [`LogFormat`] per adapter kind says where those logs are and what one line says, and
//! [`ReplySource`] (one interface for all) finds this room's log and tails it. What comes out:
//! the assistant's text (API errors and limit messages included: the CLI logs them as assistant
//! text) and what the CLI shows besides it ([`Line::shown`]: the output of the owner's own
//! commands, the CLI's notices). Never the user's own message, tool calls or results, or
//! thinking.
//!
//! # Which file (the binding rules, all of them)
//! Every lane of a group room runs in the room's one folder and gets the same text, so the
//! folder and the text alone do not say whose a log is. A file is this room's only if:
//! 1. it is in a folder fixed by the start, from the approved profile's environment and the
//!    room's own working folder ([`ReplyPlan::of`]): Claude Code `<config>/projects/<slug of the
//!    cwd>`, Codex `<CODEX_HOME>/sessions/YYYY/MM/DD`. Nothing the CLI prints or writes is ever
//!    used as a path;
//! 2. its name has the CLI's own form, it is a regular file (no link), and it was **created
//!    after the process started** (with [`CREATED_SLACK`] for coarse file times);
//! 3. every line that names a working folder names this room's (else the file is dropped, at
//!    any time);
//! 4. no source of the Bridge ever tied it before ([`taken`]: never freed, so an ended room's
//!    conversation is never replayed as another's); and
//! 5. it is this session's:
//!    * **Claude Code, first file** ([`LogFormat::exact_name`]): the Bridge gave the process
//!      its session id (`--session-id`, [`session_args`]) and only `<that id>.jsonl` is looked
//!      for (on every poll: one path, no listing). No text is guessed; all of the file is this
//!      session's. A start that resumes (`--resume`, `--continue`, ... in the profile's
//!      arguments) gets no id and no source (the screen).
//!    * **By text** (Codex, which has no option that fixes its session id or file, codex-cli
//!      0.175 `--help`; and every kind's **next** file, below): the file was created no earlier
//!      than the write it is looked for by ([`CREATED_SLACK`] before it), and it holds a user
//!      message containing the start of a text this room wrote ([`MATCH_CHARS`]) that **no other
//!      source of the same folder and kind still looking for a file** wrote too (such a line
//!      ties nothing). When two files tie in the same poll, neither is tied and the source
//!      gives up (the screen): safer than a guess. Only lines from the one that tied the file
//!      on are read.
//!
//! # A new file of the same process (`/clear`, `/new`, `/resume` in the CLI)
//! The CLI starts another session file itself. A tied source keeps the texts written since the
//! tie that its log has not shown as a user message yet; when the oldest is [`SWITCH_AFTER`] old,
//! it looks for a new file by text (rule 5, from that write on) next to the one it follows. One
//! that ties takes over: the old one is retired (it stays taken). Two at once: the source gives
//! up (the screen).
//!
//! # The screen while there is a source ([`ReplySource::screen`])
//! Screen blocks are never thrown away unless a tied log gives the same: before the first write
//! they pass; while a write waits to be seen in a log (to tie one, or in the tied one) they are
//! held, at most [`BIND_WAIT`]; then they pass. While the tied log has shown every write, they
//! are dropped (the log has the conversation).
//!
//! # Limits
//! Every file is opened read-only and again on each poll (a file replaced or shrunk, or one that
//! is no longer a regular file, is dropped). A line over [`MAX_LINE_BYTES`] is skipped, at most
//! [`READ_PER_POLL`] are read from a file per poll, a file over [`MAX_FILE_BYTES`] or one not
//! tied within [`PROBE_BYTES`] is dropped, at most [`MAX_FILES`] files are followed and
//! [`MAX_DIR_ENTRIES`] names looked at per folder and scan.
//!
//! # What comes out
//! [`Reply::Text`]: the text of one assistant message or one thing shown, through
//! `bridge_pty::converter::sanitize_text` (no controls, no bidi or invisible characters). It is
//! data only: never input for the child, never a path, never an event. After a `secret` message
//! the replies read are [`Reply::Masked`] (no text) until a tied log shows the next text that is
//! not secret as a user message (a reply to the secret may be logged after that text was handed
//! over): the assistant may quote what it was given, and the secret is never kept to look for.

pub mod claude;
pub mod codex;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use bridge_rooms::talk::AdapterKind;

/// Files are looked for this often (while there is something to tie them to).
pub const SCAN_EVERY: Duration = Duration::from_millis(500);
/// Followed files are read this often while the room is busy ([`ACTIVE_FOR`] after a write or a
/// reply) ...
pub const POLL_ACTIVE: Duration = Duration::from_millis(250);
/// ... and this often otherwise.
pub const POLL_IDLE: Duration = Duration::from_secs(2);
pub const ACTIVE_FOR: Duration = Duration::from_secs(120);
/// A file may be this much older than the process, or (tied by text) than the room's first
/// write (file times of some file systems are coarse).
pub const CREATED_SLACK: Duration = Duration::from_secs(2);
/// A longer line is skipped (Claude Code writes request blobs of 100 KiB and more).
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// At most this much is read from one file per poll.
pub const READ_PER_POLL: usize = 1024 * 1024;
/// A file larger than this is no longer followed.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// A file not tied to the room within this many bytes is dropped.
pub const PROBE_BYTES: u64 = 4 * 1024 * 1024;
/// Files followed (tied or being looked at) at once.
pub const MAX_FILES: usize = 8;
/// Names looked at per folder and scan.
pub const MAX_DIR_ENTRIES: usize = 4096;
/// Paths remembered as looked at already (then nothing new is looked at).
pub const MAX_SEEN: usize = 4096;
/// Texts written that a user message may match.
pub const MAX_WRITTEN: usize = 16;
/// The start of a written text (characters, spaces folded) a user message must contain.
pub const MATCH_CHARS: usize = 64;
/// The screen's blocks wait this long after the first text was written for a file to be tied;
/// then they flow as before (the actor's fallback).
pub const BIND_WAIT: Duration = Duration::from_secs(20);

/// A written text not yet seen in the tied log, past this, makes the source look for the CLI's
/// next session file (`/clear` and the like).
pub const SWITCH_AFTER: Duration = Duration::from_secs(3);

/// What one log line says, as far as a reply source cares.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Line {
    /// The working folder the line names, if any.
    pub cwd: Option<String>,
    /// The text of a user message (to tie the file).
    pub user: Option<String>,
    /// The text of an assistant message (a reply).
    pub assistant: Option<String>,
    /// Something else the CLI shows in its conversation, ready to post (the output of the
    /// owner's own commands as a code block, a notice of the CLI).
    pub shown: Option<String>,
}

/// One CLI's session log: the common interface of the reply sources.
pub trait LogFormat: Send {
    /// The folders its logs of this room can be in now (fixed by the start; `now` for logs kept
    /// by date).
    fn dirs(&self, now: SystemTime) -> Vec<PathBuf>;
    /// A log's file name (any session of the CLI's).
    fn name_ok(&self, name: &str) -> bool;
    /// One line (without its newline). Anything it does not know is [`Line::default`].
    fn parse(&self, line: &[u8]) -> Line;
    /// The name of this session's first file, when the Bridge chose it: that file is tied as
    /// soon as it is found, without a text to match.
    fn exact_name(&self) -> Option<&str> {
        None
    }
    /// The CLI (sources of one folder and kind see each other's texts).
    fn kind(&self) -> &'static str {
        ""
    }
}

/// Where the screen's blocks go now ([`ReplySource::screen`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenGate {
    /// As before (no log, or none in time).
    Pass,
    /// Kept until the instant given (a write waits to be seen in a log); then they pass.
    Hold(Instant),
    /// Not posted: the tied log has the conversation.
    Drop,
}

/// The option that gives Claude Code its session id (`claude --help`: "Use a specific session
/// ID for the conversation (must be a valid UUID)").
pub const SESSION_ID_FLAG: &str = "--session-id";

/// Options of Claude Code that pick or name the session themselves: with one of them in the
/// profile's arguments no session id is added (and the room has no reply source).
const SESSION_FLAGS: [&str; 8] = [
    "--resume",
    "-r",
    "--continue",
    "-c",
    "--session-id",
    "--fork-session",
    "--from-pr",
    "--teleport",
];

/// The session id the Bridge gives a start of an `adapterKind` `claude` agent, and the argument
/// that carries it (`--session-id=<uuid>`, one element as `--mcp-config=` is), or `None`:
/// another kind, or `args` (the profile's, as they will run) resume or name a session already
/// ([`SESSION_FLAGS`], also as `--flag=value` or inside a short cluster like `-cp`).
///
/// The id is a fresh random UUID: nothing in it comes from the phone, the profile or output.
/// It is placed like the per-lane MCP arguments (`mcp_cred::with_lane_mcp_args`) and, like
/// them, follows the agent's `adapterKind` (outside the digest): a wrong kind only gives
/// another CLI an option it refuses, and it never changes the profile's own arguments.
pub fn session_args(kind: AdapterKind, args: &[String]) -> Option<(String, Vec<String>)> {
    if kind != AdapterKind::Claude {
        return None;
    }
    let picks = |a: &str| {
        let name = a.split_once('=').map_or(a, |(n, _)| n);
        if SESSION_FLAGS.contains(&name) {
            return true;
        }
        // `-cp`: short options together.
        a.strip_prefix('-').is_some_and(|rest| {
            !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_alphabetic())
                && rest.contains(['c', 'r'])
        })
    };
    if args.iter().any(|a| picks(a)) {
        return None;
    }
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let arg = format!("{SESSION_ID_FLAG}={id}");
    Some((id, vec![arg]))
}

/// What a start decides for its reply source: from the profile's adapter kind, the room's
/// working folder and the child's environment (the approved profile's, never from output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyPlan {
    pub kind: AdapterKind,
    /// The working folder as the child gets it (`chat_root::cli_path`).
    pub cwd: String,
    /// The CLI's own folder: Claude Code's config folder, `CODEX_HOME`.
    pub config: PathBuf,
    /// The session id the Bridge gave the process ([`session_args`]); Claude Code has a source
    /// only with one.
    pub session: Option<String>,
}

impl ReplyPlan {
    /// The plan of a start, `None` when the kind has no log source (generic, gemini), a folder
    /// is not known, or Claude Code got no session id (`session`, [`session_args`]). `cwd` is
    /// the canonical working folder; `env` the child's.
    pub fn of(
        kind: AdapterKind,
        cwd: &str,
        env: &[(OsString, OsString)],
        session: Option<&str>,
    ) -> Option<Self> {
        if kind == AdapterKind::Claude && session.is_none() {
            return None;
        }
        let cli = bridge_os::chat_root::cli_path(Path::new(cwd))?;
        let cli = cli.to_str()?.to_owned();
        let get = |name: &str| {
            env.iter()
                .rev()
                .find(|(k, _)| {
                    if cfg!(windows) {
                        k.to_string_lossy().eq_ignore_ascii_case(name)
                    } else {
                        k == name
                    }
                })
                .map(|(_, v)| PathBuf::from(v))
                .filter(|p| p.is_absolute())
        };
        let home = || get(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        let config = match kind {
            AdapterKind::Claude => get("CLAUDE_CONFIG_DIR").or_else(|| Some(home()?.join(".claude"))),
            AdapterKind::Codex => get("CODEX_HOME").or_else(|| Some(home()?.join(".codex"))),
            AdapterKind::Generic | AdapterKind::Gemini => None,
        }?;
        Some(Self {
            kind,
            cwd: cli,
            config,
            session: session.map(str::to_owned),
        })
    }

    fn format(&self) -> Option<Box<dyn LogFormat>> {
        match self.kind {
            AdapterKind::Claude => {
                claude::Claude::new(&self.config, &self.cwd, self.session.as_deref()?)
                    .map(|f| Box::new(f) as _)
            }
            AdapterKind::Codex => Some(Box::new(codex::Codex::new(&self.config))),
            AdapterKind::Generic | AdapterKind::Gemini => None,
        }
    }
}

/// What a poll found, in log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Text(String),
    /// A reply read after a secret message: not shown.
    Masked,
}

/// What the reply sources of the Bridge share (a leaf lock: nothing else is taken under it).
#[derive(Default)]
struct Registry {
    /// Every file a source ever tied. Never freed: a file is tied by one source in the Bridge's
    /// lifetime, so an ended room's conversation is never read again as another room's.
    taken: HashSet<PathBuf>,
    /// Sources looking for a file by text (not tied yet, switching, or given up): their folder
    /// and kind ([`ReplySource::key`]) and the starts of the texts they look for. A user message
    /// another of them wrote too ties nothing.
    pending: HashMap<u64, (String, Vec<String>)>,
}

fn registry() -> MutexGuard<'static, Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// A source of the Bridge tied this file (ever).
pub fn taken(p: &Path) -> bool {
    registry().taken.contains(p)
}

/// A working folder without a `\\?\` prefix and trailing separators; on Windows without ASCII
/// case.
fn norm_dir(s: &str) -> String {
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let s = s.trim_end_matches(['\\', '/']);
    if cfg!(windows) {
        s.replace('/', "\\").to_ascii_lowercase()
    } else {
        s.to_owned()
    }
}

/// Two working folders are the same ([`norm_dir`]).
pub fn same_dir(a: &str, b: &str) -> bool {
    let (a, b) = (norm_dir(a), norm_dir(b));
    !a.is_empty() && a == b
}

/// Spaces folded, ends trimmed.
fn fold(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A followed file.
struct Tracked {
    path: PathBuf,
    created: SystemTime,
    offset: u64,
    partial: Vec<u8>,
    /// The rest of a line over [`MAX_LINE_BYTES`] is being skipped.
    skipping: bool,
    /// Lines read and not handled yet (of a file that tied in this poll: from its tie line on).
    queue: VecDeque<Vec<u8>>,
    /// Ties to this room in this poll (not claimed yet).
    matched: bool,
    /// Tied to this room (and taken).
    bound: bool,
}

impl Tracked {
    /// The complete lines written since the last read. `Err`: the file is to be dropped.
    fn read_lines(&mut self) -> Result<Vec<Vec<u8>>, ()> {
        let meta = std::fs::symlink_metadata(&self.path).map_err(|_| ())?;
        if !meta.is_file()
            || meta.created().ok() != Some(self.created)
            || meta.len() < self.offset
            || meta.len() > MAX_FILE_BYTES
        {
            return Err(());
        }
        if meta.len() == self.offset {
            return Ok(Vec::new());
        }
        let mut f = std::fs::File::open(&self.path).map_err(|_| ())?;
        f.seek(SeekFrom::Start(self.offset)).map_err(|_| ())?;
        let mut buf = Vec::new();
        f.take(READ_PER_POLL as u64)
            .read_to_end(&mut buf)
            .map_err(|_| ())?;
        self.offset += buf.len() as u64;
        let mut lines = Vec::new();
        let mut parts = buf.split(|b| *b == b'\n').peekable();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            if last {
                // No newline yet: the line goes on in the next read.
                if !self.skipping {
                    self.partial.extend_from_slice(part);
                    if self.partial.len() > MAX_LINE_BYTES {
                        self.partial = Vec::new();
                        self.skipping = true;
                    }
                }
                break;
            }
            if std::mem::take(&mut self.skipping) {
                continue;
            }
            let mut line = std::mem::take(&mut self.partial);
            line.extend_from_slice(part);
            if line.len() <= MAX_LINE_BYTES {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                lines.push(line);
            }
        }
        Ok(lines)
    }
}

/// One room's reply source (one generation). See the module docs.
pub struct ReplySource {
    /// Its key in [`Registry::pending`].
    id: u64,
    format: Box<dyn LogFormat>,
    cwd: String,
    start: SystemTime,
    /// The first text (or secret) handed over: wall clock (as file times are) and real time.
    first_write: Option<(SystemTime, Instant)>,
    files: Vec<Tracked>,
    seen: HashSet<PathBuf>,
    /// The starts of texts written (spaces folded, [`MATCH_CHARS`]).
    written: VecDeque<String>,
    /// Texts written since the tie that the tied log has not shown as a user message yet, with
    /// when they were handed over (wall clock, real time), oldest first.
    unseen: VecDeque<(String, SystemTime, Instant)>,
    /// A file was tied (it may have been dropped since).
    tied: bool,
    /// Two files tied at once: nothing is looked for or tied any more (the screen).
    gave_up: bool,
    /// A secret was written, and no later text was seen in a tied log as a user message.
    secret: bool,
    /// The start of the first text written after the secret: when a tied log shows it as a user
    /// message, the replies after it are shown again.
    unmask: Option<String>,
    next_scan: Instant,
    next_poll: Instant,
    active_until: Option<Instant>,
}

impl ReplySource {
    /// `start`: right before the spawn (wall clock, as file times are). `None` when the plan's
    /// kind has no log.
    pub fn new(plan: &ReplyPlan, start: SystemTime, now: Instant) -> Option<Self> {
        Some(Self::with_format(plan.format()?, &plan.cwd, start, now))
    }

    pub fn with_format(
        format: Box<dyn LogFormat>,
        cwd: &str,
        start: SystemTime,
        now: Instant,
    ) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            format,
            cwd: cwd.to_owned(),
            start,
            first_write: None,
            files: Vec::new(),
            seen: HashSet::new(),
            written: VecDeque::new(),
            unseen: VecDeque::new(),
            tied: false,
            gave_up: false,
            secret: false,
            unmask: None,
            next_scan: now,
            next_poll: now,
            active_until: None,
        }
    }

    /// Its folder and kind in [`Registry::pending`].
    fn key(&self) -> String {
        format!("{}|{}", norm_dir(&self.cwd), self.format.kind())
    }

    /// A text (not secret) was handed to the child.
    pub fn wrote(&mut self, text: &str, now: Instant) {
        self.wrote_at(text, now, SystemTime::now());
    }

    /// [`Self::wrote`] at wall clock `wall`.
    fn wrote_at(&mut self, text: &str, now: Instant, wall: SystemTime) {
        self.first_write.get_or_insert((wall, now));
        let start: String = fold(text).chars().take(MATCH_CHARS).collect();
        if !start.is_empty() {
            if self.written.len() >= MAX_WRITTEN {
                self.written.pop_front();
            }
            self.written.push_back(start.clone());
            if self.tied {
                if self.unseen.len() >= MAX_WRITTEN {
                    self.unseen.pop_front();
                }
                self.unseen.push_back((start.clone(), wall, now));
            }
            // Masked until a tied log shows this text: replies to the secret may still come
            // (written to the log after this text was handed over, or before a poll saw them).
            if self.secret && self.unmask.is_none() {
                self.unmask = Some(start);
            }
        }
        self.sync_pending(now);
        self.busy(now);
    }

    /// A secret text was handed to the child: replies are [`Reply::Masked`] until a tied log
    /// shows the next [`Self::wrote`] text as a user message.
    pub fn wrote_secret(&mut self, now: Instant) {
        self.first_write.get_or_insert_with(|| (SystemTime::now(), now));
        self.secret = true;
        self.unmask = None;
        self.busy(now);
    }

    fn busy(&mut self, now: Instant) {
        self.active_until = Some(now + ACTIVE_FOR);
        self.next_poll = self.next_poll.min(now);
        self.next_scan = self.next_scan.min(now);
    }

    /// A file is tied to the room: its replies come from the log.
    pub fn bound(&self) -> bool {
        self.files.iter().any(|f| f.bound)
    }

    /// Nothing written yet, and the source has not fallen back to the screen: the screen's
    /// blocks pass ([`Self::screen`]) but are not streamed (no deltas) — a block the first write
    /// closes is held with it, and its deltas would leave a bubble that never ends.
    pub fn before_first_write(&self) -> bool {
        !self.gave_up && !self.tied && self.first_write.is_none()
    }

    /// Where the screen's blocks go now (real time; see the module docs).
    pub fn screen(&self, now: Instant) -> ScreenGate {
        let until = |t: Instant| {
            let d = t + BIND_WAIT;
            if now < d {
                ScreenGate::Hold(d)
            } else {
                ScreenGate::Pass
            }
        };
        if self.gave_up {
            ScreenGate::Pass
        } else if self.bound() {
            self.unseen
                .front()
                .map_or(ScreenGate::Drop, |(_, _, t)| until(*t))
        } else if self.tied {
            // Its file was dropped: the screen again.
            ScreenGate::Pass
        } else {
            self.first_write
                .map_or(ScreenGate::Pass, |(_, t)| until(t))
        }
    }

    /// The texts a file is looked for by now, and the wall time it was created after (less the
    /// slack): before the first tie (by text), or a tied source whose oldest unseen text is
    /// [`SWITCH_AFTER`] old (the CLI's next file). `None`: no file is looked for by text.
    fn looking(&self, now: Instant) -> Option<(Vec<String>, SystemTime)> {
        if self.gave_up {
            return None;
        }
        if !self.tied {
            if self.format.exact_name().is_some() || self.written.is_empty() {
                return None;
            }
            let since = self.first_write.map_or(self.start, |(w, _)| self.start.max(w));
            return Some((self.written.iter().cloned().collect(), since));
        }
        let (_, wall, at) = self.unseen.front()?;
        (now.saturating_duration_since(*at) >= SWITCH_AFTER).then(|| {
            (
                self.unseen.iter().map(|(w, _, _)| w.clone()).collect(),
                self.start.max(*wall),
            )
        })
    }

    /// Its entry in [`Registry::pending`]: the texts its own next file may hold, from the moment
    /// they are handed over (not only once it looks: a lane that has not started looking yet
    /// must already keep another from taking its file). Untied (also given up, and a Claude
    /// Code source whose named file is not there yet): every text written; tied: those its log
    /// has not shown yet.
    fn sync_pending(&self, _now: Instant) {
        let texts: Vec<String> = if !self.tied || self.gave_up {
            self.written.iter().cloned().collect()
        } else {
            self.unseen.iter().map(|(w, _, _)| w.clone()).collect()
        };
        let mut reg = registry();
        if texts.is_empty() {
            reg.pending.remove(&self.id);
        } else {
            reg.pending.insert(self.id, (self.key(), texts));
        }
    }

    /// When [`Self::poll`] has something to do; `None` before anything was written (nothing
    /// can be tied yet) and with no file followed.
    pub fn next_poll(&self) -> Option<Instant> {
        (!self.written.is_empty() || !self.files.is_empty()).then_some(self.next_poll)
    }

    /// Read what is due (see [`Self::next_poll`]).
    pub fn poll(&mut self, now: Instant) -> Vec<Reply> {
        if self.next_poll().is_none_or(|t| now < t) {
            return Vec::new();
        }
        self.poll_now(now)
    }

    /// Read now (the process ended: what it wrote last).
    pub fn poll_now(&mut self, now: Instant) -> Vec<Reply> {
        let active = self.active_until.is_some_and(|t| now < t);
        self.next_poll = now + if active { POLL_ACTIVE } else { POLL_IDLE };
        self.sync_pending(now);
        let looking = self.looking(now);
        if !self.gave_up && !self.written.is_empty() {
            if !self.tied
                && let Some(name) = self.format.exact_name().map(str::to_owned)
            {
                // One path: looked for on every poll (no listing to throttle).
                self.find_exact(&name);
            } else if let Some((_, since)) = &looking
                && now >= self.next_scan
            {
                self.next_scan = now + SCAN_EVERY;
                self.scan(*since);
            }
        }
        if self.tied && looking.is_none() {
            // Not looking (any more): only the tied file is followed.
            self.files.retain(|f| f.bound);
        }
        let texts = looking.map(|(t, _)| t);
        let mut i = 0;
        while i < self.files.len() {
            if self.read_file(i, texts.as_deref()) {
                i += 1;
            } else {
                let f = self.files.remove(i);
                if f.bound {
                    tracing::warn!("an AI room's session log is no longer followed");
                }
            }
        }
        self.tie(now);
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.files.len() {
            if !self.files[i].bound || self.replies_of(i, &mut out) {
                i += 1;
            } else {
                self.files.remove(i);
                tracing::warn!("an AI room's session log is no longer followed");
            }
        }
        self.sync_pending(now);
        if !out.is_empty() {
            self.active_until = Some(now + ACTIVE_FOR);
        }
        out
    }

    /// The files that tied in this poll: exactly one is taken (a file it followed before is
    /// retired, and stays taken); two or more: none, and the source gives up (the screen).
    fn tie(&mut self, now: Instant) {
        let matched = self.files.iter().filter(|f| f.matched).count();
        if matched == 0 {
            return;
        }
        if matched > 1 {
            tracing::warn!(
                "two session logs could be an AI room's; its replies come from the screen"
            );
            self.files.clear();
            self.gave_up = true;
            self.sync_pending(now);
            return;
        }
        let i = self.files.iter().position(|f| f.matched).unwrap_or(0);
        if !registry().taken.insert(self.files[i].path.clone()) {
            // Tied by another source just now.
            self.files.remove(i);
            return;
        }
        if self.tied {
            tracing::info!("an AI room follows its CLI's new session log");
        } else {
            tracing::info!("an AI room's replies come from its session log now");
        }
        // The file followed before (if any) is retired; the others are no longer looked at.
        self.files.retain(|f| f.matched);
        let f = &mut self.files[0];
        f.matched = false;
        f.bound = true;
        self.tied = true;
        self.sync_pending(now);
    }

    /// This session's first file, by the name the Bridge chose ([`LogFormat::exact_name`]).
    fn find_exact(&mut self, name: &str) {
        for dir in self.format.dirs(SystemTime::now()) {
            let path = dir.join(name);
            if self.seen.contains(&path) || self.files.len() >= MAX_FILES {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                // Not there yet: looked for again on the next poll.
                continue;
            };
            self.seen.insert(path.clone());
            if taken(&path) {
                continue;
            }
            self.track(path, &meta, self.start);
        }
    }

    /// Follow `path` if it is a regular file of the right size created after `since` (less the
    /// slack).
    fn track(&mut self, path: PathBuf, meta: &std::fs::Metadata, since: SystemTime) {
        let Ok(created) = meta.created() else {
            return;
        };
        if !meta.is_file() || created + CREATED_SLACK < since || meta.len() > MAX_FILE_BYTES {
            return;
        }
        self.files.push(Tracked {
            path,
            created,
            offset: 0,
            partial: Vec::new(),
            skipping: false,
            queue: VecDeque::new(),
            matched: false,
            bound: false,
        });
    }

    /// Look for new files in the folders, created after `since` (less the slack).
    fn scan(&mut self, since: SystemTime) {
        for dir in self.format.dirs(SystemTime::now()) {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in entries.take(MAX_DIR_ENTRIES).flatten() {
                if self.files.len() >= MAX_FILES || self.seen.len() >= MAX_SEEN {
                    return;
                }
                let name = e.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !self.format.name_ok(name) {
                    continue;
                }
                let path = dir.join(name);
                if self.seen.contains(&path) || taken(&path) {
                    continue;
                }
                self.seen.insert(path.clone());
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                self.track(path, &meta, since);
            }
        }
    }

    /// Another source of this folder and kind that looks for a file by text wrote a text
    /// `user` contains.
    fn others_wrote(&self, user: &str) -> bool {
        let me = self.key();
        registry().pending.iter().any(|(id, (key, written))| {
            *id != self.id && *key == me && written.iter().any(|w| user.contains(w.as_str()))
        })
    }

    /// Read file `i`'s new lines into its queue; an untied file's up to the line that ties it
    /// by one of `texts` (kept, with what follows), or all of them. False if it is to be
    /// dropped.
    fn read_file(&mut self, i: usize, texts: Option<&[String]>) -> bool {
        if !self.files[i].bound && taken(&self.files[i].path) {
            // Another room's (tied since it was found): it frees its place here.
            return false;
        }
        let Ok(lines) = self.files[i].read_lines() else {
            return false;
        };
        self.files[i].queue.extend(lines);
        if self.files[i].bound || self.files[i].matched {
            return true;
        }
        if !self.tied && self.format.exact_name().is_some() {
            // The Bridge named it: this session's, all of it.
            self.files[i].matched = true;
            return true;
        }
        let Some(texts) = texts else {
            return true;
        };
        while let Some(raw) = self.files[i].queue.front() {
            let line = self.format.parse(raw);
            if line.cwd.as_deref().is_some_and(|c| !same_dir(c, &self.cwd)) {
                // Another folder's log (or one that moved): never this room's.
                return false;
            }
            let ours = line.user.as_deref().is_some_and(|u| {
                let u = fold(u);
                texts.iter().any(|w| u.contains(w.as_str())) && !self.others_wrote(&u)
            });
            if ours {
                self.files[i].matched = true;
                return true;
            }
            self.files[i].queue.pop_front();
        }
        self.files[i].offset <= PROBE_BYTES
    }

    /// The replies in tied file `i`'s queue into `out`; false if it is to be dropped.
    fn replies_of(&mut self, i: usize, out: &mut Vec<Reply>) -> bool {
        let lines = std::mem::take(&mut self.files[i].queue);
        for raw in lines {
            let line = self.format.parse(&raw);
            if line.cwd.as_deref().is_some_and(|c| !same_dir(c, &self.cwd)) {
                return false;
            }
            if let Some(u) = line.user.as_deref() {
                let u = fold(u);
                // Seen: this text and every one written before it.
                if let Some(k) = self.unseen.iter().position(|(w, _, _)| u.contains(w.as_str())) {
                    self.unseen.drain(..=k);
                }
                // The text written after a secret, in a tied log: what follows is not the
                // secret's.
                if self.secret && self.unmask.as_deref().is_some_and(|w| u.contains(w)) {
                    self.secret = false;
                    self.unmask = None;
                }
            }
            for text in [line.assistant, line.shown].into_iter().flatten() {
                let text = bridge_pty::converter::sanitize_text(&text);
                let text = text.trim();
                if text.is_empty() {
                    continue;
                }
                out.push(if self.secret {
                    Reply::Masked
                } else {
                    Reply::Text(text.to_owned())
                });
            }
        }
        true
    }
}

impl Drop for ReplySource {
    fn drop(&mut self) {
        // A tied file stays taken (never tied again in the Bridge's lifetime).
        registry().pending.remove(&self.id);
    }
}

/// `text` in pieces of at most `max` bytes, cut after a newline where one is in the second
/// half of a piece, else on a character boundary. No piece is empty or only spaces (unless
/// `text` is, then it is the one piece).
pub fn chunks(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut cut = max;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(nl) = rest[..cut].rfind('\n')
            && nl >= cut / 2
        {
            cut = nl + 1;
        }
        if cut == 0 {
            // `max` is smaller than one character: that character alone.
            cut = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        let piece = rest[..cut].trim_end();
        if !piece.trim_start().is_empty() {
            out.push(piece.to_owned());
        }
        rest = &rest[cut..];
    }
    if !rest.trim().is_empty() || out.is_empty() {
        out.push(rest.to_owned());
    }
    out
}
