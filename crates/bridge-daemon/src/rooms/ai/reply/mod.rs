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
//!    any time). Since 2026-12-14 ([`within_dir`]): while tying by text, exactly the room's
//!    folder; once tied, the room's folder or one below it (the CLI ran `cd sub`; never a parent,
//!    a sibling or a `..` path); a file the Bridge named (Claude Code's `--session-id` file, a
//!    resumed log) is not dropped for its folder once tied. A Git Bash form `/e/x` is read as
//!    `e:\x` on Windows;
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
//! # A lane's next start ([`plan_session`], design §6.1a "이어가기")
//! An AI chat lane remembers the session its source last tied ([`LogFormat::remember`], kept
//! by the daemon in the store). Its next start continues it (`claude --resume=<id>`, `codex
//! resume <id>`) when that log is still there, and ties it at once from its current end
//! ([`ReplyPlan::resume`]): rules 2 and 5 do not apply (the Bridge's own record named it), rule
//! 3 does, and rule 4 lets only the same room tie it again. What the CLI logs before the first
//! write is skipped (the old conversation is never posted again). Nor is the CLI's redraw of it
//! on the screen before that write ([`ReplySource::redraws_old`]; the owner's PC, 2026-12-11:
//! `claude --resume` printed the old turns, relay frames included, and they were posted as new
//! replies), unless the process ends by itself.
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
//!
//! Besides the replies, a tied log's **turn ends** are counted ([`Line::turn_end`],
//! [`ReplySource::take_turn_ends`]): the actor turns them into `AiEvent::ReplyMark` (never
//! stored or sent), which the AI talk group's relay takes as "this lane's answer is complete"
//! (design `ai-talk-group.md` §6.1). A turn end is a mark only: no text of it is used.

pub mod claude;
pub mod codex;
#[cfg(test)]
mod tests;
pub mod tools;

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
    /// The account's usage windows, where the line records them (Codex `token_count`).
    pub limits: Option<codex::Limits>,
    /// The turn failed on the usage limit: the last [`Line::limits`] are posted with
    /// [`Line::shown`].
    pub limit_hit: bool,
    /// The line ends the CLI's turn (its answer to a prompt is complete, or it was interrupted):
    /// Claude Code's assistant line with a final `stop_reason`, its `[Request interrupted by
    /// user` line; Codex's `task_complete` / `turn_aborted`. Only a tied file's lines count
    /// ([`ReplySource::take_turn_ends`]).
    pub turn_end: bool,
    /// The turn end was an interruption (Claude Code's interrupted line, Codex `turn_aborted`).
    pub interrupted: bool,
    /// Tool calls it starts or ends ([`tools`], the phone's activity list; never posted).
    pub tools: Vec<tools::Note>,
    /// The line's own time (Unix ms), read only for a line with tool calls or a turn end.
    pub at_ms: Option<u64>,
    /// A sub-agent the CLI runs in the background starts or finishes (Claude Code).
    pub background: Option<Background>,
}

/// A background sub-agent's start or end, by its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Background {
    Launched(String),
    Finished(String),
}

/// A sub-agent's call stays running in the activity list until it reports ([`Note::End`] is
/// held back at the launch and sent at the end).

/// A background sub-agent whose own log has not been written for this long, and that never said
/// it finished, no longer holds its lane's turn (a crashed one: nothing would ever end it).
pub const AGENT_STALE: Duration = Duration::from_secs(30 * 60);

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
    /// The session a tied file of this format is, as a lane remembers it for its next start
    /// ([`Remembered`]); `None`: not one the CLI can continue by id.
    fn remember(&self, _path: &Path) -> Option<Remembered> {
        None
    }
}

/// A lane's conversation as the Bridge remembers it between starts (the store's
/// `LaneSessionRecord`, design `ai-cli-rooms.md` §6.1a "이어가기"): the CLI's session id, and the
/// log file relative to the CLI's log folder when the id does not give it (Codex). Only ever
/// from a file a source of the Bridge tied, never from the phone or the CLI's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remembered {
    pub id: String,
    pub log: Option<String>,
}

/// A lowercase hyphenated UUID, as the store keeps it.
fn uuid_text(s: &str) -> Option<String> {
    let id = uuid::Uuid::try_parse(s).ok()?.hyphenated().to_string();
    (s.len() == 36 && bridge_storage::ai_group::session_id_ok(&id)).then_some(id)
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

/// The option that continues a Claude Code session by id (`claude --help`, 2.1.345:
/// "-r, --resume [value]  Resume a conversation by session ID"); without `--fork-session` the
/// session keeps its id and its log file.
pub const RESUME_FLAG: &str = "--resume";

/// Codex CLI's subcommand that continues a session by id (`codex resume --help`, codex-cli
/// 0.175: `codex resume [OPTIONS] [SESSION_ID] [PROMPT]`, with the same options as `codex`).
pub const CODEX_RESUME: &str = "resume";

/// Codex CLI's subcommands (`codex --help`, 0.175): a profile whose arguments name one already
/// is never continued (a second subcommand would change what runs).
const CODEX_SUBCOMMANDS: [&str; 29] = [
    "agents",
    "exec",
    "e",
    "review",
    "login",
    "logout",
    "mcp",
    "mcp-server",
    "plugin",
    "app-server",
    "remote-control",
    "app",
    "completion",
    "update",
    "doctor",
    "sandbox",
    "debug",
    "resume",
    "queue",
    "archive",
    "delete",
    "migrate-rollouts",
    "migrate-nfs-db",
    "unarchive",
    "fork",
    "exec-server",
    "features",
    "help",
    "apply",
];

/// What a start does about the CLI's own session ([`plan_session`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionPlan {
    /// The arguments the Bridge adds (placed first, before the MCP ones: Codex's `resume <id>`
    /// is a subcommand and must lead).
    pub args: Vec<String>,
    /// The session id the reply source ties (Claude Code: every start; Codex: a resumed one).
    pub id: Option<String>,
    /// The log of the conversation continued: tied at once and read from its current end.
    pub resume_log: Option<PathBuf>,
    /// It continues the remembered conversation.
    pub resumed: bool,
    /// A remembered conversation could not be continued (its log is gone): a fresh one, and
    /// one notice in the room.
    pub lost: bool,
}

/// The session part of a start of an `adapterKind` agent with the profile's `args` (as they
/// will run), `remembered` the lane's conversation of its last start (the Bridge's own record,
/// `None` for a standalone room) and `base` its reply plan ([`ReplyPlan::of`] without a
/// session, for the CLI's log folder).
///
/// * **Claude Code**: `--resume=<id>` when `<config>/projects/<slug>/<id>.jsonl` is still a
///   regular file, else a fresh `--session-id=<uuid>` ([`session_args`]; `lost` if one was
///   remembered). Nothing when the profile's arguments pick a session themselves.
/// * **Codex**: `resume <id>` when the remembered rollout is still there (`<CODEX_HOME>/
///   sessions/<log>`; one compressed to `.zst` since counts as gone), else nothing (`lost` if
///   one was remembered). Nothing when the profile's arguments name a subcommand.
/// * Gemini CLI and generic agents: nothing (no per-folder resume by id that a reply source
///   could follow; design §6.1a).
///
/// The id goes into the argv only after it was checked to be a UUID; the log path is joined
/// from checked names below the CLI's own folder only.
pub fn plan_session(
    kind: AdapterKind,
    args: &[String],
    remembered: Option<&Remembered>,
    base: Option<&ReplyPlan>,
) -> SessionPlan {
    match kind {
        AdapterKind::Claude => {
            let Some((fresh, fresh_args)) = session_args(kind, args) else {
                return SessionPlan::default();
            };
            let found = remembered.and_then(|r| {
                let id = uuid_text(&r.id)?;
                let base = base?;
                let dir = base.config.join("projects").join(claude::slug(&base.cwd)?);
                let path = dir.join(format!("{id}.jsonl"));
                let meta = std::fs::symlink_metadata(&path).ok()?;
                meta.is_file().then_some((id, path))
            });
            match found {
                Some((id, path)) => SessionPlan {
                    args: vec![format!("{RESUME_FLAG}={id}")],
                    id: Some(id),
                    resume_log: Some(path),
                    resumed: true,
                    lost: false,
                },
                None => SessionPlan {
                    args: fresh_args,
                    id: Some(fresh),
                    resume_log: None,
                    resumed: false,
                    lost: remembered.is_some(),
                },
            }
        }
        AdapterKind::Codex => {
            let Some(r) = remembered else {
                return SessionPlan::default();
            };
            if args.iter().any(|a| CODEX_SUBCOMMANDS.contains(&a.as_str())) {
                return SessionPlan::default();
            }
            let found = (|| {
                let id = uuid_text(&r.id)?;
                let rel = codex::rollout_path(r.log.as_deref()?, &id)?;
                let path = base?.config.join("sessions").join(rel);
                // Only the plain rollout: one compressed to `.zst` since is never read here, and
                // a source that cannot tie it from its end could post its old replies again
                // (review L3): it counts as gone (a fresh start, with the notice).
                let file = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
                file.then_some((id, path))
            })();
            match found {
                Some((id, log)) => SessionPlan {
                    args: vec![CODEX_RESUME.to_owned(), id.clone()],
                    id: Some(id),
                    resume_log: Some(log),
                    resumed: true,
                    lost: false,
                },
                None => SessionPlan {
                    lost: true,
                    ..SessionPlan::default()
                },
            }
        }
        AdapterKind::Generic | AdapterKind::Gemini => SessionPlan::default(),
    }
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
    /// The room the source reads for (its taken files are its own: [`Registry::taken`]).
    pub owner: String,
    /// The log of the conversation this start continues ([`plan_session`]): tied at once, read
    /// from its end on.
    pub resume: Option<PathBuf>,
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
            AdapterKind::Claude => {
                get("CLAUDE_CONFIG_DIR").or_else(|| Some(home()?.join(".claude")))
            }
            AdapterKind::Codex => get("CODEX_HOME").or_else(|| Some(home()?.join(".codex"))),
            AdapterKind::Generic | AdapterKind::Gemini => None,
        }?;
        Some(Self {
            kind,
            cwd: cli,
            config,
            session: session.map(str::to_owned),
            owner: String::new(),
            resume: None,
        })
    }

    /// [`Self::of`] for the folders only (Claude Code without a session yet): the base of
    /// [`plan_session`].
    pub fn base(kind: AdapterKind, cwd: &str, env: &[(OsString, OsString)]) -> Option<Self> {
        Self::of(kind, cwd, env, Some("")).map(|mut p| {
            p.session = None;
            p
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
    /// Every file a source ever tied, and the room it tied it for ([`ReplyPlan::owner`]). Never
    /// freed: a file is tied by one room in the Bridge's lifetime, so an ended room's
    /// conversation is never read again as another room's. Only the same room's later start
    /// may tie it again, and only as the conversation it continues ([`ReplyPlan::resume`]).
    taken: HashMap<PathBuf, String>,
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
    registry().taken.contains_key(p)
}

/// A working folder without a `\\?\` prefix and trailing separators; on Windows without ASCII
/// case, and a Git Bash (MSYS) form `/e/AI_CHAT/x` read as `e:\AI_CHAT\x` (2026-12-14: Claude
/// Code under Git Bash logs that form).
fn norm_dir(s: &str) -> String {
    norm_dir_for(s, cfg!(windows))
}

fn norm_dir_for(s: &str, windows: bool) -> String {
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let s = s.trim_end_matches(['\\', '/']);
    if !windows {
        return s.to_owned();
    }
    let s = s.replace('/', "\\");
    // `\e` or `\e\...`: a drive letter in MSYS form.
    let b = s.as_bytes();
    let s = if b.len() >= 2
        && b[0] == b'\\'
        && b[1].is_ascii_alphabetic()
        && (b.len() == 2 || b[2] == b'\\')
    {
        format!("{}:{}", char::from(b[1]), &s[2..])
    } else {
        s
    };
    s.to_ascii_lowercase()
}

/// Two working folders are the same ([`norm_dir`]).
pub fn same_dir(a: &str, b: &str) -> bool {
    let (a, b) = (norm_dir(a), norm_dir(b));
    !a.is_empty() && a == b
}

/// `dir` is the room folder `room` or a folder below it ([`norm_dir`]; the CLI ran `cd sub`):
/// never a parent or a sibling, and never a path with a `.` or `..` part.
pub fn within_dir(dir: &str, room: &str) -> bool {
    within_dir_for(dir, room, cfg!(windows))
}

fn within_dir_for(dir: &str, room: &str, windows: bool) -> bool {
    let (d, r) = (norm_dir_for(dir, windows), norm_dir_for(room, windows));
    let sep = if windows { '\\' } else { '/' };
    if d.is_empty() || r.is_empty() || d.split(sep).any(|p| p == ".." || p == ".") {
        return false;
    }
    d == r
        || d.strip_prefix(r.as_str())
            .is_some_and(|rest| rest.starts_with(sep))
}

/// Spaces folded, ends trimmed.
fn fold(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A followed file.
struct Tracked {
    path: PathBuf,
    /// Its birth time, the file's identity (a file replaced is dropped). `None`: the file
    /// system keeps none (Linux without `statx`; only a resumed log is followed so): the
    /// length check alone.
    created: Option<SystemTime>,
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
    /// The Bridge named it (Claude Code's `--session-id` file, or the remembered log a start
    /// resumes): this session's whatever folder its later lines name (2026-12-14).
    named: bool,
}

impl Tracked {
    /// The complete lines written since the last read. `Err(reason)`: the file is to be
    /// dropped. [`MAX_FILE_BYTES`] bounds only a file not tied yet; a tied one is read on from
    /// its offset however large it grows (2026-12-14: a long Codex rollout passed 64 MiB).
    fn read_lines(&mut self) -> Result<Vec<Vec<u8>>, &'static str> {
        let meta = std::fs::symlink_metadata(&self.path).map_err(|_| "gone")?;
        if !meta.is_file() {
            return Err("not a regular file");
        }
        if meta.created().ok() != self.created {
            return Err("replaced");
        }
        if meta.len() < self.offset {
            return Err("shrunk");
        }
        if !self.bound && meta.len() > MAX_FILE_BYTES {
            return Err("too large");
        }
        if meta.len() == self.offset {
            return Ok(Vec::new());
        }
        let mut f = std::fs::File::open(&self.path).map_err(|_| "unreadable")?;
        f.seek(SeekFrom::Start(self.offset))
            .map_err(|_| "unreadable")?;
        let mut buf = Vec::new();
        f.take(READ_PER_POLL as u64)
            .read_to_end(&mut buf)
            .map_err(|_| "unreadable")?;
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
    /// The room it reads for ([`ReplyPlan::owner`]).
    owner: String,
    /// It continues a remembered conversation: its log was tied at the start, from its end.
    resumed: bool,
    /// The conversation it follows changed (a file tied): to be remembered
    /// ([`Self::take_changed`]).
    changed: Option<Remembered>,
    /// The last usage windows read from a tied file ([`Line::limits`]).
    limits: Option<codex::Limits>,
    /// Background sub-agents started and not finished, with when each started.
    agents: HashMap<String, Instant>,
    /// Turn ends read from the tied file since the last [`Self::take_turn_ends`].
    turn_ends: u32,
    /// The current turn's tool calls in the tied file ([`Self::take_tools`]).
    tools: tools::ToolLog,
}

impl ReplySource {
    /// `start`: right before the spawn (wall clock, as file times are). `None` when the plan's
    /// kind has no log.
    pub fn new(plan: &ReplyPlan, start: SystemTime, now: Instant) -> Option<Self> {
        let mut s = Self::with_format(plan.format()?, &plan.cwd, start, now);
        s.owner.clone_from(&plan.owner);
        if let Some(path) = &plan.resume {
            s.resume_from(path);
        }
        Some(s)
    }

    /// Tie the log of the conversation this start continues, from its current end (what it
    /// holds was posted by the earlier starts, and is never posted again). Rules 2 (created
    /// after the start) and 5 do not apply: the Bridge's own record named it. Rule 3 does, on
    /// every line read from now on, and rule 4 for other rooms: a file another room tied is
    /// never taken. Nothing tied (gone, not a regular file, too large): the source goes on as
    /// for a fresh start.
    fn resume_from(&mut self, path: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        // Review L2: a file system without birth times (Linux without `statx`) still resumes;
        // rule 2 does not apply here, and the file is followed by its length alone.
        let created = meta.created().ok();
        // No size bound: it is read from its end (2026-12-14).
        if !meta.is_file() || self.files.len() >= MAX_FILES {
            return;
        }
        {
            let mut reg = registry();
            if reg.taken.get(path).is_some_and(|o| *o != self.owner) {
                tracing::warn!(room = %self.owner, "an AI room's remembered session log is another room's");
                return;
            }
            reg.taken.insert(path.to_path_buf(), self.owner.clone());
        }
        self.seen.insert(path.to_path_buf());
        self.files.push(Tracked {
            path: path.to_path_buf(),
            created,
            offset: meta.len(),
            partial: Vec::new(),
            skipping: false,
            queue: VecDeque::new(),
            matched: false,
            bound: true,
            named: true,
        });
        self.tied = true;
        self.resumed = true;
        tracing::info!("an AI room continues its remembered session log");
    }

    /// It continues a remembered conversation (its log tied at the start).
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// Whether a background sub-agent started in the tied log has not finished (and was written
    /// within [`AGENT_STALE`]): the lane is still working, whatever its last turn said.
    pub fn agents_running(&mut self) -> bool {
        if self.agents.is_empty() {
            return false;
        }
        let log = self.files.iter().find(|f| f.bound).map(|f| f.path.clone());
        self.agents.retain(|id, since| {
            // The sub-agent's own log, next to the session's: `<session>/subagents/agent-<id>.jsonl`.
            let written = log
                .as_ref()
                .map(|p| p.with_extension("").join("subagents").join(format!("agent-{id}.jsonl")))
                .and_then(|p| std::fs::metadata(p).ok())
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok());
            let age = written.map_or(since.elapsed(), |w| w.min(since.elapsed()));
            age < AGENT_STALE
        });
        !self.agents.is_empty()
    }

    /// The conversation it follows now, once after each change (a file tied: the first, or the
    /// CLI's next after `/clear`, `/new`, `/resume`).
    pub fn take_changed(&mut self) -> Option<Remembered> {
        self.changed.take()
    }

    /// How many turns the tied log showed ending since the last call ([`Line::turn_end`]; what
    /// a continued CLI logs before its first write is not counted). Read after each poll: the
    /// marks go after that poll's replies (the AI talk group's relay, design `ai-cli-rooms.md`
    /// §6.1a).
    pub fn take_turn_ends(&mut self) -> u32 {
        std::mem::take(&mut self.turn_ends)
    }

    /// The current turn's tool calls (at most [`tools::MAX_ITEMS`], and how many earlier ones
    /// of the turn are not kept), once after each change ([`tools`]). Read after each poll, like
    /// the turn ends.
    pub fn take_tools(&mut self) -> Option<(Vec<tools::ToolItem>, u32)> {
        self.tools.take()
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
            owner: String::new(),
            resumed: false,
            changed: None,
            limits: None,
            agents: HashMap::new(),
            turn_ends: 0,
            tools: tools::ToolLog::default(),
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
        self.skip_start_lines();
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
        self.skip_start_lines();
        self.first_write
            .get_or_insert_with(|| (SystemTime::now(), now));
        self.secret = true;
        self.unmask = None;
        self.busy(now);
    }

    /// A continued conversation's first write: what its CLI logged since the start (not read
    /// yet) belongs to the old conversation and is skipped; replies are read from here on.
    fn skip_start_lines(&mut self) {
        if !self.resumed || self.first_write.is_some() {
            return;
        }
        for f in self.files.iter_mut().filter(|f| f.bound) {
            if let Ok(m) = std::fs::symlink_metadata(&f.path)
                && m.len() >= f.offset
            {
                f.offset = m.len();
                f.partial.clear();
                f.skipping = false;
                f.queue.clear();
            }
        }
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
        !self.gave_up && (!self.tied || self.resumed) && self.first_write.is_none()
    }

    /// It continues a remembered conversation whose log it follows, and nothing was written
    /// yet: what the CLI shows now is its redraw of the old conversation (`claude --resume`,
    /// `codex resume` print the old turns, the prompts the Bridge typed included), which the
    /// earlier starts posted from the log already. The actor does not post it again unless the
    /// process ends by itself (a failed resume must be seen).
    pub fn redraws_old(&self) -> bool {
        !self.gave_up && self.resumed && self.bound() && self.first_write.is_none()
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
        } else if self.bound() && self.first_write.is_none() {
            // A continued conversation before its first write: the log has nothing new. The
            // screen is the CLI's redraw of the old conversation ([`Self::redraws_old`]): the
            // actor drops it, and lets it pass only if the process ends by itself.
            ScreenGate::Pass
        } else if self.bound() {
            self.unseen
                .front()
                .map_or(ScreenGate::Drop, |(_, _, t)| until(*t))
        } else if self.tied {
            // Its file was dropped: the screen again.
            ScreenGate::Pass
        } else {
            self.first_write.map_or(ScreenGate::Pass, |(_, t)| until(t))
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
            let since = self
                .first_write
                .map_or(self.start, |(w, _)| self.start.max(w));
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
            match self.read_file(i, texts.as_deref()) {
                Ok(()) => i += 1,
                Err(reason) => {
                    let f = self.files.remove(i);
                    if f.bound {
                        tracing::warn!(room = %self.owner, reason, "an AI room's session log is no longer followed");
                    }
                }
            }
        }
        self.tie(now);
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.files.len() {
            let kept = if self.files[i].bound {
                self.replies_of(i, &mut out)
            } else {
                Ok(())
            };
            match kept {
                Ok(()) => i += 1,
                Err(reason) => {
                    self.files.remove(i);
                    tracing::warn!(room = %self.owner, reason, "an AI room's session log is no longer followed");
                }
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
        {
            let mut reg = registry();
            if reg.taken.contains_key(&self.files[i].path) {
                // Tied by another source just now.
                drop(reg);
                self.files.remove(i);
                return;
            }
            reg.taken
                .insert(self.files[i].path.clone(), self.owner.clone());
        }
        // The conversation the room follows now: remembered for its next start.
        if let Some(r) = self.format.remember(&self.files[i].path) {
            self.changed = Some(r);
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
            created: Some(created),
            offset: 0,
            partial: Vec::new(),
            skipping: false,
            queue: VecDeque::new(),
            matched: false,
            bound: false,
            named: false,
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
    /// by one of `texts` (kept, with what follows), or all of them. `Err(reason)` if it is to
    /// be dropped.
    fn read_file(&mut self, i: usize, texts: Option<&[String]>) -> Result<(), &'static str> {
        if !self.files[i].bound && taken(&self.files[i].path) {
            // Another room's (tied since it was found): it frees its place here.
            return Err("tied by another room");
        }
        let lines = self.files[i].read_lines()?;
        self.files[i].queue.extend(lines);
        if self.files[i].bound || self.files[i].matched {
            return Ok(());
        }
        if !self.tied && self.format.exact_name().is_some() {
            // The Bridge named it: this session's, all of it.
            self.files[i].matched = true;
            self.files[i].named = true;
            return Ok(());
        }
        let Some(texts) = texts else {
            return Ok(());
        };
        while let Some(raw) = self.files[i].queue.front() {
            let line = self.format.parse(raw);
            // Tying by text stays strict: exactly the room's folder.
            if line.cwd.as_deref().is_some_and(|c| !same_dir(c, &self.cwd)) {
                // Another folder's log (or one that moved): never this room's.
                return Err("another folder");
            }
            let ours = line.user.as_deref().is_some_and(|u| {
                let u = fold(u);
                texts.iter().any(|w| u.contains(w.as_str())) && !self.others_wrote(&u)
            });
            if ours {
                self.files[i].matched = true;
                return Ok(());
            }
            self.files[i].queue.pop_front();
        }
        if self.files[i].offset <= PROBE_BYTES {
            Ok(())
        } else {
            Err("not tied within the probe")
        }
    }

    /// The replies in tied file `i`'s queue into `out`; `Err(reason)` if it is to be dropped.
    /// A line naming a working folder must name the room's folder or one below it (the CLI may
    /// `cd` into a subfolder; 2026-12-14); a file the Bridge named (rule 5's first file, or a
    /// resumed log) is not dropped for its folder at all once tied.
    fn replies_of(&mut self, i: usize, out: &mut Vec<Reply>) -> Result<(), &'static str> {
        let lines = std::mem::take(&mut self.files[i].queue);
        let named = self.files[i].named;
        for raw in lines {
            let line = self.format.parse(&raw);
            if !named
                && line
                    .cwd
                    .as_deref()
                    .is_some_and(|c| !within_dir(c, &self.cwd))
            {
                return Err("another folder");
            }
            if let Some(u) = line.user.as_deref() {
                let u = fold(u);
                // Seen: this text and every one written before it.
                if let Some(k) = self
                    .unseen
                    .iter()
                    .position(|(w, _, _)| u.contains(w.as_str()))
                {
                    self.unseen.drain(..=k);
                }
                // The text written after a secret, in a tied log: what follows is not the
                // secret's.
                if self.secret && self.unmask.as_deref().is_some_and(|w| u.contains(w)) {
                    self.secret = false;
                    self.unmask = None;
                }
            }
            if self.resumed && self.first_write.is_none() {
                // What a continued CLI logs at its start belongs to the old conversation.
                continue;
            }
            // Background sub-agents: the turn a CLI ends while one still runs is not the work's end
            // (it goes on when the sub-agent reports, in a turn of its own).
            match line.background {
                Some(Background::Launched(id)) => {
                    self.agents.insert(id, Instant::now());
                }
                Some(Background::Finished(id)) => {
                    self.agents.remove(&id);
                }
                None => {}
            }
            if line.interrupted {
                self.agents.clear();
            }
            let held = line.turn_end && !line.interrupted && self.agents_running();
            // The activity list ([`tools`]): a new turn's first user text starts it again; the
            // turn end closes what is still open. After a secret, no summaries.
            let at = line.at_ms.unwrap_or_else(tools::now_ms);
            if line.user.is_some() && !line.turn_end {
                self.tools.user_text();
            }
            for note in line.tools {
                self.tools.note(note, at, self.secret);
            }
            if line.turn_end && !held {
                self.tools.turn_end(line.interrupted, at);
            }
            if line.limits.is_some() {
                self.limits = line.limits;
            }
            let mut shown = line.shown;
            if line.limit_hit {
                if let (Some(s), Some(l)) = (shown.as_mut(), self.limits.as_ref()) {
                    s.push_str(&l.lines(at));
                }
            }
            for text in [line.assistant, shown].into_iter().flatten() {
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
            if line.turn_end && !held {
                self.turn_ends = self.turn_ends.saturating_add(1);
            }
        }
        Ok(())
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
