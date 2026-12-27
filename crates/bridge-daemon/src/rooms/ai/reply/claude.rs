//! Claude Code's session log: `<config>/projects/<slug>/<session>.jsonl`, one JSON object per
//! line, written as the conversation goes (checked against Claude Code 2.x logs on the owner's
//! PC, 2026-12-11).
//!
//! * `<config>` is `CLAUDE_CONFIG_DIR`, else `~/.claude` ([`super::ReplyPlan::of`]).
//! * `<slug>` is the working folder with every character other than an ASCII letter or digit
//!   replaced by `-` (one per UTF-16 unit, as the CLI's JavaScript does):
//!   `E:\AI_CHAT\chat-3otuhjycvq` → `E--AI-CHAT-chat-3otuhjycvq`. Longer slugs are shortened by
//!   the CLI with a hash this module does not know: past [`MAX_SLUG`] there is no source.
//! * `<session>` of the first file is the id the Bridge gave the process (`--session-id <uuid>`,
//!   [`super::session_args`], [`LogFormat::exact_name`]). `/clear` and the like start a file
//!   with an id the CLI chooses (any `<uuid>.jsonl`, followed by text: module docs).
//! * The file is created when the first prompt is sent (not at the process start).
//! * Records of a conversation have `type` `user` or `assistant`, `cwd`, `sessionId` and
//!   `isSidechain` (a sub-agent's: never posted here). `message.content` is a string or a list
//!   of blocks; each assistant block (`thinking`, `text`, `tool_use`) is a line of its own, with
//!   the same `message.id`. Only `text` blocks are replies. API errors and limit messages are
//!   assistant records too (`isApiErrorMessage:true`, model `<synthetic>`, a `text` block), so
//!   they are posted as replies.
//! * What the CLI shows besides ([`Line::shown`]): the output of the owner's own commands, as a
//!   code block — `<bash-stdout>`/`<bash-stderr>` (`!` commands) and
//!   `<local-command-stdout>`/`<local-command-stderr>` (slash commands) in a user record's
//!   string content or a `system` record's `content` (`subtype:"local_command"`); the
//!   `<command-name>` echo of the command itself is not posted. And the CLI's notices: `system`
//!   records of subtype `informational`, `api_error` or `away_summary`, or of `level`
//!   `warning`/`error`, by their `content` string. Other `system` subtypes (`turn_duration`,
//!   `compact_boundary`, `bridge_status`, ...) and other record types (`attachment`,
//!   `api-request-blob`, `file-history-snapshot`, ...) are ignored.
//! * Tool calls ([`Line::tools`], `super::tools`; 2026-12-14 logs): an assistant line's
//!   `tool_use` blocks `{id, name, input}` start calls (one assistant message's calls share its
//!   `message.id`), a user line's `tool_result` blocks `{tool_use_id, is_error?}` end them. Only
//!   the name and a summary of `input` are kept; a result's content never.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;

use super::tools::{self, Note};
use super::{Line, LogFormat};

/// Slugs the CLI keeps whole (it shortens longer ones with a hash).
pub const MAX_SLUG: usize = 200;

/// The folder name Claude Code keeps a working folder's logs in; `None` past [`MAX_SLUG`].
pub fn slug(cwd: &str) -> Option<String> {
    let mut s = String::with_capacity(cwd.len());
    for c in cwd.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c);
        } else {
            s.extend(std::iter::repeat_n('-', c.len_utf16()));
        }
    }
    (!s.is_empty() && s.len() <= MAX_SLUG).then_some(s)
}

pub struct Claude {
    dir: PathBuf,
    /// `<session>.jsonl`: the one file of the session the Bridge named (`--session-id`).
    file: String,
}

impl Claude {
    /// `config`: Claude Code's folder; `cwd`: the working folder as the child got it;
    /// `session`: the id the Bridge gave the process (`super::session_args`). `None` past
    /// [`MAX_SLUG`] or for an id that is not a UUID.
    pub fn new(config: &Path, cwd: &str, session: &str) -> Option<Self> {
        let id = uuid::Uuid::try_parse(session).ok()?.hyphenated().to_string();
        Some(Self {
            dir: config.join("projects").join(slug(cwd)?),
            file: format!("{id}.jsonl"),
        })
    }
}

/// The text blocks of `content` (a string, or a list of `{type:"text", text}` among others),
/// joined by a blank line.
fn texts(content: &Value) -> Option<String> {
    match content {
        Value::String(s) => Some(s.clone()),
        Value::Array(blocks) => {
            let parts: Vec<&str> = blocks
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect();
            (!parts.is_empty()).then(|| parts.join("\n\n"))
        }
        _ => None,
    }
}

/// The output tags of the owner's own commands, with their closing tags.
const OUTPUT_TAGS: [(&str, &str); 4] = [
    ("<bash-stdout>", "</bash-stdout>"),
    ("<bash-stderr>", "</bash-stderr>"),
    ("<local-command-stdout>", "</local-command-stdout>"),
    ("<local-command-stderr>", "</local-command-stderr>"),
];

/// The command output in `s` as one code block; `None` when `s` has no output tag (`Some("")`
/// when every output is empty: nothing to post, and not the user's text either).
pub fn command_output(s: &str) -> Option<String> {
    let mut found = false;
    let mut parts = Vec::new();
    for (open, close) in OUTPUT_TAGS {
        let mut rest = s;
        while let Some(a) = rest.find(open) {
            found = true;
            let body = &rest[a + open.len()..];
            let end = body.find(close).unwrap_or(body.len());
            let part = body[..end].trim_matches(['\r', '\n']);
            if !part.trim().is_empty() {
                parts.push(part.to_owned());
            }
            rest = &body[end..];
        }
    }
    found.then(|| {
        if parts.is_empty() {
            String::new()
        } else {
            format!("```\n{}\n```", parts.join("\n"))
        }
    })
}

/// `system` subtypes whose `content` the CLI shows as a notice.
const NOTICES: [&str; 3] = ["informational", "api_error", "away_summary"];

/// Claude Code's `Compacted while idle, before the prompt cache expired · turn off with
/// "idleCompaction": false in settings.json`: housekeeping, not something to post (2026-12-22).
fn idle_compaction_notice(content: &str) -> bool {
    content
        .trim_start_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase()
        .starts_with("compacted while idle")
}

/// `message.stop_reason` values of an assistant line that end the turn ([`Line::turn_end`]).
/// `tool_use` does not: the CLI goes on with the tool's result.
const TURN_ENDS: [&str; 4] = ["end_turn", "stop_sequence", "max_tokens", "refusal"];

/// What `claude --resume` logs by itself to close a conversation that was cut in the middle of a
/// turn (the owner's PC, 2026-12-27): no answer to anything.
const RESUME_FILLER: &str = "No response requested.";

/// Whether an assistant line's `message` is the [`RESUME_FILLER`]: model `<synthetic>`, stop
/// reason `stop_sequence`, that text alone. It can reach the log after the first new prompt
/// was written ([`super::ReplySource`] skips only what is there by then): taken for a turn end,
/// it would end the owner's turn before it began. (An `end_turn` one closes a real turn.)
fn resume_filler(v: &Value, msg: &Value) -> bool {
    let is = |k: &str, want: &str| msg.get(k).and_then(Value::as_str) == Some(want);
    is("model", "<synthetic>")
        && is("stop_reason", "stop_sequence")
        && v.get("isApiErrorMessage").and_then(Value::as_bool) != Some(true)
        && msg
            .get("content")
            .and_then(texts)
            .is_some_and(|t| t.trim() == RESUME_FILLER)
}

/// The start of the user line Claude Code logs when the owner interrupts a turn.
const INTERRUPTED: &str = "[Request interrupted by user";

impl LogFormat for Claude {
    fn dirs(&self, _now: SystemTime) -> Vec<PathBuf> {
        vec![self.dir.clone()]
    }

    fn name_ok(&self, name: &str) -> bool {
        name.strip_suffix(".jsonl")
            .is_some_and(|id| id.len() == 36 && uuid::Uuid::try_parse(id).is_ok())
    }

    fn exact_name(&self) -> Option<&str> {
        Some(&self.file)
    }

    fn kind(&self) -> &'static str {
        "claude"
    }

    /// `<id>.jsonl` in this folder is session `<id>` (`claude --resume <id>`).
    fn remember(&self, path: &Path) -> Option<super::Remembered> {
        if path.parent()? != self.dir {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        let id = super::uuid_text(name.strip_suffix(".jsonl")?)?;
        Some(super::Remembered { id, log: None })
    }

    fn parse(&self, line: &[u8]) -> Line {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            return Line::default();
        };
        let mut out = Line {
            cwd: v.get("cwd").and_then(Value::as_str).map(str::to_owned),
            ..Line::default()
        };
        if v.get("isSidechain").and_then(Value::as_bool) == Some(true) {
            return out;
        }
        let str_of = |k: &str| v.get(k).and_then(Value::as_str);
        // The harness queues a sub-agent's end (`<task-notification>`) for the next turn.
        if str_of("type") == Some("queue-operation") {
            if str_of("operation") == Some("enqueue")
                && let Some((id, call, ok)) = str_of("content").and_then(finished_task)
            {
                out.background = Some(super::Background::Finished(id));
                // The sub-agent's own call in the activity list ends now.
                if let Some(key) = call {
                    out.tools.push(Note::End { key, ok, cell: None });
                    out.at_ms = tools::line_ms(&v, tools::now_ms());
                }
            }
            return out;
        }
        if str_of("type") == Some("system") {
            let content = str_of("content").unwrap_or("");
            if let Some(o) = command_output(content) {
                out.shown = Some(o);
            } else if !content.contains("<command-name>")
                && !idle_compaction_notice(content)
                && (str_of("subtype").is_some_and(|s| NOTICES.contains(&s))
                    || matches!(str_of("level"), Some("warning" | "error")))
            {
                out.shown = Some(content.to_owned());
            }
            out.shown = out.shown.filter(|s| !s.trim().is_empty());
            return out;
        }
        let Some(msg) = v.get("message") else {
            return out;
        };
        let content = msg.get("content").unwrap_or(&Value::Null);
        let role = msg.get("role").and_then(Value::as_str);
        match (str_of("type"), role) {
            (Some("user"), Some("user")) => match content.as_str().and_then(command_output) {
                // The output of a command the owner ran: shown, and not a text written.
                Some(o) => out.shown = Some(o).filter(|s| !s.is_empty()),
                None => {
                    out.user = texts(content);
                    out.turn_end = out
                        .user
                        .as_deref()
                        .is_some_and(|u| u.trim_start().starts_with(INTERRUPTED));
                    out.interrupted = out.turn_end;
                    out.tools = results(content);
                    if let Some((id, call)) = launched(content) {
                        out.background = Some(super::Background::Launched(id));
                        // Its call goes on running: the result only says it started.
                        out.tools.retain(|n| !matches!(n, Note::End { key, .. } if *key == call));
                    } else if let Some(id) = resumed(&v, content) {
                        // A finished sub-agent resumed (`SendMessage`): it runs again in the
                        // background until its next `<task-notification>`. The `SendMessage`
                        // call itself has ended (its End stays).
                        out.background = Some(super::Background::Launched(id));
                    }
                }
            },
            // Neither a reply nor a turn end.
            (Some("assistant"), Some("assistant")) if resume_filler(&v, msg) => {}
            (Some("assistant"), Some("assistant")) => {
                // A string content is not what the CLI writes for a reply; only text blocks.
                if content.is_array() {
                    out.assistant = texts(content);
                    out.tools = calls(content, msg.get("id").and_then(Value::as_str));
                }
                out.turn_end = msg
                    .get("stop_reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| TURN_ENDS.contains(&r));
            }
            _ => {}
        }
        if !out.tools.is_empty() || out.turn_end {
            out.at_ms = tools::line_ms(&v, tools::now_ms());
        }
        out
    }
}

/// The `tool_use` blocks of an assistant line (`{type, id, name, input}`), each a call of
/// message `batch`.
fn calls(content: &Value, batch: Option<&str>) -> Vec<Note> {
    let Some(blocks) = content.as_array() else {
        return Vec::new();
    };
    blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|b| {
            let key = tools::str_of(b, "id")?;
            let name = tools::str_of(b, "name").unwrap_or("");
            let (tool, summary) = summary(name, b.get("input").unwrap_or(&Value::Null));
            Some(Note::Start {
                key: key.to_owned(),
                tool,
                summary,
                batch: batch.map(str::to_owned),
            })
        })
        .collect()
}

/// An id the harness gives a background task: letters, digits, `-` and `_`, at most 64.
fn task_id(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| s.to_owned())
}

/// The sub-agent a `tool_result` says was launched in the background ("Async agent launched
/// successfully. ... agentId: <id>"), if a line of this user record says so.
fn launched(content: &Value) -> Option<(String, String)> {
    content.as_array()?.iter().find_map(|b| {
        if b.get("type").and_then(Value::as_str) != Some("tool_result") {
            return None;
        }
        let text = match b.get("content")? {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .filter_map(|x| x.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => return None,
        };
        if !text.contains("Async agent launched successfully") {
            return None;
        }
        let rest = text.split("agentId:").nth(1)?;
        let id = task_id(rest.split_whitespace().next()?)?;
        Some((id, tools::str_of(b, "tool_use_id")?.to_owned()))
    })
}

/// The sub-agent a `SendMessage` resumed (it runs in the background again), from the record's
/// structured `toolUseResult` the harness writes (`{success:true, resumedAgentId, ...}`), never
/// from a tool's text output (an ordinary tool's `toolUseResult` has no such key). Only a record
/// with exactly one `tool_result` (the result it describes).
fn resumed(v: &Value, content: &Value) -> Option<String> {
    let blocks = content.as_array()?;
    let results = blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
        .count();
    if results != 1 {
        return None;
    }
    let r = v.get("toolUseResult")?.as_object()?;
    if r.get("success").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    task_id(r.get("resumedAgentId")?.as_str()?)
}

/// The task a queued `<task-notification>` says ended (any status but `running`).
fn finished_task(content: &str) -> Option<(String, Option<String>, bool)> {
    if !content.trim_start().starts_with("<task-notification>") {
        return None;
    }
    let tag = |name: &str| {
        let open = format!("<{name}>");
        let rest = content.split(open.as_str()).nth(1)?;
        Some(rest.split(format!("</{name}>").as_str()).next()?.trim())
    };
    let status = tag("status")?;
    if status == "running" {
        return None;
    }
    let call = tag("tool-use-id").and_then(task_id);
    Some((task_id(tag("task-id")?)?, call, status == "completed"))
}

/// The `tool_result` blocks of a user line (`{type, tool_use_id, is_error?, content}`): only
/// which call ended and whether it failed (never its content).
fn results(content: &Value) -> Vec<Note> {
    let Some(blocks) = content.as_array() else {
        return Vec::new();
    };
    blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
        .filter_map(|b| {
            Some(Note::End {
                key: tools::str_of(b, "tool_use_id")?.to_owned(),
                ok: b.get("is_error").and_then(Value::as_bool) != Some(true),
                cell: None,
            })
        })
        .collect()
}

/// A call's tool name and summary: a command's `description` or its first line (`Bash`,
/// `PowerShell`), a file's name (`Read`, `Write`, `Edit`, ...), a search pattern, a URL's host,
/// a sub-agent's description; an MCP tool `mcp__s__t` is tool `s`, summary `t` (its arguments
/// are never used). Other tools: the name only.
fn summary(name: &str, input: &Value) -> (String, Option<String>) {
    if let Some((server, tool)) = tools::mcp_name(name) {
        return (server, Some(tool));
    }
    let s = |k: &str| tools::str_of(input, k);
    let summary = match name {
        "Bash" | "PowerShell" => s("description")
            .and_then(tools::clean)
            .or_else(|| tools::command(input.get("command"))),
        "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "NotebookRead" => s("file_path")
            .or_else(|| s("notebook_path"))
            .and_then(tools::file_name),
        "Grep" | "Glob" => s("pattern").and_then(tools::clean),
        "WebFetch" => s("url").and_then(tools::host),
        "WebSearch" => s("query").and_then(tools::clean),
        "Agent" | "Task" => s("description").and_then(tools::clean),
        "Skill" => s("skill").and_then(tools::clean),
        _ => None,
    };
    (tools::tool_name(name), summary)
}
