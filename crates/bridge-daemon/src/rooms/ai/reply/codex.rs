//! Codex CLI's session log ("rollout"): `<CODEX_HOME>/sessions/YYYY/MM/DD/rollout-<time>-<id>.jsonl`,
//! one JSON object per line `{timestamp, type, payload}` (codex-cli 0.175 on the owner's PC,
//! 2026-12-11: the names and record types were read from the CLI; finished rollouts are
//! compressed later to `.jsonl.zst`, which is never read here).
//!
//! * `<CODEX_HOME>` is `CODEX_HOME`, else `~/.codex` ([`super::ReplyPlan::of`]).
//! * The date folder is the session's local date: the folders of yesterday, today and tomorrow
//!   (UTC) are looked at, which covers every time zone.
//! * No option fixes the session id or the rollout's path (`codex --help`, `codex exec --help`,
//!   0.175): a rollout is tied by text, with the creation-time and ambiguity rules of
//!   [`super`] (never another untied lane's text, never two at once).
//! * `session_meta` and `turn_context` name the working folder (`payload.cwd`).
//! * `response_item` with `payload.type:"message"`: `role:"assistant"` and `output_text` blocks
//!   are a reply; `role:"user"` and `input_text` blocks (and `event_msg` `user_message`) tie the
//!   file. Reasoning, tool calls and their output are other `payload.type`s and ignored, and so
//!   is `event_msg` `agent_message` (the same text again).
//! * What the CLI shows besides ([`Line::shown`]; from the CLI's event names, **not checked
//!   against a real rollout**: none uncompressed on the owner's PC): `event_msg` `error`,
//!   `stream_error` and `warning` by their `message`, and `exec_command_end` of a command the
//!   owner ran himself (`source:"user_shell"`, the `!` of the TUI) as a code block of its
//!   output. The agent's own commands are tool calls: not posted.
//! * Tool calls for the phone's activity list ([`Line::tools`], `super::tools`; codex-cli on the
//!   owner's PC, 2026-12-14): `response_item` `function_call {name, namespace?, arguments,
//!   call_id}`, `custom_tool_call {name, input, call_id}` (code mode: `exec` runs a script that
//!   calls the tools as `tools.<name>(...)`; a long one answers "Script running with cell ID n"
//!   and a later `wait {cell_id}` ends it) start calls; `function_call_output` /
//!   `custom_tool_call_output {call_id, output}` end them; `event_msg` `item_completed` with
//!   `CommandExecution`, `McpToolCall`, `ImageView`, `Extension` items are calls logged once over
//!   (`started_at_ms`, `duration`). Only names, a command's first line and file names are kept;
//!   outputs and MCP arguments never.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::Value;

use super::tools::{self, Note};
use super::{Line, LogFormat};

pub struct Codex {
    sessions: PathBuf,
}

impl Codex {
    pub fn new(config: &Path) -> Self {
        Self {
            sessions: config.join("sessions"),
        }
    }
}

/// `YYYY/MM/DD` (UTC) of `t`.
pub fn day_dir(t: SystemTime) -> Option<PathBuf> {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    let d = time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).ok()?)
        .ok()?
        .date();
    Some(
        PathBuf::from(format!("{:04}", d.year()))
            .join(format!("{:02}", u8::from(d.month())))
            .join(format!("{:02}", d.day())),
    )
}

/// The session id at the end of a rollout's name (`rollout-<time>-<uuid>.jsonl`).
fn rollout_id(name: &str) -> Option<String> {
    let stem = name.strip_prefix("rollout-")?.strip_suffix(".jsonl")?;
    let at = stem.len().checked_sub(36)?;
    super::uuid_text(stem.get(at..)?)
}

/// A remembered rollout `YYYY/MM/DD/rollout-<time>-<id>.jsonl` (relative to `sessions`), as
/// a path below that folder: four names, the date's digits, a rollout name of session `id`.
/// Anything else is `None` (never joined).
pub fn rollout_path(log: &str, id: &str) -> Option<PathBuf> {
    if !bridge_storage::ai_group::lane_log_ok(log) {
        return None;
    }
    let parts: Vec<&str> = log.split('/').collect();
    let [y, m, d, name] = parts.as_slice() else {
        return None;
    };
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    if !(digits(y, 4) && digits(m, 2) && digits(d, 2)) || name.len() > 160 {
        return None;
    }
    (rollout_id(name)? == id).then(|| PathBuf::from(y).join(m).join(d).join(name))
}

/// One usage window of the account (`rate_limits.primary` / `secondary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    minutes: u64,
    left_percent: u8,
    resets_at_s: u64,
}

impl Window {
    fn read(v: &Value) -> Option<Self> {
        let used = v.get("used_percent")?.as_f64()?;
        Some(Self {
            minutes: v.get("window_minutes")?.as_u64()?,
            left_percent: (100.0 - used.clamp(0.0, 100.0)).round() as u8,
            resets_at_s: v.get("resets_at")?.as_u64()?,
        })
    }

    /// `- 5시간 한도: 0% 남음 · 53분 뒤 초기화`; nothing for a window already reset at `now_s`.
    fn line(&self, now_s: u64) -> Option<String> {
        let left_s = self.resets_at_s.checked_sub(now_s).filter(|s| *s > 0)?;
        let name = match self.minutes {
            10080 => "주간".to_owned(),
            m if m >= 60 => format!("{}시간", m / 60),
            m => format!("{m}분"),
        };
        let min = left_s.div_ceil(60);
        let after = if min >= 24 * 60 {
            format!("{}일 {}시간", min / (24 * 60), min / 60 % 24)
        } else if min >= 60 {
            format!("{}시간 {}분", min / 60, min % 60)
        } else {
            format!("{min}분")
        };
        Some(format!(
            "- {name} 한도: {}% 남음 · {after} 뒤 초기화",
            self.left_percent
        ))
    }
}

/// The usage windows of one `token_count` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    primary: Window,
    secondary: Option<Window>,
}

impl Limits {
    /// `None` where the line has no window (Codex writes `null` once the limit is hit, so the
    /// figures read before stay).
    fn read(v: &Value) -> Option<Self> {
        Some(Self {
            primary: Window::read(v.get("primary")?)?,
            secondary: v.get("secondary").and_then(Window::read),
        })
    }

    /// The windows as of `at_ms`, one line each, each starting with a newline.
    pub fn lines(&self, at_ms: u64) -> String {
        [Some(self.primary), self.secondary]
            .into_iter()
            .flatten()
            .filter_map(|w| w.line(at_ms / 1000))
            .map(|l| format!("\n{l}"))
            .collect()
    }
}

/// The texts of the blocks of type `kind` in `content`, joined by a blank line.
fn texts(content: Option<&Value>, kind: &str) -> Option<String> {
    let parts: Vec<&str> = content?
        .as_array()?
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some(kind))
        .filter_map(|b| b.get("text").and_then(Value::as_str))
        .collect();
    (!parts.is_empty()).then(|| parts.join("\n\n"))
}

impl LogFormat for Codex {
    fn dirs(&self, now: SystemTime) -> Vec<PathBuf> {
        let day = Duration::from_secs(24 * 3600);
        [now.checked_sub(day), Some(now), now.checked_add(day)]
            .into_iter()
            .flatten()
            .filter_map(day_dir)
            .map(|d| self.sessions.join(d))
            .collect()
    }

    fn kind(&self) -> &'static str {
        "codex"
    }

    /// `sessions/YYYY/MM/DD/rollout-<time>-<id>.jsonl` is session `<id>` (`codex resume <id>`),
    /// remembered with its place below `sessions` (the id alone does not give the date).
    fn remember(&self, path: &Path) -> Option<super::Remembered> {
        let rel = path.strip_prefix(&self.sessions).ok()?;
        let parts: Vec<&str> = rel
            .components()
            .map(|c| c.as_os_str().to_str())
            .collect::<Option<_>>()?;
        let log = parts.join("/");
        let id = rollout_id(parts.last()?)?;
        rollout_path(&log, &id)?;
        Some(super::Remembered { id, log: Some(log) })
    }

    fn name_ok(&self, name: &str) -> bool {
        name.len() <= 160 && name.starts_with("rollout-") && name.ends_with(".jsonl")
    }

    fn parse(&self, line: &[u8]) -> Line {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            return Line::default();
        };
        let mut out = Line::default();
        let Some(p) = v.get("payload") else {
            return out;
        };
        let ptype = p.get("type").and_then(Value::as_str);
        match v.get("type").and_then(Value::as_str) {
            Some("session_meta" | "turn_context") => {
                out.cwd = p.get("cwd").and_then(Value::as_str).map(str::to_owned);
            }
            Some("response_item") if ptype == Some("message") => {
                let content = p.get("content");
                match p.get("role").and_then(Value::as_str) {
                    Some("assistant") => out.assistant = texts(content, "output_text"),
                    Some("user") => out.user = texts(content, "input_text"),
                    _ => {}
                }
            }
            // The turn is over: answered, or stopped by the owner ([`Line::turn_end`]).
            Some("event_msg") if matches!(ptype, Some("task_complete" | "turn_aborted")) => {
                out.turn_end = true;
                out.interrupted = ptype == Some("turn_aborted");
                // A turn that failed has no reply: without this nothing says why.
                if let Some(e) = p.get("error").filter(|e| !e.is_null()) {
                    out.limit_hit = e.get("codex_error_info").and_then(Value::as_str)
                        == Some("usage_limit_exceeded");
                    let why = if out.limit_hit {
                        "Codex가 사용량 한도에 걸려 멈췄어요."
                    } else {
                        "Codex가 오류로 멈췄어요."
                    };
                    let message = e.get("message").and_then(Value::as_str).unwrap_or("");
                    out.shown = Some(format!("⚠️ {why}\n{message}"));
                }
            }
            Some("event_msg") if ptype == Some("token_count") => {
                out.limits = p.get("rate_limits").and_then(Limits::read);
            }
            Some("response_item")
                if matches!(
                    ptype,
                    Some("function_call" | "custom_tool_call" | "local_shell_call")
                ) =>
            {
                out.tools.extend(call(p));
            }
            Some("response_item")
                if matches!(ptype, Some("function_call_output" | "custom_tool_call_output")) =>
            {
                out.tools.extend(output(p));
            }
            Some("event_msg") if ptype == Some("item_completed") => {
                out.tools.extend(completed(p));
            }
            Some("event_msg") if ptype == Some("user_message") => {
                out.user = p.get("message").and_then(Value::as_str).map(str::to_owned);
            }
            Some("event_msg") if matches!(ptype, Some("error" | "stream_error" | "warning")) => {
                out.shown = p.get("message").and_then(Value::as_str).map(str::to_owned);
            }
            Some("event_msg")
                if ptype == Some("exec_command_end")
                    && p.get("source").and_then(Value::as_str) == Some("user_shell") =>
            {
                let s = |k: &str| p.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty());
                let text = s("aggregated_output").or_else(|| s("formatted_output")).map_or_else(
                    || {
                        [s("stdout"), s("stderr")]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                    str::to_owned,
                );
                let text = text.trim_matches(['\r', '\n']);
                if !text.trim().is_empty() {
                    out.shown = Some(format!("```\n{text}\n```"));
                }
            }
            _ => {}
        }
        if !out.tools.is_empty() || out.turn_end {
            out.at_ms = tools::line_ms(&v, tools::now_ms());
        }
        out
    }
}

/// A call (`function_call {name, namespace?, arguments, call_id}`, `custom_tool_call {name,
/// input, call_id}`, `local_shell_call {action.command, call_id}`). `wait` (code mode: wait
/// for a running cell) is no call of its own ([`Note::Wait`]).
fn call(p: &Value) -> Option<Note> {
    let key = tools::str_of(p, "call_id")
        .or_else(|| tools::str_of(p, "id"))?
        .to_owned();
    let name = tools::str_of(p, "name").unwrap_or("");
    let start = |tool: String, summary: Option<String>| Note::Start {
        key: key.clone(),
        tool,
        summary,
        batch: None,
    };
    match tools::str_of(p, "type") {
        Some("local_shell_call") => {
            let cmd = p.get("action").and_then(|a| a.get("command"));
            Some(start("shell".to_owned(), tools::command(cmd)))
        }
        Some("custom_tool_call") => {
            let input = tools::str_of(p, "input").unwrap_or("");
            let summary = match name {
                // Code mode: the tools the script calls, never its text.
                "exec" => tools::script_tools(input),
                "apply_patch" => tools::patch_files(input),
                _ => None,
            };
            Some(start(tools::tool_name(name), summary))
        }
        _ => {
            let raw = tools::str_of(p, "arguments").unwrap_or("");
            // Arguments are a JSON text; a huge one is not decoded (no summary).
            let args: Value = if raw.len() <= 64 * 1024 {
                serde_json::from_str(raw).unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let namespace = tools::str_of(p, "namespace");
            if name == "wait" && namespace.is_none() {
                let cell = match args.get("cell_id") {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    _ => return None,
                };
                return Some(Note::Wait { key, cell });
            }
            if let Some((server, tool)) = tools::mcp_name(name) {
                return Some(start(server, Some(tool)));
            }
            let summary = match name {
                "shell" | "exec_command" | "shell_command" | "local_shell" => {
                    tools::command(args.get("command").or_else(|| args.get("cmd")))
                }
                "apply_patch" => tools::str_of(&args, "input").and_then(tools::patch_files),
                "view_image" => tools::str_of(&args, "path").and_then(tools::file_name),
                _ => None,
            };
            let tool = match namespace {
                Some(ns) => tools::tool_name(&format!("{ns}.{name}")),
                None => tools::tool_name(name),
            };
            Some(start(tool, summary))
        }
    }
}

/// A call's output (`function_call_output` / `custom_tool_call_output {call_id, output}`):
/// whether it failed, from the start of its first text only ("Script completed ...", "Script
/// running with cell ID 7 ...", an `exit_code`, "Exit code: 1"). Never kept.
fn output(p: &Value) -> Option<Note> {
    let key = tools::str_of(p, "call_id")?.to_owned();
    let first: String = match p.get("output") {
        Some(Value::String(s)) => s.chars().take(200).collect(),
        Some(Value::Array(a)) => a
            .iter()
            .find_map(|b| b.get("text").and_then(Value::as_str))
            .map(|s| s.chars().take(200).collect())
            .unwrap_or_default(),
        _ => String::new(),
    };
    let mut ok = true;
    let mut cell = None;
    if let Some(rest) = first.strip_prefix("Script running with cell ID ") {
        let id: String = rest.chars().take_while(char::is_ascii_alphanumeric).collect();
        if !id.is_empty() {
            cell = Some(id);
        }
    } else if let Some(rest) = first.strip_prefix("Exit code: ") {
        ok = rest.trim_start().starts_with('0') && !rest.trim_start().starts_with("0x");
    } else if first.trim_start().starts_with('{') {
        // `{"output": ..., "metadata": {"exit_code": n}}` (older shells); only the start is
        // here, so the code is looked for in it.
        if let Some(at) = first.find("\"exit_code\":") {
            let n = first[at + 12..].trim_start();
            ok = n.starts_with('0') && !n[1..].starts_with(|c: char| c.is_ascii_digit());
        }
    } else {
        let line = first.lines().next().unwrap_or("").to_ascii_lowercase();
        ok = !(line.contains("failed") || line.contains("error"));
    }
    Some(Note::End { key, ok, cell })
}

/// An item logged once it is over (`event_msg item_completed {item, started_at_ms?,
/// completed_at_ms?}`): `CommandExecution {command, status, exit_code?, duration?}` (a command
/// head), `McpToolCall {server, tool, status, result.isError?}` (server and tool only),
/// `ImageView {path}` (the file's name), `Extension {kind, status}`. Messages, reasoning and
/// other items are not calls.
fn completed(p: &Value) -> Option<Note> {
    let item = p.get("item")?;
    let status = tools::str_of(item, "status");
    let started = p.get("started_at_ms").and_then(Value::as_u64);
    let ms = item
        .get("duration")
        .and_then(|d| {
            let secs = d.get("secs")?.as_u64()?;
            let nanos = d.get("nanos").and_then(Value::as_u64).unwrap_or(0);
            secs.checked_mul(1000)?.checked_add(nanos / 1_000_000)
        })
        .or_else(|| {
            let end = p.get("completed_at_ms").and_then(Value::as_u64)?;
            end.checked_sub(started?)
        });
    let failed = status == Some("failed");
    let (tool, summary, ok) = match tools::str_of(item, "type")? {
        "CommandExecution" => {
            let code_ok = item
                .get("exit_code")
                .and_then(Value::as_i64)
                .is_none_or(|c| c == 0);
            (
                "shell".to_owned(),
                tools::command(item.get("command")),
                !failed && code_ok,
            )
        }
        "McpToolCall" => {
            let server = tools::tool_name(tools::str_of(item, "server").unwrap_or(""));
            let tool = tools::str_of(item, "tool").map(tools::tool_name);
            let error = item
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(Value::as_bool)
                == Some(true);
            (server, tool, !failed && !error)
        }
        "ImageView" => (
            "view_image".to_owned(),
            tools::str_of(item, "path").and_then(tools::file_name),
            true,
        ),
        "Extension" => (
            tools::tool_name(tools::str_of(item, "kind").unwrap_or("extension")),
            None,
            !failed && item.get("failure").is_none_or(Value::is_null),
        ),
        _ => return None,
    };
    Some(Note::Done {
        tool,
        summary,
        ok,
        started_ms: started,
        ms,
    })
}
