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

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::Value;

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
        out
    }
}
