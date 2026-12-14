//! The running work of a lane's current turn (2026-12-14, owner: "like the Claude app"): the
//! tool calls its tied session log shows, as a short list for the phone's status row
//! (`participant.activity`, PROTOCOL §12.3). Memory only: never stored, never input for anything.
//!
//! What is kept of a call is its **tool name** and a **one-line summary** made here from the
//! call's arguments: a command's first line, a file's name (never its folder), a host, a search
//! pattern, an MCP server's tool. Never a tool's output, a file's content, or an MCP call's
//! arguments. Every summary goes through [`clean`]: no control or invisible characters, the
//! first line only, words that look like a secret replaced ([`redact_words`]), at most
//! [`MAX_SUMMARY_CHARS`]. After a `secret` message (the reply source masks), summaries are
//! dropped (the name stays). The group adds the relay's redaction (live MCP tokens, completion
//! codes) before anything is sent.
//!
//! Bounds: [`MAX_ITEMS`] per lane (the oldest go, counted in `earlier`), cleared when the next
//! turn starts (a user message after a turn end). Calls whose end the log never shows (a result
//! line over `MAX_LINE_BYTES` is skipped) are closed by the turn end, and in Claude Code by the
//! next assistant message (its calls all end before the CLI goes on).
//!
//! Record shapes (checked against the owner's logs, 2026-12-14; see `claude.rs` and `codex.rs`
//! for which lines give which [`Note`]).

use std::collections::VecDeque;

use serde_json::Value;

/// Calls kept per lane (newest).
pub const MAX_ITEMS: usize = 30;
/// A summary's length (characters, `…` included).
pub const MAX_SUMMARY_CHARS: usize = 80;
/// A tool name's length (ASCII letters, digits, `_`, `.`, `-`).
pub const MAX_TOOL_CHARS: usize = 40;
/// A call id from the log, as a key here (longer ones are cut; never sent).
const MAX_KEY: usize = 128;
/// Code-mode cells and `wait` calls remembered (Codex).
const MAX_CELLS: usize = 32;
/// A log time farther than this from the Bridge's clock is not used.
const TS_PAST_MS: u64 = 7 * 24 * 3600 * 1000;
const TS_FUTURE_MS: u64 = 24 * 3600 * 1000;
/// A duration sent is at most this (the phone refuses more: PROTOCOL §12.3).
pub const MAX_MS: u64 = 7 * 24 * 3600 * 1000;

/// What one log line says about tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// A call starts. `batch`: the assistant message it is part of (Claude Code), whose calls
    /// all end before the next message.
    Start {
        key: String,
        tool: String,
        summary: Option<String>,
        batch: Option<String>,
    },
    /// Codex's `wait` for a code-mode cell: not listed; its end may end the cell's call.
    Wait { key: String, cell: String },
    /// A call's result. `cell`: it gave back control while still running in that code-mode cell.
    End {
        key: String,
        ok: bool,
        cell: Option<String>,
    },
    /// A call logged once, when it is over (Codex `item_completed`).
    Done {
        tool: String,
        summary: Option<String>,
        ok: bool,
        started_ms: Option<u64>,
        ms: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolState {
    Running,
    Done,
    Failed,
}

impl ToolState {
    pub fn as_str(self) -> &'static str {
        match self {
            ToolState::Running => "running",
            ToolState::Done => "done",
            ToolState::Failed => "failed",
        }
    }
}

/// One call as the phone gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolItem {
    /// `t<n>`, made by the Bridge (never the CLI's id).
    pub id: String,
    pub tool: String,
    pub summary: Option<String>,
    pub state: ToolState,
    /// Unix ms (the log's time when it has a sane one, else when it was read).
    pub started_ms: u64,
    /// How long it took, once over.
    pub ms: Option<u64>,
}

struct Entry {
    n: u64,
    key: Option<String>,
    batch: Option<String>,
    item: ToolItem,
}

/// The current turn's calls of one reply source.
#[derive(Default)]
pub struct ToolLog {
    items: VecDeque<Entry>,
    /// Calls of this turn no longer kept ([`MAX_ITEMS`]).
    earlier: u32,
    next: u64,
    /// Codex `wait` calls: key → cell.
    waits: VecDeque<(String, String)>,
    /// Codex code-mode cells still running: cell → entry.
    cells: VecDeque<(String, u64)>,
    turn_open: bool,
    changed: bool,
}

impl ToolLog {
    /// A user message (a text the CLI was given): the first after a turn end starts a new list.
    pub fn user_text(&mut self) {
        if !self.turn_open {
            if !self.items.is_empty() || self.earlier > 0 {
                self.changed = true;
            }
            self.items.clear();
            self.waits.clear();
            self.cells.clear();
            self.earlier = 0;
        }
        self.turn_open = true;
    }

    /// The turn ended: calls still open are closed (`Failed` if it was interrupted).
    pub fn turn_end(&mut self, interrupted: bool, at_ms: u64) {
        let state = if interrupted {
            ToolState::Failed
        } else {
            ToolState::Done
        };
        for e in self.items.iter_mut() {
            if e.item.state == ToolState::Running {
                close(&mut e.item, state, at_ms);
                self.changed = true;
            }
        }
        self.waits.clear();
        self.cells.clear();
        self.turn_open = false;
    }

    /// One note of a line read at `at_ms` (the line's time or the Bridge's). `masked`: after a
    /// secret, no summary is kept.
    pub fn note(&mut self, note: Note, at_ms: u64, masked: bool) {
        match note {
            Note::Start {
                key,
                tool,
                summary,
                batch,
            } => {
                self.turn_open = true;
                if let Some(b) = &batch {
                    // A new assistant message: the earlier ones' calls are over.
                    for e in self.items.iter_mut() {
                        if e.item.state == ToolState::Running
                            && e.batch.as_ref().is_some_and(|x| x != b)
                        {
                            close(&mut e.item, ToolState::Done, at_ms);
                        }
                    }
                }
                self.push(
                    Some(key),
                    batch,
                    tool,
                    summary,
                    masked,
                    ToolState::Running,
                    at_ms,
                    None,
                );
            }
            Note::Wait { key, cell } => {
                bounded_push(&mut self.waits, (cut(&key), cut(&cell)));
            }
            Note::End { key, ok, cell } => {
                let key = cut(&key);
                if let Some(i) = self.waits.iter().position(|(k, _)| *k == key) {
                    let (_, c) = self.waits.remove(i).unwrap_or_default();
                    if cell.is_none()
                        && let Some(j) = self.cells.iter().position(|(x, _)| *x == c)
                    {
                        let (_, n) = self.cells.remove(j).unwrap_or_default();
                        self.close_n(n, ok, at_ms);
                    }
                    return;
                }
                let Some(e) = self
                    .items
                    .iter()
                    .find(|e| e.key.as_deref() == Some(key.as_str()))
                else {
                    return;
                };
                let n = e.n;
                match cell {
                    Some(c) => bounded_push(&mut self.cells, (cut(&c), n)),
                    None => self.close_n(n, ok, at_ms),
                }
            }
            Note::Done {
                tool,
                summary,
                ok,
                started_ms,
                ms,
            } => {
                self.turn_open = true;
                // The log's numbers: a duration within [`MAX_MS`], a start near the line's time.
                let ms = ms.map(|m| m.min(MAX_MS));
                let started = started_ms
                    .filter(|s| s.abs_diff(at_ms) <= TS_FUTURE_MS)
                    .or_else(|| ms.map(|m| at_ms.saturating_sub(m)))
                    .unwrap_or(at_ms);
                let ms = ms.or(Some(at_ms.saturating_sub(started).min(MAX_MS)));
                let state = if ok {
                    ToolState::Done
                } else {
                    ToolState::Failed
                };
                self.push(None, None, tool, summary, masked, state, started, ms);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        key: Option<String>,
        batch: Option<String>,
        tool: String,
        summary: Option<String>,
        masked: bool,
        state: ToolState,
        started_ms: u64,
        ms: Option<u64>,
    ) {
        self.next += 1;
        let n = self.next;
        self.items.push_back(Entry {
            n,
            key: key.map(|k| cut(&k)),
            batch: batch.map(|b| cut(&b)),
            item: ToolItem {
                id: format!("t{n}"),
                tool,
                summary: if masked { None } else { summary },
                state,
                started_ms,
                ms,
            },
        });
        while self.items.len() > MAX_ITEMS {
            self.items.pop_front();
            self.earlier = self.earlier.saturating_add(1);
        }
        self.changed = true;
    }

    fn close_n(&mut self, n: u64, ok: bool, at_ms: u64) {
        if let Some(e) = self.items.iter_mut().find(|e| e.n == n)
            && e.item.state == ToolState::Running
        {
            let state = if ok {
                ToolState::Done
            } else {
                ToolState::Failed
            };
            close(&mut e.item, state, at_ms);
            self.changed = true;
        }
    }

    /// The list and how many earlier calls of the turn are not in it, once after each change.
    pub fn take(&mut self) -> Option<(Vec<ToolItem>, u32)> {
        if !std::mem::take(&mut self.changed) {
            return None;
        }
        Some((
            self.items.iter().map(|e| e.item.clone()).collect(),
            self.earlier,
        ))
    }
}

fn close(item: &mut ToolItem, state: ToolState, at_ms: u64) {
    item.state = state;
    item.ms = Some(at_ms.saturating_sub(item.started_ms).min(MAX_MS));
}

fn bounded_push<T>(q: &mut VecDeque<T>, v: T) {
    q.push_back(v);
    while q.len() > MAX_CELLS {
        q.pop_front();
    }
}

/// At most [`MAX_KEY`] bytes (on a character boundary).
fn cut(s: &str) -> String {
    head(s, MAX_KEY).to_owned()
}

/// The first `max` bytes of `s` at most, on a character boundary.
fn head(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A line's `timestamp` (RFC 3339) as Unix ms, if it is within a week before and a day after
/// `now_ms` (a log time is the CLI's; one far off is not used).
pub fn line_ms(v: &Value, now_ms: u64) -> Option<u64> {
    let s = v.get("timestamp")?.as_str()?;
    if s.len() > 40 {
        return None;
    }
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    let ms = u64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok()?;
    (ms + TS_PAST_MS >= now_ms && ms <= now_ms + TS_FUTURE_MS).then_some(ms)
}

/// The Bridge's clock, Unix ms.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A tool name: ASCII letters, digits, `_`, `.`, `-` only, at most [`MAX_TOOL_CHARS`]; `tool`
/// when nothing is left.
pub fn tool_name(s: &str) -> String {
    let t: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(MAX_TOOL_CHARS)
        .collect();
    if t.is_empty() { "tool".to_owned() } else { t }
}

/// `mcp__<server>__<tool>` as (server, tool). A plugin's server `plugin_<p>_<p>` is `<p>`.
pub fn mcp_name(name: &str) -> Option<(String, String)> {
    let (server, tool) = name.strip_prefix("mcp__")?.split_once("__")?;
    let mut server = server.strip_prefix("plugin_").unwrap_or(server);
    // `plugin_aseprite_aseprite`: the plugin and its server have one name.
    if let Some((a, b)) = server.split_once('_')
        && a == b
    {
        server = a;
    }
    Some((tool_name(server), tool_name(tool)))
}

/// The name of the file `path` names (its last part; never a folder).
pub fn file_name(path: &str) -> Option<String> {
    let last = path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()?;
    clean(last)
}

/// The host of a URL (no user, no path).
pub fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit('@').next()?;
    clean(host)
}

/// Words of a command that look like a secret, replaced by `***`: the word after `Bearer`,
/// `--password`, `--token`, `--user` and the like (`-u` when it is `name:password`); the value of
/// an `Authorization`, `Cookie`, `*-Key` or `*-Token` header (its scheme word stays; a quoted
/// header is hidden up to its quote); `NAME=value` and `NAME = value` when the name says token,
/// key, secret, password, auth, credential, cookie or session, also each pair of a URL's query;
/// a JSON string under such a key; a URL's user part; a known token prefix (`sk-`, `ghp_`,
/// `github_pat_`, `xox`, `AKIA`, `glpat-`, `eyJ`); and any long word of letters and digits only
/// (32 or more, with both). It hides too much rather than too little. Defence in depth: the
/// relay's own redaction runs too.
pub fn redact_words(s: &str) -> String {
    const AFTER: [&str; 7] = [
        "bearer",
        "--token",
        "--password",
        "--pass",
        "--secret",
        "--api-key",
        "--user",
    ];
    const SCHEMES: [&str; 11] = [
        "bearer",
        "basic",
        "token",
        "apikey",
        "api-key",
        "digest",
        "bot",
        "key",
        "oauth",
        "negotiate",
        "splunk",
    ];
    const PREFIXES: [&str; 8] = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xox",
        "AKIA",
        "glpat-",
        "eyJ",
    ];
    let s = redact_json(s);
    let mut out: Vec<String> = Vec::new();
    // The next word is a secret; `header`: it may be a scheme word first.
    let mut hide_next = false;
    let mut header = false;
    // The quote a secret header was opened in, and the one whose closing ends the dropping.
    let mut opened: Option<char> = None;
    let mut until: Option<char> = None;
    // The last word named a secret (`$env:API_KEY = "v"`); it was `-u`.
    let mut named = false;
    let mut after_u = false;
    for w in s.split(' ') {
        if let Some(q) = until {
            if w.contains(q) {
                until = None;
            }
            continue;
        }
        let bare = w.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '(' | ')' | ','));
        if bare.is_empty() {
            out.push(w.to_owned());
            continue;
        }
        let lower = bare.to_ascii_lowercase();
        let was_named = std::mem::replace(&mut named, names_secret(&lower));
        let was_u = std::mem::replace(&mut after_u, bare == "-u");
        if hide_next {
            if AFTER.contains(&lower.as_str()) || (header && SCHEMES.contains(&lower.as_str())) {
                out.push(w.to_owned());
                continue;
            }
            out.push("***".to_owned());
            hide_next = false;
            header = false;
            until = match opened.take() {
                Some(q) => (!w.contains(q)).then_some(q),
                None => open_quote(w),
            };
            continue;
        }
        if was_u && bare.contains(':') {
            out.push("***".to_owned());
            until = open_quote(w);
            continue;
        }
        if bare.len() > 2 && bare.starts_with("-u") && bare.contains(':') {
            out.push("-u***".to_owned());
            until = open_quote(w);
            continue;
        }
        // `$env:API_KEY = "v"`: the `=` on its own, or before the value.
        if was_named && let Some(value) = w.strip_prefix('=') {
            if value.is_empty() {
                out.push(w.to_owned());
                hide_next = true;
            } else {
                out.push("=***".to_owned());
                until = open_quote(value);
            }
            continue;
        }
        if let Some((name, value)) = secret_header(bare) {
            let quote = w.chars().next().filter(|c| matches!(c, '"' | '\''));
            let quote = quote.filter(|q| w.matches(*q).count() == 1);
            if value.is_empty() || SCHEMES.contains(&value.to_ascii_lowercase().as_str()) {
                out.push(w.to_owned());
                hide_next = true;
                header = true;
                opened = quote;
            } else {
                out.push(format!("{name}:***"));
                until = quote;
            }
            continue;
        }
        let word = if let Some((name, value)) = w.split_once('=')
            && !name.contains(['?', '&'])
            && !name.contains("://")
            && (names_secret(&name.to_ascii_lowercase()) || name.ends_with("--user"))
        {
            let name = name.trim_start_matches(['"', '\'', '`', '(', ',']);
            if value.is_empty() {
                hide_next = true;
                w.to_owned()
            } else {
                until = open_quote(value);
                format!("{name}=***")
            }
        } else if let Some((scheme, rest)) = bare.split_once("://")
            && rest.split('/').next().is_some_and(|a| a.contains('@'))
        {
            let host = rest.split('/').next().and_then(|a| a.rsplit('@').next());
            format!("{scheme}://***@{}", host.unwrap_or(""))
        } else if let Some(pairs) = redact_pairs(bare) {
            pairs
        } else if PREFIXES
            .iter()
            .any(|p| bare.starts_with(p) && bare.len() >= p.len() + 12)
            || (bare.len() >= 32
                && bare
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '='))
                && bare.chars().any(|c| c.is_ascii_digit())
                && bare.chars().any(|c| c.is_ascii_alphabetic()))
        {
            "***".to_owned()
        } else {
            w.to_owned()
        };
        hide_next |= AFTER.contains(&lower.as_str());
        out.push(word);
    }
    out.join(" ")
}

/// Whether a (lowercase) name says it holds a secret.
fn names_secret(name: &str) -> bool {
    const NAMES: [&str; 9] = [
        "token",
        "key",
        "secret",
        "pass",
        "pwd",
        "auth",
        "credential",
        "cookie",
        "session",
    ];
    NAMES.iter().any(|n| name.contains(n))
}

/// The quote `value` opens and does not close.
fn open_quote(value: &str) -> Option<char> {
    let q = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    (value.matches(q).count() == 1).then_some(q)
}

/// `Name:value` of a header that carries a secret (`value` may be empty).
fn secret_header(word: &str) -> Option<(&str, &str)> {
    let (before, value) = word.split_once(':')?;
    let start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .map_or(0, |i| {
            i + before[i..].chars().next().map_or(1, char::len_utf8)
        });
    let (prefix, name) = before.split_at(start);
    // `SECRET=my-token:x` is an assignment, not a header.
    if prefix.contains('=') && names_secret(&prefix.to_ascii_lowercase()) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let secret = [
        "authorization",
        "token",
        "secret",
        "password",
        "apikey",
        "api_key",
        "cookie",
    ]
    .iter()
    .any(|n| lower.contains(n))
        || ["-key", "_key", "-auth"].iter().any(|n| lower.ends_with(n));
    secret.then_some((name, value))
}

/// The `name=value` pairs of a word with a query (`?a=1&token=x`), secret-named values hidden.
/// `None` when there is nothing to hide.
fn redact_pairs(word: &str) -> Option<String> {
    if !word.contains(['?', '&']) {
        return None;
    }
    let mut hidden = false;
    let out: String = word
        .split_inclusive(['?', '&', ';', '#'])
        .map(|part| {
            let body = part.trim_end_matches(['?', '&', ';', '#']);
            match body.split_once('=') {
                Some((name, v)) if !v.is_empty() && names_secret(&name.to_ascii_lowercase()) => {
                    hidden = true;
                    format!("{name}=***{}", &part[body.len()..])
                }
                _ => part.to_owned(),
            }
        })
        .collect();
    hidden.then_some(out)
}

/// The values under a secret-named quoted key (`{"password":"x"}`, also with `\"`), hidden.
fn redact_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut done = 0;
    for (at, _) in s.match_indices(':') {
        if at < done {
            continue;
        }
        let key = s[..at].trim_end();
        let Some(key) = key.strip_suffix(['"', '\'']) else {
            continue;
        };
        let key = key.strip_suffix('\\').unwrap_or(key);
        let start = key
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .map_or(0, |i| i + key[i..].chars().next().map_or(1, char::len_utf8));
        if !key[..start].ends_with(['"', '\'']) || !names_secret(&key[start..].to_ascii_lowercase())
        {
            continue;
        }
        let rest = s[at + 1..].trim_start();
        let from = s.len() - rest.len();
        let (open, end) = if let Some(q) = ["\\\"", "\"", "'"]
            .into_iter()
            .find(|q| rest.starts_with(q))
        {
            // To the closing quote (not an escaped one), or to the end.
            let body = &rest[q.len()..];
            let close = body
                .match_indices(q)
                .find(|(i, _)| q.len() > 1 || !body[..*i].ends_with('\\'))
                .map_or(body.len(), |(i, _)| i);
            (from + q.len(), from + q.len() + close)
        } else {
            let close = rest.find([' ', ',', '}', ']']).unwrap_or(rest.len());
            (from, from + close)
        };
        if end == open {
            continue;
        }
        out.push_str(&s[done..open]);
        out.push_str("***");
        done = end;
    }
    out.push_str(&s[done..]);
    out
}

/// A summary: no control or invisible characters, the first line that is not blank, spaces
/// folded, secrets replaced ([`redact_words`]), at most [`MAX_SUMMARY_CHARS`] (`…` at a cut).
/// `None` when nothing is left.
pub fn clean(s: &str) -> Option<String> {
    // Only the start is looked at (a long command or text is cut anyway).
    let s = bridge_pty::converter::sanitize_text(head(s, 4096));
    let line = s.lines().map(str::trim).find(|l| !l.is_empty())?;
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let line = redact_words(&line);
    if line.chars().count() <= MAX_SUMMARY_CHARS {
        return Some(line);
    }
    let short: String = line.chars().take(MAX_SUMMARY_CHARS - 1).collect();
    let mut short = short.trim_end().to_owned();
    short.push('…');
    Some(short)
}

/// The string field `k` of `v`.
pub fn str_of<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// A command given as a string or as argv (the last element: `bash -lc <script>`,
/// `powershell -Command <script>`), as a summary.
pub fn command(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => clean(s),
        Value::Array(a) => a.last().and_then(Value::as_str).and_then(clean),
        _ => None,
    }
}

/// The files an `apply_patch` names (`*** Add File: a/b.rs` ...), by name, at most three.
pub fn patch_files(patch: &str) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    for line in patch.lines().take(10_000) {
        let path = ["*** Add File: ", "*** Update File: ", "*** Delete File: "]
            .iter()
            .find_map(|p| line.strip_prefix(p));
        if let Some(n) = path.and_then(file_name)
            && !names.contains(&n)
        {
            names.push(n);
            if names.len() == 3 {
                break;
            }
        }
    }
    (!names.is_empty())
        .then(|| names.join(", "))
        .and_then(|s| clean(&s))
}

/// The tools a Codex code-mode script calls (`tools.exec_command(`, `tools.mcp__a__b(`), at
/// most three, as `exec_command, a.b`. Only names: never the script's text.
pub fn script_tools(script: &str) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let mut rest = head(script, 64 * 1024);
    while let Some(at) = rest.find("tools.") {
        let after = &rest[at + "tools.".len()..];
        let ident: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(80)
            .collect();
        rest = &after[ident.len()..];
        if ident.is_empty() {
            continue;
        }
        let name = match mcp_name(&ident) {
            Some((s, t)) => format!("{s}.{t}"),
            None => tool_name(&ident),
        };
        if !names.contains(&name) {
            names.push(name);
            if names.len() == 3 {
                break;
            }
        }
    }
    (!names.is_empty())
        .then(|| names.join(", "))
        .and_then(|s| clean(&s))
}
