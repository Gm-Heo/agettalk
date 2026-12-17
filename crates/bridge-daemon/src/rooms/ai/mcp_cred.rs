//! MCP run tokens of AI talk group lanes (design `ai-talk-orchestration.md` §7, PROTOCOL §13.4,
//! SEC-MCP-08, T74).
//!
//! At a lane session's start, and only when the MCP server is in effect
//! ([`feature::MCP_SERVER`]), its listener runs ([`McpCred::set_url`]) and the lane's profile has
//! `mcp:on` ([`McpProfileFlags`]), [`McpCred::issue`] makes one token in the shared
//! [`TokenRegistry`], bound to `{laneRoomId, sessionId, generation, agentId, projectId, mode,
//! allowed tools, no task, depth 0}` and expiring after [`SESSION_TOKEN_LIFETIME`] (a backstop:
//! it is revoked with its session, which has no time limit). The child
//! gets it only through [`McpEnv`] (`AGETTALK_MCP_URL`, `AGETTALK_MCP_TOKEN`, the one exception to
//! the environment rule): never argv, never a file, never a log ([`McpSession`]'s `Debug` shows no
//! value). Otherwise nothing changes for any profile: no token, no variable.
//!
//! The CLI finds the server through the lane's own command line ([`lane_mcp_args`]: Claude Code
//! `--mcp-config`, Codex `-c mcp_servers.agettalk.*`), never through its user config, so only
//! that process tries the endpoint. Gemini CLI has no such option: it gets a project settings
//! file in the lane's own room folder for the session ([`gemini`], [`McpSession::place_lane_files`]).
//! The arguments and the file hold the URL and the variable's **name**
//! only. Which shape is chosen follows the agent's `adapterKind` (outside the digest, like the
//! agent's display parts); they are only added when a token was issued, which needs the
//! profile's `mcp:on` (inside the digest). A wrong kind only makes the CLI misread these fixed,
//! secret-free arguments (refuse them, or take them as text) and find no server.
//!
//! The token is revoked when the session ends (the [`McpSession`] guard is dropped with its
//! actor, on every path), and at once on a profile change, a root change, a room or group
//! removal, a device revocation (lanes it started), the end of every AI process, a Bridge
//! shutdown, MCP switched off, and the emergency lock (**every** token of the registry, ro, rw
//! and static; the MCP layer also refuses every tool while locked).
//!
//! The orchestrator moves a session's binding to the task it dispatched ([`McpCred::bind_task`],
//! [`McpCred::clear_task`]); the identity fields never change.
//!
//! Lock order: `live` before the registry's own (leaf) mutex. Nothing here blocks, except
//! [`McpSession::place_lane_files`] (a small file, on the actor's thread).

pub mod gemini;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use bridge_pty::env::McpEnv;
use time::OffsetDateTime;

use crate::mcp::tools::{FeatureGate, Tool, feature};
use crate::mcp::{Binding, TokenRegistry};

/// A run token lives at most this long. Since 2026-12-14 (owner decision: development tasks
/// run for hours) this is no work limit any more (it was 4 hours, which cut a long run off
/// from its tools): the token lives as long as its lane session and is revoked when that ends,
/// on every path (see the module doc). The bound stays only as a backstop.
pub const SESSION_TOKEN_LIFETIME: time::Duration = time::Duration::days(3650);

/// The MCP flags of an execution profile, read at each lane start. Implemented by the daemon
/// from the stored profile (its `mcp:on` is inside the digest). An unknown profile is `false`,
/// so the default is "nothing changes". There is no read-only mode (2026-12-10): a token of an
/// `mcp:on` profile may write to its project, protected by the CLI's own permission prompts.
pub trait McpProfileFlags: Send + Sync {
    /// The profile's `mcp:on`.
    fn mcp_on(&self, profile_id: &str) -> bool;

    /// The profile's `mcp.browser` (inside the digest; design `agent-browser.md`): its lane
    /// tokens also get the browser tools while `mcp_browser` is in effect. Default: never.
    fn browser_on(&self, _profile_id: &str) -> bool {
        false
    }

    /// The profile's `mcp.desktop` (inside the digest; design `agent-desktop-vm.md`): its lane
    /// tokens also get the desktop VM tools while `mcp_desktop` is in effect. Default: never.
    fn desktop_on(&self, _profile_id: &str) -> bool {
        false
    }
}

/// Told when lane sessions lose their token, so what belongs to them goes too (the agent
/// browser's contexts, `crate::browser`). Called after `McpCred`'s own lock is released, on
/// every revocation path.
pub trait LaneSessionsEnded: Send + Sync {
    /// These `(lane room, session)` pairs ended.
    fn ended(&self, sessions: &[(String, String)]);
    /// Every lane session ended. `emergency`: the emergency lock (T74) is the reason.
    fn ended_all(&self, emergency: bool);
    /// A device was revoked; these `(lane room, session)` pairs (the lanes it started, maybe
    /// none) lost their token. Called on every device revocation. Default: [`Self::ended`].
    fn device_revoked(&self, sessions: &[(String, String)]) {
        if !sessions.is_empty() {
            self.ended(sessions);
        }
    }
}

/// Every profile `mcp:off`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMcpProfiles;

impl McpProfileFlags for NoMcpProfiles {
    fn mcp_on(&self, _profile_id: &str) -> bool {
        false
    }
}

/// What the Bridge knows of a lane when it starts it (from the group and the validated
/// `participant.start`; never a tool argument).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneMcpScope {
    pub agent_id: String,
    pub project_id: String,
    /// The CLI of the agent (its `adapterKind`), for the per-lane MCP config ([`lane_mcp_args`]).
    /// `None`: a kind without a known per-process config (`generic`): the lane gets the two
    /// variables only.
    pub cli: Option<LaneCli>,
}

/// A CLI that gets the `agettalk` MCP server for that one lane process (2026-12-11): nothing is
/// registered in the CLI's user config, so the owner's own sessions of the CLI never try the
/// endpoint without a token (HTTP 401). Checked with the CLIs' `--help`: Claude Code
/// `--mcp-config <configs...>` (JSON files or strings), Codex `-c key=value` (dotted path, TOML
/// value; marked deprecated in favour of `config.toml`, still accepted). Gemini CLI (no such
/// option; checked against its source, **not run on this PC**): a project settings file in the
/// lane's room folder for the session ([`gemini`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaneCli {
    Claude,
    Codex,
    Gemini,
}

impl LaneCli {
    /// From an agent's `adapterKind`. `None` for every other kind.
    pub fn of_kind(kind: &str) -> Option<Self> {
        match kind {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// The arguments that give one lane process the `agettalk` server at `url` (the listener's
/// `http://127.0.0.1:<port>/mcp`, already checked by [`McpEnv::new`]). **Never the token**: argv
/// is visible to other processes, so the token stays in `AGETTALK_MCP_TOKEN` and the config only
/// names it (Claude Code expands `${VAR}` in headers; Codex reads `bearer_token_env_var`).
/// Nothing in them comes from the phone or the profile; [`with_lane_mcp_args`] places them.
pub fn lane_mcp_args(cli: LaneCli, url: &str) -> Vec<String> {
    use bridge_pty::env::MCP_TOKEN_NAME;
    match cli {
        // One element with `=`: a variadic option given this way takes exactly this value, so
        // nothing after it can be read as another config.
        LaneCli::Claude => {
            let config = serde_json::json!({
                "mcpServers": {
                    "agettalk": {
                        "type": "http",
                        "url": url,
                        "headers": { "Authorization": format!("Bearer ${{{MCP_TOKEN_NAME}}}") },
                    }
                }
            });
            vec![format!("--mcp-config={config}")]
        }
        LaneCli::Codex => {
            // Quoted, so the value is a TOML string, never a guess: a JSON string of these
            // ASCII values (a checked URL, a fixed name) is a TOML basic string.
            let toml = |s: &str| serde_json::Value::from(s).to_string();
            vec![
                "-c".to_owned(),
                format!("mcp_servers.agettalk.url={}", toml(url)),
                "-c".to_owned(),
                format!(
                    "mcp_servers.agettalk.bearer_token_env_var={}",
                    toml(MCP_TOKEN_NAME)
                ),
            ]
        }
        // No launch option: [`McpSession::place_lane_files`] writes its project settings.
        LaneCli::Gemini => Vec::new(),
    }
}

/// The arguments that turn the CLI's own browser plugin off for a lane whose token has the
/// agettalk browser tools (owner decision 2026-12-17: the agent uses the Bridge's browser, whose
/// logins the Bridge fills, never a browser of its own). Claude Code: `--no-chrome` ("Turn off
/// Claude in Chrome", a flag without a value, listed by `claude --help` on the owner's PC);
/// placed before [`lane_mcp_args`]. Codex and Gemini CLI: none (no equivalent option verified).
pub fn lane_browser_args(cli: LaneCli) -> Vec<String> {
    match cli {
        LaneCli::Claude => vec!["--no-chrome".to_owned()],
        LaneCli::Codex | LaneCli::Gemini => Vec::new(),
    }
}

/// `args` with `extra` put in front, or right after the entry file when the profile runs one
/// through an interpreter (`node cli.js …`): the entry file must stay the first argument
/// (`exec_profile::classify`), and an option before it would be the interpreter's own.
pub fn with_lane_mcp_args(args: Vec<String>, has_entry: bool, extra: &[String]) -> Vec<String> {
    let at = usize::from(has_entry && !args.is_empty());
    let mut out = Vec::with_capacity(args.len() + extra.len());
    out.extend_from_slice(&args[..at]);
    out.extend_from_slice(extra);
    out.extend_from_slice(&args[at..]);
    out
}

/// One start of a lane, as [`super::AiRooms`] knows it.
#[derive(Debug, Clone, Copy)]
pub struct LaneStart<'a> {
    pub lane_room_id: &'a str,
    pub session_id: &'a str,
    pub generation: u32,
    pub profile_id: &'a str,
    /// The device that started it (device revocation).
    pub started_by: &'a str,
}

/// The tools a lane token may use: those whose switches are all in effect; the browser tools
/// only for a profile with `mcp.browser` (`browser`), the desktop VM tools only for one with
/// `mcp.desktop` (`desktop`).
pub fn allowed_tools(features: &dyn FeatureGate, browser: bool, desktop: bool) -> BTreeSet<String> {
    Tool::ALL
        .into_iter()
        .filter(|t| browser || !t.is_browser())
        .filter(|t| desktop || !t.is_desktop())
        .filter(|t| t.features().iter().all(|f| features.enabled(f)))
        .map(|t| t.name().to_owned())
        .collect()
}

#[derive(Debug, Clone)]
struct Live {
    session_id: String,
    agent_id: String,
    profile_id: String,
    started_by: String,
    /// Its token has a browser tool.
    browser: bool,
}

#[derive(Default)]
struct State {
    /// The URL of the running MCP listener; `None`: no token is made.
    url: Option<String>,
    emergency: bool,
    /// Lane room ID → its live session's token.
    live: BTreeMap<String, Live>,
}

/// See the module docs. One per Bridge, shared with the MCP server's [`TokenRegistry`].
pub struct McpCred {
    registry: Arc<TokenRegistry>,
    features: Arc<dyn FeatureGate>,
    profiles: Arc<dyn McpProfileFlags>,
    state: Mutex<State>,
    /// Set once, when the agent browser is wired (`set_sessions_ended`).
    ended: OnceLock<Arc<dyn LaneSessionsEnded>>,
}

impl fmt::Debug for McpCred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.lock();
        f.debug_struct("McpCred")
            .field("listening", &s.url.is_some())
            .field("emergency", &s.emergency)
            .field("live_sessions", &s.live.len())
            .finish_non_exhaustive()
    }
}

impl McpCred {
    pub fn new(
        registry: Arc<TokenRegistry>,
        features: Arc<dyn FeatureGate>,
        profiles: Arc<dyn McpProfileFlags>,
    ) -> Self {
        Self {
            registry,
            features,
            profiles,
            state: Mutex::new(State::default()),
            ended: OnceLock::new(),
        }
    }

    /// Who is told when lane sessions lose their token. Once; a second call is ignored.
    pub fn set_sessions_ended(&self, hook: Arc<dyn LaneSessionsEnded>) {
        let _ = self.ended.set(hook);
    }

    /// Whether `session_id` of `lane_room_id` still has its live token.
    pub fn is_live(&self, lane_room_id: &str, session_id: &str) -> bool {
        self.lock()
            .live
            .get(lane_room_id)
            .is_some_and(|l| l.session_id == session_id)
    }

    fn tell_ended(&self, sessions: &[(String, String)]) {
        if let (Some(h), false) = (self.ended.get(), sessions.is_empty()) {
            h.ended(sessions);
        }
    }

    /// The lane rooms whose live session's token has a browser tool (the agent browser keeps a
    /// chat room's shared context while one of its lanes is here).
    pub fn live_browser_lanes(&self) -> Vec<String> {
        self.lock()
            .live
            .iter()
            .filter(|(_, l)| l.browser)
            .map(|(r, _)| r.clone())
            .collect()
    }

    fn tell_ended_all(&self, emergency: bool) {
        if let Some(h) = self.ended.get() {
            h.ended_all(emergency);
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn registry(&self) -> &Arc<TokenRegistry> {
        &self.registry
    }

    /// The MCP listener's URL (`McpHandle::url`) once it runs; `None` when it stops or MCP is
    /// switched off, which revokes every token.
    pub fn set_url(&self, url: Option<String>) {
        let mut s = self.lock();
        let off = url.is_none();
        s.url = url;
        if off {
            s.live.clear();
            self.registry.revoke_all();
        }
        drop(s);
        if off {
            self.tell_ended_all(false);
        }
    }

    /// A token for this lane start, or `None` (nothing is set on the child): MCP not in effect,
    /// not listening, profile `mcp:off`, emergency lock, or the token could not be made.
    /// A previous session of the lane loses its token.
    pub fn issue(
        self: &Arc<Self>,
        start: LaneStart<'_>,
        scope: &LaneMcpScope,
    ) -> Option<McpSession> {
        if !self.features.enabled(feature::MCP_SERVER)
            || !self.profiles.mcp_on(start.profile_id)
            || scope.agent_id.is_empty()
            || scope.project_id.is_empty()
            || start.session_id.is_empty()
        {
            return None;
        }
        let allowed = allowed_tools(
            &*self.features,
            self.profiles.browser_on(start.profile_id),
            self.profiles.desktop_on(start.profile_id),
        );
        let mut replaced = None;
        let mut s = self.lock();
        let session = self.issue_locked(&mut s, start, scope, allowed, &mut replaced);
        drop(s);
        if let Some(old) = replaced {
            self.tell_ended(&[old]);
        }
        session
    }

    /// [`Self::issue`] under the lock. `replaced`: the previous session of the lane whose token
    /// went, to be told once the lock is released.
    fn issue_locked(
        self: &Arc<Self>,
        s: &mut State,
        start: LaneStart<'_>,
        scope: &LaneMcpScope,
        allowed: BTreeSet<String>,
        replaced: &mut Option<(String, String)>,
    ) -> Option<McpSession> {
        if s.emergency {
            return None;
        }
        let url = s.url.clone()?;
        *replaced = s.live.remove(start.lane_room_id).map(|old| {
            self.registry
                .revoke_session(start.lane_room_id, &old.session_id);
            (start.lane_room_id.to_owned(), old.session_id)
        });
        // Only when this token really has a browser tool (the profile's `mcp.browser` and
        // `mcp_browser` in effect now): then the CLI's own browser plugin is turned off.
        let browser = allowed
            .iter()
            .any(|n| Tool::from_name(n).is_some_and(|t| t.is_browser()));
        let binding = Binding {
            lane_room_id: start.lane_room_id.to_owned(),
            session_id: start.session_id.to_owned(),
            generation: u64::from(start.generation),
            agent_id: scope.agent_id.clone(),
            project_id: scope.project_id.clone(),
            allowed_tools: allowed,
            current_task_id: None,
            root_task_id: None,
            depth: 0,
            expires_at: OffsetDateTime::now_utc() + SESSION_TOKEN_LIFETIME,
        };
        let token = match self.registry.issue(binding) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(room = %start.lane_room_id, error = %e, "no MCP token for the lane; it starts without MCP");
                return None;
            }
        };
        let Some(env) = McpEnv::new(&url, token.expose()) else {
            self.registry.revoke_token(token.expose());
            tracing::warn!(room = %start.lane_room_id, "MCP URL has an unexpected shape; the lane starts without MCP");
            return None;
        };
        drop(token);
        let launch_args = scope
            .cli
            .map(|cli| {
                let mut a = if browser {
                    lane_browser_args(cli)
                } else {
                    Vec::new()
                };
                a.extend(lane_mcp_args(cli, &url));
                a
            })
            .unwrap_or_default();
        s.live.insert(
            start.lane_room_id.to_owned(),
            Live {
                session_id: start.session_id.to_owned(),
                agent_id: scope.agent_id.clone(),
                profile_id: start.profile_id.to_owned(),
                started_by: start.started_by.to_owned(),
                browser,
            },
        );
        Some(McpSession {
            cred: self.clone(),
            lane_room_id: start.lane_room_id.to_owned(),
            session_id: start.session_id.to_owned(),
            env: Arc::new(env),
            launch_args,
            gemini_url: (scope.cli == Some(LaneCli::Gemini)).then_some(url),
            placed: None,
        })
    }

    /// The session of `lane_room_id` that has a live token.
    pub fn session_of(&self, lane_room_id: &str) -> Option<String> {
        self.lock()
            .live
            .get(lane_room_id)
            .map(|l| l.session_id.clone())
    }

    /// The orchestrator dispatched `task_id` (tree `root_task_id`, `depth`) into this lane
    /// session. `false`: the session has no live token (nothing changed).
    pub fn bind_task(
        &self,
        lane_room_id: &str,
        session_id: &str,
        task_id: &str,
        root_task_id: &str,
        depth: u8,
    ) -> bool {
        self.set_task(
            lane_room_id,
            session_id,
            Some(task_id),
            Some(root_task_id),
            depth,
        )
    }

    /// The lane session's task ended: its token acts for no task again.
    pub fn clear_task(&self, lane_room_id: &str, session_id: &str) -> bool {
        self.set_task(lane_room_id, session_id, None, None, 0)
    }

    fn set_task(
        &self,
        lane_room_id: &str,
        session_id: &str,
        task: Option<&str>,
        root: Option<&str>,
        depth: u8,
    ) -> bool {
        let s = self.lock();
        if s.live
            .get(lane_room_id)
            .is_none_or(|l| l.session_id != session_id)
        {
            return false;
        }
        self.registry
            .set_session_task(lane_room_id, session_id, task, root, depth)
            > 0
    }

    /// The session ended (the guard's drop). Only that session's token.
    fn end_session(&self, lane_room_id: &str, session_id: &str) {
        let mut s = self.lock();
        if s.live
            .get(lane_room_id)
            .is_some_and(|l| l.session_id == session_id)
        {
            s.live.remove(lane_room_id);
        }
        self.registry.revoke_session(lane_room_id, session_id);
        drop(s);
        self.tell_ended(&[(lane_room_id.to_owned(), session_id.to_owned())]);
    }

    fn revoke_where(&self, f: impl Fn(&str, &Live) -> bool) -> usize {
        let pairs = self.revoke_where_quiet(f);
        self.tell_ended(&pairs);
        pairs.len()
    }

    /// The tokens `f` picks go; nobody is told yet (the caller tells, lock released).
    fn revoke_where_quiet(&self, f: impl Fn(&str, &Live) -> bool) -> Vec<(String, String)> {
        let mut s = self.lock();
        let gone: Vec<(String, Live)> = s
            .live
            .iter()
            .filter(|(room, l)| f(room, l))
            .map(|(r, l)| (r.clone(), l.clone()))
            .collect();
        for (room, l) in &gone {
            s.live.remove(room);
            self.registry.revoke_session(room, &l.session_id);
        }
        drop(s);
        gone.into_iter().map(|(r, l)| (r, l.session_id)).collect()
    }

    /// Root change, room deletion, group removal: the tokens of these lanes.
    pub fn revoke_rooms(&self, lane_room_ids: &[String]) -> usize {
        self.revoke_where(|room, _| lane_room_ids.iter().any(|r| r == room))
    }

    /// The profile was disabled, updated, reapproved or needs reapproval.
    pub fn revoke_profile(&self, profile_id: &str) -> usize {
        self.revoke_where(|_, l| l.profile_id == profile_id)
    }

    /// The agent left (every lane of it), including tokens not tracked as live.
    pub fn revoke_agent(&self, agent_id: &str) -> usize {
        let n = self.revoke_where(|_, l| l.agent_id == agent_id);
        self.registry.revoke_agent(agent_id);
        n
    }

    /// A revoked device: the tokens of the lanes it started. The hook is told even when it
    /// started none (`LaneSessionsEnded::device_revoked`).
    pub fn revoke_device(&self, device_id: &str) -> usize {
        let pairs = self.revoke_where_quiet(|_, l| l.started_by == device_id);
        if let Some(h) = self.ended.get() {
            h.device_revoked(&pairs);
        }
        pairs.len()
    }

    /// Every lane token (every AI process ends, shutdown).
    pub fn revoke_all(&self) -> usize {
        let mut s = self.lock();
        s.live.clear();
        let n = self.registry.revoke_all();
        drop(s);
        self.tell_ended_all(false);
        n
    }

    /// The emergency lock (T74, SEC-MCP-08): **every** token goes, lane tokens (ro and rw) and
    /// the static tokens of the shared registry alike; the MCP layer also refuses every tool
    /// while locked, and no lane token is made until it is lifted. A lane still running keeps no
    /// token after the lift (its next session gets a new one); a static token is issued again
    /// by the owner on the PC.
    pub fn on_emergency_lock(&self) -> usize {
        let mut s = self.lock();
        s.emergency = true;
        s.live.clear();
        let n = self.registry.revoke_all();
        drop(s);
        self.tell_ended_all(true);
        n
    }

    pub fn on_emergency_cleared(&self) {
        self.lock().emergency = false;
    }
}

/// The token of one lane session, alive while its actor runs. Dropping it revokes the token.
/// Not `Clone`; `Debug` shows no value.
pub struct McpSession {
    cred: Arc<McpCred>,
    lane_room_id: String,
    session_id: String,
    env: Arc<McpEnv>,
    /// [`lane_mcp_args`] of the lane's CLI; empty when it has none. No secret.
    launch_args: Vec<String>,
    /// A Gemini CLI lane: the URL its project settings name ([`Self::place_lane_files`]).
    gemini_url: Option<String>,
    /// The file placed for this session; dropped (removed) after the token is revoked.
    placed: Option<gemini::Placed>,
}

impl McpSession {
    /// Right before the spawn, in the lane's folder `cwd` (held by the launcher, checked to be
    /// the room's own): the file a CLI without a launch option reads the server from (Gemini
    /// CLI's `.gemini/settings.json`, [`gemini::place`]); nothing for the others. `false`: it
    /// could not be placed, so the lane starts without the server (the token stays, unused).
    /// Blocking (a small file): call it on the actor's thread.
    pub fn place_lane_files(&mut self, cwd: &std::path::Path) -> bool {
        let Some(url) = &self.gemini_url else {
            return true;
        };
        // A second call (none today) replaces the first file with the same bytes.
        self.placed = None;
        match gemini::place(cwd, url) {
            Ok(p) => {
                self.placed = Some(p);
                true
            }
            Err(e) => {
                tracing::warn!(room = %self.lane_room_id, error = ?e, "Gemini CLI lane: no project settings placed; it starts without the agettalk server");
                false
            }
        }
    }

    /// The two variables for the spawn.
    pub fn env(&self) -> Arc<McpEnv> {
        self.env.clone()
    }

    /// The arguments that give this lane process the server ([`lane_mcp_args`]); empty for a
    /// CLI without such an option. Placed with [`with_lane_mcp_args`].
    pub fn launch_args(&self) -> &[String] {
        &self.launch_args
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

impl fmt::Debug for McpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpSession")
            .field("lane_room_id", &self.lane_room_id)
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.cred.end_session(&self.lane_room_id, &self.session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    use bridge_pty::env::{MCP_TOKEN_NAME, MCP_URL_NAME};

    const URL: &str = "http://127.0.0.1:47123/mcp";

    struct Gate(BTreeSet<&'static str>);
    impl FeatureGate for Gate {
        fn enabled(&self, f: &str) -> bool {
            self.0.contains(f)
        }
    }

    fn gate(on: &[&'static str]) -> Arc<dyn FeatureGate> {
        Arc::new(Gate(on.iter().copied().collect()))
    }

    fn all_on() -> Arc<dyn FeatureGate> {
        use feature::*;
        gate(&[
            MCP_SERVER,
            MCP_READ,
            MCP_POST,
            DELEGATION,
            MCP_SCHEDULE_DRAFT,
            MCP_APPROVAL_REQUEST,
        ])
    }

    /// `mcp:on` for the listed profiles.
    struct Flags(Vec<&'static str>);
    impl McpProfileFlags for Flags {
        #[allow(clippy::manual_contains)] // `Vec<&'static str>::contains` needs a `'static` argument
        fn mcp_on(&self, p: &str) -> bool {
            self.0.iter().any(|x| *x == p)
        }
    }

    fn cred(features: Arc<dyn FeatureGate>, on: Vec<&'static str>) -> Arc<McpCred> {
        let c = Arc::new(McpCred::new(
            Arc::new(TokenRegistry::new()),
            features,
            Arc::new(Flags(on)),
        ));
        c.set_url(Some(URL.into()));
        c
    }

    fn start<'a>(lane: &'a str, session: &'a str, profile: &'a str) -> LaneStart<'a> {
        LaneStart {
            lane_room_id: lane,
            session_id: session,
            generation: 3,
            profile_id: profile,
            started_by: "dev-1",
        }
    }

    fn scope(agent: &str, project: &str) -> LaneMcpScope {
        LaneMcpScope {
            agent_id: agent.into(),
            project_id: project.into(),
            cli: None,
        }
    }

    fn token_of(s: &McpSession) -> String {
        let env = s.env();
        let pairs = env.pairs();
        assert_eq!(pairs[0].0, OsStr::new(MCP_URL_NAME));
        assert_eq!(pairs[1].0, OsStr::new(MCP_TOKEN_NAME));
        pairs[1].1.to_string_lossy().into_owned()
    }

    #[test]
    fn no_token_when_flags_off_profile_off_or_not_listening() {
        // Every switch off (this build).
        let c = cred(gate(&[]), vec!["a"]);
        assert!(c.issue(start("l", "s", "a"), &scope("a", "p")).is_none());
        // MCP on, profile mcp:off.
        let c = cred(all_on(), vec![]);
        assert!(c.issue(start("l", "s", "a"), &scope("a", "p")).is_none());
        // The default flags: nothing for any profile.
        let c = Arc::new(McpCred::new(
            Arc::new(TokenRegistry::new()),
            all_on(),
            Arc::new(NoMcpProfiles),
        ));
        c.set_url(Some(URL.into()));
        assert!(c.issue(start("l", "s", "a"), &scope("a", "p")).is_none());
        // Not listening.
        let c = cred(all_on(), vec!["a"]);
        c.set_url(None);
        assert!(c.issue(start("l", "s", "a"), &scope("a", "p")).is_none());
        assert!(c.registry().is_empty());
        // A URL of the wrong shape never reaches a child, and leaves no token.
        let c = cred(all_on(), vec!["a"]);
        c.set_url(Some("http://0.0.0.0:1/mcp".into()));
        assert!(c.issue(start("l", "s", "a"), &scope("a", "p")).is_none());
        assert!(c.registry().is_empty());
    }

    #[test]
    fn the_token_is_bound_to_the_lane_session() {
        let c = cred(all_on(), vec!["a"]);
        let s = c
            .issue(start("lane-1", "ses-1", "a"), &scope("a", "proj-1"))
            .unwrap();
        let b = c.registry().lookup(&token_of(&s)).unwrap();
        assert_eq!(b.lane_room_id, "lane-1");
        assert_eq!(b.session_id, "ses-1");
        assert_eq!(b.generation, 3);
        assert_eq!(b.agent_id, "a");
        assert_eq!(b.project_id, "proj-1");
        // No read-only mode (2026-12-10): an `mcp:on` profile's token may delegate.
        assert!(b.allowed_tools.contains("delegate_task"));
        assert!(b.allowed_tools.contains("ask_agent"));
        assert_eq!(
            (b.current_task_id.clone(), b.root_task_id.clone(), b.depth),
            (None, None, 0)
        );
        let left = b.expires_at - OffsetDateTime::now_utc();
        assert!(
            left <= SESSION_TOKEN_LIFETIME
                && left > SESSION_TOKEN_LIFETIME - time::Duration::minutes(1)
        );
        assert_eq!(c.session_of("lane-1").as_deref(), Some("ses-1"));
    }

    /// The tools follow the switches only: one delegation switch for every delegation tool.
    #[test]
    fn delegation_tools_follow_the_one_delegation_switch() {
        use feature::*;
        let c = cred(gate(&[MCP_SERVER, MCP_READ, MCP_POST]), vec!["a"]);
        let s = c.issue(start("l", "s", "a"), &scope("a", "p")).unwrap();
        let b = c.registry().lookup(&token_of(&s)).unwrap();
        for t in [
            "delegate_task",
            "ask_agent",
            "request_review",
            "schedule_task",
        ] {
            assert!(!b.allowed_tools.contains(t), "{t}");
        }
        assert!(b.allowed_tools.contains("send_message"));
        drop(s);
        let c = cred(
            gate(&[MCP_SERVER, MCP_READ, MCP_POST, DELEGATION]),
            vec!["a"],
        );
        let s = c.issue(start("l", "s", "a"), &scope("a", "p")).unwrap();
        let b = c.registry().lookup(&token_of(&s)).unwrap();
        for t in ["delegate_task", "ask_agent", "request_review"] {
            assert!(b.allowed_tools.contains(t), "{t}");
        }
        assert!(!b.allowed_tools.contains("schedule_task"));
    }

    #[test]
    fn revoked_on_session_end_root_change_profile_device_and_all() {
        let c = cred(all_on(), vec!["a", "b"]);
        // Session end: the guard's drop.
        let s = c.issue(start("l1", "s1", "a"), &scope("a", "p")).unwrap();
        let t = token_of(&s);
        drop(s);
        assert!(c.registry().lookup(&t).is_none());
        assert_eq!(c.session_of("l1"), None);

        // Root change / group removal.
        let s = c.issue(start("l1", "s2", "a"), &scope("a", "p")).unwrap();
        let t = token_of(&s);
        assert_eq!(c.revoke_rooms(&["l1".into()]), 1);
        assert!(c.registry().lookup(&t).is_none());
        assert!(!c.bind_task("l1", "s2", "t", "t", 0));
        drop(s);

        // Profile change.
        let s = c.issue(start("l2", "s3", "b"), &scope("b", "p")).unwrap();
        let t = token_of(&s);
        assert_eq!(c.revoke_profile("a"), 0);
        assert!(c.registry().lookup(&t).is_some());
        assert_eq!(c.revoke_profile("b"), 1);
        assert!(c.registry().lookup(&t).is_none());
        drop(s);

        // Device revocation: only lanes that device started.
        let s = c.issue(start("l3", "s4", "a"), &scope("a", "p")).unwrap();
        let t = token_of(&s);
        assert_eq!(c.revoke_device("dev-2"), 0);
        assert_eq!(c.revoke_device("dev-1"), 1);
        assert!(c.registry().lookup(&t).is_none());
        drop(s);

        // A new start of the same lane replaces the old session's token.
        let old = c.issue(start("l4", "s5", "a"), &scope("a", "p")).unwrap();
        let new = c.issue(start("l4", "s6", "a"), &scope("a", "p")).unwrap();
        assert!(c.registry().lookup(&token_of(&old)).is_none());
        // The old guard's late drop does not touch the new session.
        drop(old);
        assert!(c.registry().lookup(&token_of(&new)).is_some());

        // Agent, then everything; MCP switched off.
        assert_eq!(c.revoke_agent("a"), 1);
        assert!(c.registry().lookup(&token_of(&new)).is_none());
        let s = c.issue(start("l5", "s7", "b"), &scope("b", "p")).unwrap();
        c.revoke_all();
        assert!(c.registry().lookup(&token_of(&s)).is_none());
        let s = c.issue(start("l5", "s8", "b"), &scope("b", "p")).unwrap();
        c.set_url(None);
        assert!(c.registry().lookup(&token_of(&s)).is_none());
        assert!(c.issue(start("l5", "s9", "b"), &scope("b", "p")).is_none());
    }

    /// T74 / SEC-MCP-08: the lock revokes **every** token of the shared registry: lane tokens and
    /// a static token issued straight into the registry alike.
    #[test]
    fn emergency_lock_revokes_every_token_and_issues_none() {
        let c = cred(all_on(), vec!["a-rw"]);
        let rw = c
            .issue(start("l1", "s1", "a-rw"), &scope("a-rw", "p"))
            .unwrap();
        let ro = c
            .issue(start("l2", "s2", "a-rw"), &scope("a-rw", "p"))
            .unwrap();
        // A static token (`bridge/mcp_reg_env.rs` issues these into the same registry).
        let mut sb = crate::mcp::auth::tests::binding("a-rw", "static:a-rw");
        sb.lane_room_id = "static".into();
        let st = c.registry().issue(sb).unwrap();
        assert_eq!(c.on_emergency_lock(), 3);
        assert!(c.registry().lookup(&token_of(&rw)).is_none());
        assert!(c.registry().lookup(&token_of(&ro)).is_none());
        assert!(c.registry().lookup(st.expose()).is_none());
        assert!(c.registry().is_empty());
        assert_eq!(c.session_of("l2"), None);
        assert!(
            c.issue(start("l3", "s3", "a-rw"), &scope("a-rw", "p"))
                .is_none()
        );
        c.on_emergency_cleared();
        assert!(
            c.issue(start("l3", "s3", "a-rw"), &scope("a-rw", "p"))
                .is_some()
        );
    }

    /// A13: two lanes of the same CLI (profile) at once get different tokens, each bound to its
    /// own project; one token never speaks for the other lane.
    #[test]
    fn concurrent_lanes_of_one_cli_get_separate_tokens() {
        let c = cred(all_on(), vec!["a"]);
        let s1 = c
            .issue(start("l1", "s1", "a"), &scope("a", "proj-1"))
            .unwrap();
        let s2 = c
            .issue(start("l2", "s2", "a"), &scope("a", "proj-2"))
            .unwrap();
        let (t1, t2) = (token_of(&s1), token_of(&s2));
        assert_ne!(t1, t2);
        let (b1, b2) = (
            c.registry().lookup(&t1).unwrap(),
            c.registry().lookup(&t2).unwrap(),
        );
        assert_eq!(
            (b1.lane_room_id.as_str(), b1.project_id.as_str()),
            ("l1", "proj-1")
        );
        assert_eq!(
            (b2.lane_room_id.as_str(), b2.project_id.as_str()),
            ("l2", "proj-2")
        );
        drop(s1);
        assert!(c.registry().lookup(&t1).is_none());
        assert!(c.registry().lookup(&t2).is_some());
    }

    #[test]
    fn bind_and_clear_task_change_only_the_task() {
        let c = cred(all_on(), vec!["a"]);
        let s = c.issue(start("l1", "s1", "a"), &scope("a", "p")).unwrap();
        let t = token_of(&s);
        let before = c.registry().lookup(&t).unwrap();
        assert!(c.bind_task("l1", "s1", "task-2", "task-1", 1));
        let b = c.registry().lookup(&t).unwrap();
        assert_eq!(b.current_task_id.as_deref(), Some("task-2"));
        assert_eq!(b.root_task_id.as_deref(), Some("task-1"));
        assert_eq!(b.depth, 1);
        assert_eq!(
            (
                &b.lane_room_id,
                &b.session_id,
                &b.agent_id,
                &b.project_id,
                &b.allowed_tools,
                b.expires_at
            ),
            (
                &before.lane_room_id,
                &before.session_id,
                &before.agent_id,
                &before.project_id,
                &before.allowed_tools,
                before.expires_at
            )
        );
        // Another session of the lane, or an unknown lane: nothing changes.
        assert!(!c.bind_task("l1", "s-other", "x", "x", 0));
        assert!(!c.bind_task("l9", "s1", "x", "x", 0));
        assert!(c.clear_task("l1", "s1"));
        let b = c.registry().lookup(&t).unwrap();
        assert_eq!(
            (b.current_task_id.clone(), b.root_task_id.clone(), b.depth),
            (None, None, 0)
        );
        drop(s);
        assert!(!c.clear_task("l1", "s1"));
    }

    /// 2026-12-11: the lane's own command line names the server; the token stays in the env.
    #[test]
    fn lane_mcp_args_per_cli_name_the_variable_never_the_token() {
        let claude = lane_mcp_args(LaneCli::Claude, URL);
        assert_eq!(claude.len(), 1);
        let json = claude[0].strip_prefix("--mcp-config=").unwrap();
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"mcpServers": {"agettalk": {
                "type": "http",
                "url": URL,
                "headers": {"Authorization": "Bearer ${AGETTALK_MCP_TOKEN}"},
            }}})
        );
        assert_eq!(
            lane_mcp_args(LaneCli::Codex, URL),
            [
                "-c",
                "mcp_servers.agettalk.url=\"http://127.0.0.1:47123/mcp\"",
                "-c",
                "mcp_servers.agettalk.bearer_token_env_var=\"AGETTALK_MCP_TOKEN\"",
            ]
        );
        assert!(lane_mcp_args(LaneCli::Gemini, URL).is_empty());
        assert_eq!(LaneCli::of_kind("claude"), Some(LaneCli::Claude));
        assert_eq!(LaneCli::of_kind("codex"), Some(LaneCli::Codex));
        assert_eq!(LaneCli::of_kind("gemini"), Some(LaneCli::Gemini));
        for other in ["generic", "Claude", "Gemini", ""] {
            assert_eq!(LaneCli::of_kind(other), None, "{other}");
        }

        // An issued session carries them; the token is in its env only, never in an argument.
        let c = cred(all_on(), vec!["a"]);
        for (cli, want) in [
            (Some(LaneCli::Claude), lane_mcp_args(LaneCli::Claude, URL)),
            (Some(LaneCli::Codex), lane_mcp_args(LaneCli::Codex, URL)),
            (Some(LaneCli::Gemini), vec![]),
            (None, vec![]),
        ] {
            let mut sc = scope("a", "p");
            sc.cli = cli;
            let s = c.issue(start("l1", "s1", "a"), &sc).unwrap();
            let t = token_of(&s);
            assert_eq!(s.launch_args(), want.as_slice());
            assert!(s.launch_args().iter().all(|a| !a.contains(&t)));
            assert!(!format!("{s:?}").contains("mcp-config"));
            drop(s);
        }
    }

    /// A Gemini CLI lane: its project settings are placed in the lane's folder for the session,
    /// hold no token, and go when the session ends (after its token). Other CLIs place nothing.
    #[test]
    fn a_gemini_lane_gets_its_settings_file_for_the_session_only() {
        // A private folder below `AGETTALK_TEST_ROOT`, deleted when `t` is dropped.
        let t = bridge_storage::test_support::TestRoot::new();
        let lane = t.path().join("lane");
        std::fs::create_dir_all(&lane).unwrap();
        let file = lane.join(gemini::DIR).join(gemini::FILE);
        let c = cred(all_on(), vec!["a"]);

        let mut sc = scope("a", "p");
        sc.cli = Some(LaneCli::Claude);
        let mut s = c.issue(start("l1", "s1", "a"), &sc).unwrap();
        assert!(s.place_lane_files(&lane));
        assert!(!lane.join(gemini::DIR).exists());
        drop(s);

        sc.cli = Some(LaneCli::Gemini);
        let mut s = c.issue(start("l1", "s2", "a"), &sc).unwrap();
        let tok = token_of(&s);
        assert!(s.place_lane_files(&lane));
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(bytes, gemini::project_settings(URL));
        assert!(!String::from_utf8_lossy(&bytes).contains(&tok));
        assert!(!format!("{s:?}").contains("47123"));
        drop(s);
        assert!(c.registry().lookup(&tok).is_none());
        assert!(!file.exists() && !lane.join(gemini::DIR).exists());
    }

    #[test]
    fn lane_mcp_args_go_first_or_right_after_the_entry_file() {
        let extra = vec!["--mcp-config=x".to_owned()];
        let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            with_lane_mcp_args(args(&["--model", "m", "--"]), false, &extra),
            ["--mcp-config=x", "--model", "m", "--"]
        );
        // `node cli.js …`: the entry file stays first (`exec_profile::classify`).
        assert_eq!(
            with_lane_mcp_args(args(&["C:/x/cli.js", "--model", "m"]), true, &extra),
            ["C:/x/cli.js", "--mcp-config=x", "--model", "m"]
        );
        assert_eq!(with_lane_mcp_args(vec![], true, &extra), extra);
        assert_eq!(with_lane_mcp_args(args(&["a"]), false, &[]), ["a"]);
    }

    #[test]
    fn debug_output_carries_no_token() {
        let c = cred(all_on(), vec!["a"]);
        let s = c.issue(start("l1", "s1", "a"), &scope("a", "p")).unwrap();
        let t = token_of(&s);
        for shown in [
            format!("{s:?}"),
            format!("{c:?}"),
            format!("{:?}", s.env()),
            format!("{:?}", c.registry()),
        ] {
            assert!(!shown.contains(&t), "{shown}");
            assert!(!shown.contains("47123"), "{shown}");
        }
    }

    /// The browser tools: only a profile with `mcp.browser`, only while `mcp_browser` is on.
    #[test]
    fn browser_tools_only_for_browser_profiles() {
        struct Browser;
        impl McpProfileFlags for Browser {
            fn mcp_on(&self, _: &str) -> bool {
                true
            }
            fn browser_on(&self, p: &str) -> bool {
                p == "web"
            }
        }
        let with = |features: Arc<dyn FeatureGate>, profile: &str| {
            let c = Arc::new(McpCred::new(
                Arc::new(TokenRegistry::new()),
                features,
                Arc::new(Browser),
            ));
            c.set_url(Some(URL.into()));
            let s = c.issue(start("l", "s", profile), &scope("a", "p")).unwrap();
            let b = c.registry().lookup(&token_of(&s)).unwrap();
            b.allowed_tools
                .iter()
                .filter(|t| t.starts_with("browser_"))
                .count()
        };
        let mut on = vec![
            feature::MCP_SERVER,
            feature::MCP_READ,
            feature::MCP_POST,
            feature::MCP_BROWSER,
        ];
        assert_eq!(with(gate(&on), "web"), 15);
        assert_eq!(with(gate(&on), "plain"), 0);
        // Claude's own browser plugin is off exactly when the token has the browser tools
        // (owner decision 2026-12-17); before the MCP config, which keeps its one element.
        let args = |features: Arc<dyn FeatureGate>, profile: &str, cli: LaneCli| {
            let c = Arc::new(McpCred::new(
                Arc::new(TokenRegistry::new()),
                features,
                Arc::new(Browser),
            ));
            c.set_url(Some(URL.into()));
            let mut sc = scope("a", "p");
            sc.cli = Some(cli);
            c.issue(start("l", "s", profile), &sc)
                .unwrap()
                .launch_args()
                .to_vec()
        };
        let mut want = vec!["--no-chrome".to_owned()];
        want.extend(lane_mcp_args(LaneCli::Claude, URL));
        assert_eq!(args(gate(&on), "web", LaneCli::Claude), want);
        assert_eq!(
            args(gate(&on), "plain", LaneCli::Claude),
            lane_mcp_args(LaneCli::Claude, URL)
        );
        assert_eq!(
            args(gate(&on), "web", LaneCli::Codex),
            lane_mcp_args(LaneCli::Codex, URL)
        );
        assert!(lane_browser_args(LaneCli::Gemini).is_empty());
        on.pop();
        assert_eq!(with(gate(&on), "web"), 0);
        assert_eq!(
            args(gate(&on), "web", LaneCli::Claude),
            lane_mcp_args(LaneCli::Claude, URL),
            "no browser tool issued: no --no-chrome"
        );
        // The default flags never give them.
        assert!(!NoMcpProfiles.browser_on("web"));
    }

    /// Every revocation path tells the hook, after the lock is released (the hook calls back
    /// into `is_live`, which would deadlock otherwise).
    #[test]
    fn revocations_tell_the_sessions_ended_hook() {
        #[derive(Default)]
        struct Hook {
            cred: OnceLock<std::sync::Weak<McpCred>>,
            seen: Mutex<Vec<String>>,
        }
        impl LaneSessionsEnded for Hook {
            fn ended(&self, sessions: &[(String, String)]) {
                let c = self.cred.get().unwrap().upgrade().unwrap();
                for (l, s) in sessions {
                    assert!(!c.is_live(l, s));
                    self.seen.lock().unwrap().push(format!("{l}/{s}"));
                }
            }
            fn ended_all(&self, emergency: bool) {
                self.seen.lock().unwrap().push(format!("all:{emergency}"));
            }
        }
        let c = cred(all_on(), vec!["a"]);
        let hook = Arc::new(Hook::default());
        hook.cred.set(Arc::downgrade(&c)).unwrap();
        c.set_sessions_ended(hook.clone());
        let take = || std::mem::take(&mut *hook.seen.lock().unwrap());

        let s = c.issue(start("l1", "s1", "a"), &scope("a", "p")).unwrap();
        assert!(c.is_live("l1", "s1"));
        drop(s);
        assert_eq!(take(), ["l1/s1"]);
        // A new session of the lane ends the old one.
        let s1 = c.issue(start("l1", "s2", "a"), &scope("a", "p")).unwrap();
        let s2 = c.issue(start("l1", "s3", "a"), &scope("a", "p")).unwrap();
        assert_eq!(take(), ["l1/s2"]);
        assert_eq!(c.revoke_rooms(&["l1".into()]), 1);
        assert_eq!(take(), ["l1/s3"]);
        drop((s1, s2));
        take();
        let _s = c.issue(start("l2", "s4", "a"), &scope("a", "p")).unwrap();
        assert_eq!(c.revoke_profile("a"), 1);
        assert_eq!(take(), ["l2/s4"]);
        // A device revocation (by default: the lanes it started end).
        let _s = c.issue(start("l3", "s5", "a"), &scope("a", "p")).unwrap();
        assert_eq!(c.revoke_device("dev-1"), 1);
        assert_eq!(take(), ["l3/s5"]);
        c.revoke_all();
        assert_eq!(take(), ["all:false"]);
        c.on_emergency_lock();
        assert_eq!(take(), ["all:true"]);
        c.on_emergency_cleared();
        c.set_url(None);
        assert_eq!(take(), ["all:false"]);
    }
}
