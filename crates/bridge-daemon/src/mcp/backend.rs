//! The MCP tool backend (P3e2; design `ai-talk-orchestration.md` §8, PROTOCOL §13.4): what each
//! tool of [`super::tools`] does once the transport authenticated the caller.
//!
//! * **Identity:** the token's [`Binding`] only. Delegations go to the orchestrator as
//!   [`Caller::Run`]`(`[`RunIdentity::from_binding`]`)`; nothing an argument says is an identity.
//! * **Gates, again:** the router shows and calls a tool only when its switches are on and the
//!   emergency lock is off (every tool, reads too; T74). Every tool here checks both **again**
//!   (the switches may have changed since; a direct call from another path is refused the same
//!   way): a switch off is `feature.disabled`, the lock is `emergency.locked`, and nothing is
//!   called.
//! * **Cancel safety:** each call runs as a detached task; the request only awaits its handle,
//!   so a timeout or a dropped connection never stops a commit halfway through its bookkeeping.
//! * **Secrets:** a text with a live token or a live completion code is never posted or passed
//!   on in an instruction (`message.contains_secret`); `get_messages` redacts both.
//! * **Completion:** `send_message{final:true}` needs the dispatch's `completionCode`, which the
//!   agent got only inside its task input text (T76). The proof (lane, generation, code) and the
//!   task's state are checked read-only **before** the message is posted: a refused `final` or
//!   `conditionMet` posts nothing.
//! * **Per-run rate limits** ([`RateClass`]): per `(lane, session, generation)`, per minute, on
//!   top of the transport's per-token limit. Refusals are `rate.limited` and count.
//! * **Output limits:** `get_messages` answers at most [`MAX_MESSAGES_BYTES`] of text (oldest
//!   first after `afterSeq`; `more:true` when cut). No answer carries an instruction, a path, a
//!   token or a fence.
//! * **Agent output stays data:** posted text goes to the group as a `message.agent` event and is
//!   never parsed for routing (`@x` in it starts nothing, T66); read text comes back as JSON
//!   string values, never interpreted.
//! * **Logs:** tool, code and the orchestrator's audit detail only; never text, instruction,
//!   arguments or token.
//!
//! The group and the scheduler are reached through [`GroupPort`] and [`ScheduleBackend`]; the
//! daemon wires the group's (`rooms/live/ai_rooms/group/orch_wire.rs`), P4c implements the
//! scheduler's ([`NoSchedules`] until then: `feature.disabled`). The orchestrator exists only
//! once its features are in effect ([`OrchSlot`] empty: `feature.disabled`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use bridge_rooms::challenge::sha256;
use bridge_rooms::clock::Clock;
use serde_json::{Value, json};

use super::auth::{Binding, TokenRegistry};
use super::tools::{
    ApprovalResultArgs, AskAgentArgs, DelegateTaskArgs, FeatureGate, GetMessagesArgs, SayToArgs,
    MAX_MESSAGES_LIMIT, NoArgs, RequestApprovalArgs, RequestReviewArgs, ScheduleTaskArgs,
    SendImageArgs, SendMessageArgs, TaskIdArgs, Tool, ToolBackend, ToolFuture, ToolOutcome,
};
use crate::orch::{Caller, OrchError, Orchestrator, Origin, RunIdentity, TaskRecord, TaskSpec};
use crate::pairing_http::LockProbe;

/// Text bytes of one `get_messages` answer at most (the sum of the messages' texts).
pub const MAX_MESSAGES_BYTES: usize = 32 * 1024;
/// Agents and projects listed at most.
pub const MAX_LIST_ITEMS: usize = 64;
/// The per-run rate window.
pub const RATE_WINDOW_MS: u64 = 60_000;
/// Runs the rate limiter remembers at most (the oldest windows go first; bounded memory).
pub const MAX_RATE_KEYS: usize = 1024;

/// The orchestrator, once it is built (its features in effect). Shared with the daemon's wiring.
pub type OrchSlot = Arc<OnceLock<Arc<Orchestrator>>>;

pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---- Ports ------------------------------------------------------------------------------------

/// One participant as `list_agents` shows it (no id, no path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEntry {
    pub handle: String,
    pub name: String,
    /// `participant.state.state` (`idle`, `running`, `offline`, ...).
    pub state: String,
}

/// One group message as `get_messages` returns it. `text` is data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupMessage {
    pub seq: u64,
    /// `message.user` (the owner), `message.agent` (an agent through `send_message`) or
    /// `message.output` (an agent's reply in its lane; never a screen block).
    pub kind: String,
    /// `owner`, or the posting (replying) agent's handle.
    pub from: String,
    /// `None`: a secret message or a masked reply (`redacted`), or no text.
    pub text: Option<String>,
    pub redacted: bool,
    /// An agent's ask (`message.agent` from `say_to`): the asked agent's handle.
    pub to: Option<String>,
    /// An agent's image post (`message.image` from `send_image`): its id (`text` is its
    /// caption). The image itself is never in a page.
    pub image_id: Option<String>,
    /// An image post's file relative to the room folder (design `attachments.md` §12 item 6).
    pub image_path: Option<String>,
    /// A `message.user`'s phone attachments: paths and types only, never their bytes.
    pub attachments: Vec<GroupAttachment>,
}

/// One phone attachment of a `message.user` in `get_messages` (design `attachments.md` §2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAttachment {
    /// Relative to the room folder (`uploads/…`).
    pub path: String,
    pub kind: String,
    pub mime: String,
    pub bytes: u64,
}

/// A `say_to` the group took (design `ai-talk-group.md` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SayAck {
    /// Agent-to-agent asks left for the owner's current message.
    pub remaining: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessagePage {
    pub messages: Vec<GroupMessage>,
    /// More messages after the last one returned.
    pub more: bool,
}

/// A `send_message` to post. The text is data: the port never routes it.
#[derive(Debug, Clone, Copy)]
pub struct AgentPost<'a> {
    pub caller: &'a Binding,
    pub text: &'a str,
    /// The run's own task (checked by the backend), if the message belongs to it.
    pub task_id: Option<&'a str>,
    pub is_final: bool,
}

/// What the MCP tools need of the AI talk group. Errors are wire codes.
pub trait GroupPort: Send + Sync {
    /// The participants of the caller's chat room (at most [`MAX_LIST_ITEMS`] are shown).
    fn agents(&self, caller: &Binding) -> Vec<AgentEntry>;
    /// The caller's project: its chat room's folder name (names only; the only one it has).
    fn projects(&self, caller: &Binding) -> Vec<String>;
    /// Post `post.text` to the group as the caller's agent (`message.agent`); its id.
    fn post<'a>(&'a self, post: AgentPost<'a>) -> PortFuture<'a, Result<String, &'static str>>;
    /// Messages of the caller's chat room with a sequence above `after_seq`, oldest first, at
    /// most `limit`.
    fn messages<'a>(
        &'a self,
        caller: &'a Binding,
        after_seq: u64,
        limit: usize,
    ) -> PortFuture<'a, Result<MessagePage, &'static str>>;
    /// `request_approval`: a confirm card in the group ("Bridge는 실행을 통제하지 않습니다"),
    /// stored before this answers. The owner's answer is an `agent.confirm` signature and grants
    /// nothing. Default: `feature.disabled`.
    fn confirm_card<'a>(
        &'a self,
        _caller: &'a Binding,
        _args: &'a RequestApprovalArgs,
    ) -> PortFuture<'a, Result<ConfirmAck, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
    /// `get_approval_result`: one of the **caller's own** cards (same agent, lane, session and
    /// generation); any other card is `confirm.unknown`, exactly as a card that does not exist.
    /// Default: `feature.disabled`.
    fn confirm_result<'a>(
        &'a self,
        _caller: &'a Binding,
        _card_id: &'a str,
    ) -> PortFuture<'a, Result<ConfirmStatus, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
    /// `say_to`: the caller's ask to another agent of its room, in the owner's current
    /// conversation (design `ai-talk-group.md` §6.2). Posted to the room as the caller's
    /// `message.agent{to}` and put in the folder's queue right after the agent answering now;
    /// the answer comes back to the caller as a turn of its own. The count is the Bridge's
    /// (never an argument). Default: `feature.disabled`.
    fn say_to<'a>(
        &'a self,
        _caller: &'a Binding,
        _handle: &'a str,
        _text: &'a str,
    ) -> PortFuture<'a, Result<SayAck, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
    /// `send_image`: the image file `path` of the caller's room folder, posted to the room as
    /// the caller's `message.image` (design `ai-talk-group.md` §6.3, SEC-TALK-18): read only
    /// inside the folder, an image type by its bytes, its size and dimensions in bounds, for the
    /// owner's current (not secret, not command) message, by a lane it was written to (its turn
    /// or its follow-up work), within the per-message count. Stored sealed before its event.
    /// Default: `feature.disabled`.
    fn send_image<'a>(
        &'a self,
        _caller: &'a Binding,
        _path: &'a str,
        _caption: Option<&'a str>,
    ) -> PortFuture<'a, Result<ImageAck, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
}

/// An image the group took (`send_image`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageAck {
    pub image_id: String,
}

/// A confirm card the group made (`request_approval`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmAck {
    pub card_id: String,
    /// Unix ms: the card can no longer be answered after this.
    pub expires_at_ms: u64,
}

/// A card as its asking run reads it (`get_approval_result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmStatus {
    /// `pending`, `answered`, `expired` or `cancelled`.
    pub state: &'static str,
    /// The owner's signed answer (`answered` only).
    pub answer: Option<String>,
    pub expires_at_ms: u64,
}

/// No group: nothing listed, every post or read `feature.disabled`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGroup;

impl GroupPort for NoGroup {
    fn agents(&self, _: &Binding) -> Vec<AgentEntry> {
        Vec::new()
    }
    fn projects(&self, _: &Binding) -> Vec<String> {
        Vec::new()
    }
    fn post<'a>(&'a self, _: AgentPost<'a>) -> PortFuture<'a, Result<String, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
    fn messages<'a>(
        &'a self,
        _: &'a Binding,
        _: u64,
        _: usize,
    ) -> PortFuture<'a, Result<MessagePage, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
}

/// A schedule draft the scheduler made (design §11.1: a draft only; the owner's signed card
/// activates it, never the agent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftAck {
    pub draft_id: String,
    /// Unix ms (30 minutes after it was made).
    pub expires_at_ms: u64,
}

/// `schedule_task`'s backend (P4c). The caller's agent and project come from the binding; the
/// arguments carry neither (their struct refuses them).
pub trait ScheduleBackend: Send + Sync {
    fn create_draft<'a>(
        &'a self,
        caller: &'a Binding,
        args: &'a ScheduleTaskArgs,
    ) -> PortFuture<'a, Result<DraftAck, &'static str>>;
}

/// No scheduler yet: `feature.disabled`, nothing made.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSchedules;

impl ScheduleBackend for NoSchedules {
    fn create_draft<'a>(
        &'a self,
        _: &'a Binding,
        _: &'a ScheduleTaskArgs,
    ) -> PortFuture<'a, Result<DraftAck, &'static str>> {
        Box::pin(std::future::ready(Err("feature.disabled")))
    }
}

// ---- Rate limits ------------------------------------------------------------------------------

/// What a call counts against (per run, per [`RATE_WINDOW_MS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateClass {
    /// `list_*`, `get_*`.
    Read,
    /// `send_message`, `say_to`.
    Post,
    /// `delegate_task`, `ask_agent`, `request_review` (the orchestrator also limits these to 6
    /// per minute, refused calls included; this is an outer bound).
    Delegate,
    /// `schedule_task` (the store also keeps at most 3 open drafts per run).
    Draft,
    /// `request_approval`.
    Confirm,
    /// `send_image`.
    Image,
}

impl RateClass {
    pub fn limit(self) -> usize {
        match self {
            RateClass::Read => 60,
            RateClass::Post => 20,
            RateClass::Delegate => 12,
            RateClass::Draft => 3,
            RateClass::Confirm => 3,
            RateClass::Image => 6,
        }
    }

    fn of(tool: Tool) -> Self {
        match tool {
            Tool::ListAgents
            | Tool::ListProjects
            | Tool::GetMessages
            | Tool::GetTaskStatus
            | Tool::GetTaskResult
            | Tool::GetApprovalResult => RateClass::Read,
            Tool::SendMessage | Tool::SayTo => RateClass::Post,
            Tool::DelegateTask | Tool::AskAgent | Tool::RequestReview => RateClass::Delegate,
            Tool::ScheduleTask => RateClass::Draft,
            Tool::RequestApproval => RateClass::Confirm,
            Tool::SendImage => RateClass::Image,
            // The browser tools never come here (`crate::browser`); the per-token request
            // limit of the MCP layer bounds them.
            Tool::BrowserNavigate
            | Tool::BrowserHistory
            | Tool::BrowserSnapshot
            | Tool::BrowserScreenshot
            | Tool::BrowserClick
            | Tool::BrowserFocus
            | Tool::BrowserType
            | Tool::BrowserPressKey
            | Tool::BrowserScroll
            | Tool::BrowserSelect
            | Tool::BrowserWait
            | Tool::BrowserTabs
            | Tool::BrowserClose
            | Tool::BrowserListSites
            | Tool::BrowserScript
            | Tool::BrowserFillCredential
            | Tool::DesktopScreenshot
            | Tool::DesktopClick
            | Tool::DesktopType
            | Tool::DesktopPressKey
            | Tool::DesktopScroll
            | Tool::DesktopWait
            | Tool::DesktopRun
            | Tool::DesktopJobOutput
            | Tool::DesktopJobKill
            | Tool::DesktopOpen
            | Tool::DesktopProcesses
            | Tool::DesktopProcessKill
            | Tool::DesktopFileRead
            | Tool::DesktopFileWrite
            | Tool::DesktopFileEdit
            | Tool::DesktopFileList
            | Tool::DesktopFileOp
            | Tool::DesktopWindows
            | Tool::DesktopWindow
            | Tool::DesktopUiTree
            | Tool::DesktopUiAct
            | Tool::DesktopPageRead
            | Tool::DesktopFileTransfer
            | Tool::DesktopListSites
            | Tool::DesktopFillCredential => RateClass::Read,
        }
    }
}

/// Sliding one-minute windows per `(run, class)`. One leaf mutex, held for a map operation.
#[derive(Debug, Default)]
struct RunLimiter {
    windows: Mutex<HashMap<(String, RateClass), Vec<u64>>>,
}

impl RunLimiter {
    /// `true`: admitted (and counted). A refused call counts too.
    fn admit(&self, run: &str, class: RateClass, now_ms: u64) -> bool {
        let mut g = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = |t: &u64| now_ms.saturating_sub(*t) < RATE_WINDOW_MS;
        if g.len() >= MAX_RATE_KEYS {
            g.retain(|_, v| v.iter().any(fresh));
            if g.len() >= MAX_RATE_KEYS {
                // Still full of live windows: refuse rather than grow (fail closed).
                return false;
            }
        }
        let v = g.entry((run.to_owned(), class)).or_default();
        v.retain(fresh);
        let ok = v.len() < class.limit();
        // Bounded: never more than limit + 1 entries are kept per window.
        if v.len() <= class.limit() {
            v.push(now_ms);
        }
        ok
    }
}

// ---- The backend ------------------------------------------------------------------------------

/// See the module docs. Every tool call runs as a **detached task** ([`detached`]): the request's
/// future only awaits its handle. The transport's per-call timeout or a dropped connection drops
/// that future, never the work in the middle of an orchestrator commit and its bookkeeping
/// (`complete_by_run`: commit, cache, finish; `submit`: commit, `open`), so the lock, run and
/// open-task maps stay consistent with what was committed.
pub struct OrchToolBackend {
    inner: Arc<Inner>,
}

struct Inner {
    orch: OrchSlot,
    group: Arc<dyn GroupPort>,
    schedules: Arc<dyn ScheduleBackend>,
    features: Arc<dyn FeatureGate>,
    locked: LockProbe,
    clock: Arc<dyn Clock>,
    limiter: RunLimiter,
    /// The live tokens (the MCP server's registry): text that contains one is never posted,
    /// passed on or read back (T74/T76). Unset: no token check (tests without a registry).
    tokens: OnceLock<Arc<TokenRegistry>>,
}

impl std::fmt::Debug for OrchToolBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchToolBackend")
            .field("orchestrator", &self.inner.orch.get().is_some())
            .finish_non_exhaustive()
    }
}

tokio::task_local! {
    /// What the transport holds for one MCP call while it runs (its global and per-token
    /// in-flight permits, `http.rs`). [`detached`] moves a share of it into the spawned work, so
    /// a call whose request timed out (`504`) or whose connection closed keeps counting against
    /// those limits until its work really ends: orphaned work is bounded by the in-flight limits,
    /// never unbounded.
    pub(crate) static CALL_HOLD: Arc<dyn std::any::Any + Send + Sync>;
}

/// Run `work` as its own task and await only its handle: dropping the returned future (the
/// per-call timeout, a closed connection) leaves the work running to its end. The call's
/// in-flight permits ([`CALL_HOLD`], when the transport set them) go with the work and are
/// given back only when it ends.
fn detached<F>(work: F) -> ToolFuture<'static>
where
    F: Future<Output = ToolOutcome> + Send + 'static,
{
    let hold = CALL_HOLD.try_with(Arc::clone).ok();
    let handle = tokio::spawn(async move {
        let _hold = hold;
        work.await
    });
    Box::pin(async move {
        match handle.await {
            Ok(o) => o,
            Err(_) => refuse("internal"),
        }
    })
}

/// A fixed, short text per code (never an argument or instruction).
fn text_of(code: &str) -> &'static str {
    match code {
        "feature.disabled" => "feature disabled",
        "emergency.locked" => "refused: the Bridge emergency lock is on",
        "rate.limited" => "refused: too many calls; try again in a minute",
        "history.unavailable" => "refused: the Bridge cannot record tasks now",
        "delegation.denied" => "refused by the owner's policy",
        "delegation.cycle" => "refused: that agent is already part of this task chain",
        "delegation.limit" => "refused: a delegation limit was reached",
        "lock.ancestor_holds" => "refused: a task above you holds that project's lock",
        "lock.not_holder" => "refused: handoff needs your own lock on that project",
        "task.unknown" => "no such task for this run",
        "task.already_terminal" => "the task has already ended",
        "task.not_own" => "refused: that is not this run's task",
        "proto.too_large" => "refused: too large",
        "proto.invalid" => "refused: invalid request",
        "approval.stale" => "refused: the approved action changed",
        "approval.expired" => "refused: the approval expired",
        "task.completion_code" => {
            "refused: final:true needs the completionCode given in your task's text"
        }
        "task.parent_ended" => "refused: the parent task has ended",
        "message.contains_secret" => {
            "refused: the text contains a live access token or completion code"
        }
        "confirm.unknown" => "no such card of this run",
        "confirm.limit" => "refused: too many open cards; wait for an answer first",
        "talk.no_conversation" => {
            "refused: you can ask another agent only while answering the owner's current message"
        }
        "talk.limit" => "refused: the agents' talk reached its limit for this owner message",
        "talk.busy" => "refused: your earlier say_to is still open; wait for its answer",
        "talk.stopped" => "refused: the owner stopped the agents' talk",
        "talk.unknown_agent" => "refused: no such agent in this room",
        "talk.self" => "refused: you cannot ask yourself",
        "talk.unavailable" => "refused: that agent is not running now",
        "talk.denied" => "refused: this token is not a lane of this room",
        "talk.limited" => "refused: the owner has limited you for now; you cannot ask others",
        "room.busy" => "refused: the room is busy; try again later",
        "image.no_conversation" => {
            "refused: you can post an image only for the owner's current message, once you got it"
        }
        "image.limit" => "refused: the image limit for this owner message was reached",
        "image.stopped" => "refused: the owner stopped the agents' talk for this message",
        "image.path" => {
            "refused: the path must name a file inside your room folder (no links or hard \
             links, no ..)"
        }
        "image.unreadable" => "refused: the file cannot be read",
        "image.type" => "refused: not a PNG, JPEG, GIF or WebP image",
        "image.too_large" => "refused: the image is larger than 5 MiB",
        "image.dimensions" => "refused: the image is larger than 8192 pixels a side",
        "image.denied" => "refused: this token is not a lane of this room",
        "image.limited" => "refused: the owner has limited you for now",
        "delegation.instruction_too_large" => {
            "refused: a delegated instruction must fit the owner's approval card \
             (at most 2048 bytes); shorten it"
        }
        _ => "refused",
    }
}

fn refuse(code: &'static str) -> ToolOutcome {
    ToolOutcome::error(code, text_of(code))
}

fn orch_refusal(tool: Tool, e: OrchError) -> ToolOutcome {
    // Codes and the audit detail only (both fixed strings).
    tracing::info!(
        tool = tool.name(),
        code = e.code(),
        detail = e.detail(),
        "mcp tool refused"
    );
    ToolOutcome::error(e.code(), text_of(e.code()))
}

/// Structured content and the same JSON as the text (clients that read only `content` see it).
fn answer(v: Value) -> ToolOutcome {
    let text = v.to_string();
    ToolOutcome::ok(text, Some(v))
}

/// What a run may see of a task: ids, names, state. No instruction, no path, no digest.
fn task_view(rec: &TaskRecord) -> Value {
    let mut v = json!({
        "taskId": rec.task_id,
        "rootTaskId": rec.root_task_id,
        "from": rec.from_label,
        "to": rec.to_handle,
        "project": rec.project,
        "mode": rec.mode.as_str(),
        "state": rec.state.as_str(),
        "depth": rec.depth,
        "terminal": rec.state.is_terminal(),
    });
    if let Some(p) = &rec.parent_task_id {
        v["parentTaskId"] = json!(p);
    }
    if let Some(r) = &rec.reason {
        v["reason"] = json!(r);
    }
    v
}

/// The idempotency key of a `request_review` (it has none of its own): the same target,
/// project, subject and ref in one run are one review. Each field is length-prefixed, so no two
/// different argument sets give the same input (a review of the same subject by another agent or
/// on another project is another review, never the first one's handle).
fn review_key(a: &RequestReviewArgs) -> String {
    let mut input = Vec::with_capacity(a.subject.len() + 128);
    let mut field = |s: &str| {
        input.extend_from_slice(&(s.len() as u64).to_be_bytes());
        input.extend_from_slice(s.as_bytes());
    };
    field(&a.target);
    field(&a.project);
    field(&a.subject);
    match &a.reference {
        Some(r) => {
            input.push(1);
            input.extend_from_slice(&(r.len() as u64).to_be_bytes());
            input.extend_from_slice(r.as_bytes());
        }
        None => input.push(0),
    }
    let d = sha256(&input);
    let hex: String = d[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("review-{hex}")
}

fn review_instruction(a: &RequestReviewArgs) -> String {
    match &a.reference {
        Some(r) => format!("Review request: {}\nRef: {r}", a.subject),
        None => format!("Review request: {}", a.subject),
    }
}

impl OrchToolBackend {
    pub fn new(
        orch: OrchSlot,
        group: Arc<dyn GroupPort>,
        schedules: Arc<dyn ScheduleBackend>,
        features: Arc<dyn FeatureGate>,
        locked: LockProbe,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                orch,
                group,
                schedules,
                features,
                locked,
                clock,
                limiter: RunLimiter::default(),
                tokens: OnceLock::new(),
            }),
        }
    }

    /// The MCP server's live tokens: text holding one is refused (`send_message`, instructions)
    /// or redacted (`get_messages`).
    pub fn with_tokens(self, tokens: Arc<TokenRegistry>) -> Self {
        let _ = self.inner.tokens.set(tokens);
        self
    }
}

impl Inner {
    /// Switches, the lock, the per-run rate: `Some(refusal)` before anything is touched.
    fn admit(&self, tool: Tool, caller: &Binding) -> Option<ToolOutcome> {
        if !tool.features().iter().all(|f| self.features.enabled(f)) {
            return Some(ToolOutcome::feature_disabled());
        }
        // Every tool, reads too, while the emergency lock is on (T74).
        if (self.locked)() {
            return Some(ToolOutcome::emergency_locked());
        }
        let run = RunIdentity::from_binding(caller).origin_ref();
        if !self
            .limiter
            .admit(&run, RateClass::of(tool), self.clock.unix_ms())
        {
            tracing::info!(tool = tool.name(), "mcp tool refused: per-run rate");
            return Some(refuse("rate.limited"));
        }
        None
    }

    fn orch(&self) -> Option<&Arc<Orchestrator>> {
        self.orch.get()
    }

    /// Whether `text` holds a live token or a live completion code (never posted, never passed
    /// on in an instruction).
    fn holds_secret(&self, text: &str) -> bool {
        self.tokens
            .get()
            .is_some_and(|t| t.contains_live_token(text))
            || self
                .orch()
                .is_some_and(|o| o.holds_live_completion_code(text))
    }

    /// `text` as a run may read it: live tokens and completion codes replaced.
    fn redacted(&self, text: String) -> String {
        let text = match self.tokens.get().and_then(|t| t.redact_live_tokens(&text)) {
            Some(r) => r,
            None => text,
        };
        match self.orch().and_then(|o| o.redact_completion_codes(&text)) {
            Some(r) => r,
            None => text,
        }
    }

    async fn submit(&self, tool: Tool, spec: TaskSpec) -> ToolOutcome {
        let Some(o) = self.orch() else {
            return ToolOutcome::feature_disabled();
        };
        if self.holds_secret(&spec.instruction) {
            tracing::info!(
                tool = tool.name(),
                "mcp tool refused: secret in instruction"
            );
            return refuse("message.contains_secret");
        }
        match o.submit(spec).await {
            Ok(h) => answer(json!({
                "taskId": h.task_id,
                "rootTaskId": h.root_task_id,
                "state": h.state.as_str(),
                "existing": h.existing,
            })),
            Err(e) => orch_refusal(tool, e),
        }
    }

    async fn do_send_message(&self, caller: Arc<Binding>, a: SendMessageArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::SendMessage, &caller) {
            return r;
        }
        let is_final = a.is_final == Some(true);
        // `conditionMet:true` (a monitor schedule's run, design §11.4) needs the same proof as
        // `final`: its own task and this dispatch's completion code.
        let condition = a.condition_met == Some(true);
        let proves = is_final || condition;
        // A live token or completion code is never posted to the group (anyone who reads it could
        // act as that run, or complete its task).
        if self.holds_secret(&a.text) {
            tracing::info!(tool = "send_message", "mcp tool refused: secret in text");
            return refuse("message.contains_secret");
        }
        // A task id names the run's own task only (never another run's, T76).
        let task_id = match (&a.task_id, &caller.current_task_id) {
            (Some(t), Some(own)) if t == own => Some(t.clone()),
            (Some(_), _) => return refuse("task.not_own"),
            (None, own) if proves => own.clone(),
            (None, _) => None,
        };
        // `final` ends a task, `conditionMet` speaks for one: each needs one, and the orchestrator.
        let orch = if proves {
            if task_id.is_none() {
                return refuse("task.unknown");
            }
            // `final` needs the dispatch's completion code (compared by the orchestrator, T76).
            if a.completion_code.is_none() {
                return refuse("task.completion_code");
            }
            match self.orch() {
                Some(o) => Some(o.clone()),
                None => return ToolOutcome::feature_disabled(),
            }
        } else {
            None
        };
        // The proof (lane, generation, completion code) and the task's state, read-only, before
        // anything is posted: a refused `final`/`conditionMet` posts nothing at all, so no
        // message flagged final ever stands for a task that did not end.
        if let (Some(o), Some(t)) = (&orch, &task_id) {
            let run = RunIdentity::from_binding(&caller);
            let code = a.completion_code.as_deref().unwrap_or_default();
            if let Err(e) = o.check_run_report(&run, t, code, condition, is_final).await {
                return orch_refusal(Tool::SendMessage, e);
            }
        }
        let posted = self
            .group
            .post(AgentPost {
                caller: &caller,
                text: &a.text,
                task_id: task_id.as_deref(),
                is_final,
            })
            .await;
        let message_id = match posted {
            Ok(id) => id,
            Err(code) => return refuse(code),
        };
        let mut v = json!({ "messageId": message_id });
        if let (Some(o), Some(t)) = (orch, task_id) {
            let run = RunIdentity::from_binding(&caller);
            let code = a.completion_code.as_deref().unwrap_or_default();
            // Before a `final` of the same message: that ends the run (and its code).
            if condition {
                match o.note_condition_met(&run, &t, code).await {
                    Ok(()) => v["conditionMet"] = json!(true),
                    Err(e) => {
                        let mut r = orch_refusal(Tool::SendMessage, e);
                        if let Some(Value::Object(m)) = &mut r.structured {
                            m.insert("messageId".into(), v["messageId"].clone());
                        }
                        return r;
                    }
                }
            }
            if !is_final {
                return answer(v);
            }
            match o.complete_by_run(&run, &t, code).await {
                Ok(()) => {
                    v["taskId"] = json!(t);
                    v["state"] = json!("succeeded");
                }
                // Only a change that raced in after the check above (a cancel, the run's end):
                // the message stays posted (it is data); the task did not change.
                Err(e) => {
                    let mut r = orch_refusal(Tool::SendMessage, e);
                    if let Some(Value::Object(m)) = &mut r.structured {
                        m.insert("messageId".into(), v["messageId"].clone());
                    }
                    return r;
                }
            }
        }
        answer(v)
    }

    async fn do_get_messages(&self, caller: Arc<Binding>, a: GetMessagesArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::GetMessages, &caller) {
            return r;
        }
        let limit = a
            .limit
            .unwrap_or(MAX_MESSAGES_LIMIT)
            .clamp(1, MAX_MESSAGES_LIMIT);
        let page = match self
            .group
            .messages(&caller, a.after_seq.unwrap_or(0), limit as usize)
            .await
        {
            Ok(p) => p,
            Err(code) => return refuse(code),
        };
        let mut out = Vec::new();
        let mut used = 0usize;
        let mut cut = false;
        for m in page.messages.into_iter().take(limit as usize) {
            let n = m.text.as_ref().map_or(0, String::len);
            if !out.is_empty() && used.saturating_add(n) > MAX_MESSAGES_BYTES {
                cut = true;
                break;
            }
            // One message alone over the budget: its text is left out, the entry stays.
            let (text, truncated) = if n > MAX_MESSAGES_BYTES {
                (None, true)
            } else {
                (m.text.map(|t| self.redacted(t)), false)
            };
            used = used.saturating_add(text.as_ref().map_or(0, String::len));
            let mut e = json!({
                "seq": m.seq,
                "kind": m.kind,
                "from": m.from,
            });
            match text {
                Some(t) => e["text"] = json!(t),
                None if m.redacted => e["redacted"] = json!(true),
                None => {}
            }
            if truncated {
                e["truncated"] = json!(true);
            }
            if let Some(to) = m.to {
                e["to"] = json!(to);
            }
            // An image post: its id and caption only (`text`), never the image.
            if let Some(id) = m.image_id {
                e["imageId"] = json!(id);
            }
            // Its file in the room folder (owner decision 6), a path the agent may open.
            if let Some(p) = m.image_path {
                e["path"] = json!(self.redacted(p));
            }
            // The owner's attachments: where they are, never their content.
            if !m.attachments.is_empty() {
                e["attachments"] = Value::Array(
                    m.attachments
                        .into_iter()
                        .map(|a| {
                            json!({
                                "path": self.redacted(a.path),
                                "kind": a.kind,
                                "mime": a.mime,
                                "bytes": a.bytes,
                            })
                        })
                        .collect(),
                );
            }
            out.push(e);
        }
        answer(json!({ "messages": out, "more": page.more || cut }))
    }

    async fn do_delegate(&self, caller: Arc<Binding>, a: DelegateTaskArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::DelegateTask, &caller) {
            return r;
        }
        // Delegation stays in the caller's chat room: the project is the caller's own (its
        // room's folder name, owner decision 2026-12-10).
        if a.project != caller.project_id {
            return refuse("delegation.denied");
        }
        // Every delegated task may write (`mode` is ignored: no read-only mode since
        // 2026-12-10). The owner signs its whole instruction, never a cut prefix and a hash.
        if a.instruction.len() > bridge_rooms::tasks::DELEGATION_TEXT_INSTRUCTION_BYTES {
            return refuse("delegation.instruction_too_large");
        }
        let spec = TaskSpec {
            origin: Origin::Delegation,
            caller: Caller::Run(RunIdentity::from_binding(&caller)),
            target: a.target,
            project: a.project,
            instruction: a.instruction,
            handoff: a.handoff == Some(true),
            idempotency_key: a.idempotency_key,
            max_runtime_ms: None,
        };
        self.submit(Tool::DelegateTask, spec).await
    }

    async fn do_ask(&self, caller: Arc<Binding>, a: AskAgentArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::AskAgent, &caller) {
            return r;
        }
        // Delegation stays in the caller's chat room: the project is the caller's own (its
        // room's folder name, owner decision 2026-12-10).
        if a.project != caller.project_id {
            return refuse("delegation.denied");
        }
        let spec = TaskSpec {
            origin: Origin::Delegation,
            caller: Caller::Run(RunIdentity::from_binding(&caller)),
            target: a.target,
            project: a.project,
            instruction: a.instruction,
            // Not asked for; still handed down when the caller holds the project's lock
            // (`orch::delegation`), so an ask into the caller's own project runs.
            handoff: false,
            idempotency_key: a.idempotency_key,
            max_runtime_ms: None,
        };
        self.submit(Tool::AskAgent, spec).await
    }

    async fn do_review(&self, caller: Arc<Binding>, a: RequestReviewArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::RequestReview, &caller) {
            return r;
        }
        // Delegation stays in the caller's chat room: the project is the caller's own (its
        // room's folder name, owner decision 2026-12-10).
        if a.project != caller.project_id {
            return refuse("delegation.denied");
        }
        let spec = TaskSpec {
            origin: Origin::Review,
            caller: Caller::Run(RunIdentity::from_binding(&caller)),
            idempotency_key: review_key(&a),
            instruction: review_instruction(&a),
            target: a.target,
            project: a.project,
            // As for `ask_agent`: handed down when the caller holds the project's lock.
            handoff: false,
            max_runtime_ms: None,
        };
        self.submit(Tool::RequestReview, spec).await
    }

    async fn do_task(&self, tool: Tool, caller: Arc<Binding>, a: TaskIdArgs) -> ToolOutcome {
        if let Some(r) = self.admit(tool, &caller) {
            return r;
        }
        let Some(o) = self.orch() else {
            return ToolOutcome::feature_disabled();
        };
        let run = RunIdentity::from_binding(&caller);
        match o.task_for_run(&run, &a.task_id).await {
            Ok(rec) => {
                let mut v = task_view(&rec);
                if tool == Tool::GetTaskResult {
                    // The Bridge keeps no result text (the agent's answer is in the group as its
                    // messages); the result is the final state and reason.
                    v["result"] = Value::Null;
                }
                answer(v)
            }
            Err(e) => orch_refusal(tool, e),
        }
    }

    async fn do_schedule(&self, caller: Arc<Binding>, a: ScheduleTaskArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::ScheduleTask, &caller) {
            return r;
        }
        match self.schedules.create_draft(&caller, &a).await {
            Ok(d) => answer(json!({
                "draftId": d.draft_id,
                "state": "draft",
                "expiresAtMs": d.expires_at_ms,
                "note": "a draft only: the owner must approve it in the group",
            })),
            Err(code) => refuse(code),
        }
    }

    async fn do_confirm(&self, caller: Arc<Binding>, a: RequestApprovalArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::RequestApproval, &caller) {
            return r;
        }
        // The card is shown to the group and stored: never with a live token or code in it.
        let secret = self.holds_secret(&a.title)
            || self.holds_secret(&a.detail)
            || a.options.iter().flatten().any(|o| self.holds_secret(o));
        if secret {
            tracing::info!(
                tool = "request_approval",
                "mcp tool refused: secret in text"
            );
            return refuse("message.contains_secret");
        }
        // Non-blocking: the card is made (and stored) and its id answered at once; the run
        // reads the owner's answer later with `get_approval_result`.
        match self.group.confirm_card(&caller, &a).await {
            Ok(ack) => answer(json!({
                "cardId": ack.card_id,
                "state": "pending",
                "expiresAtMs": ack.expires_at_ms,
                "note": "the answer grants no permission",
            })),
            Err(code) => refuse(code),
        }
    }

    async fn do_approval_result(&self, caller: Arc<Binding>, a: ApprovalResultArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::GetApprovalResult, &caller) {
            return r;
        }
        match self.group.confirm_result(&caller, &a.card_id).await {
            Ok(s) => {
                let mut v = json!({
                    "cardId": a.card_id,
                    "state": s.state,
                    "expiresAtMs": s.expires_at_ms,
                    "note": "the answer grants no permission",
                });
                if let Some(ans) = s.answer {
                    v["answer"] = json!(ans);
                }
                answer(v)
            }
            Err(code) => refuse(code),
        }
    }

    /// `say_to` (design `ai-talk-group.md` §6.2): the switches, the lock and the per-run rate
    /// first, a text with a live token or completion code never (it is posted and relayed),
    /// then the group decides (conversation, count, target, one open ask per caller).
    async fn do_say_to(&self, caller: Arc<Binding>, a: SayToArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::SayTo, &caller) {
            return r;
        }
        if self.holds_secret(&a.text) {
            tracing::info!(tool = "say_to", "mcp tool refused: secret in text");
            return refuse("message.contains_secret");
        }
        match self.group.say_to(&caller, a.handle(), &a.text).await {
            Ok(ack) => answer(json!({"accepted": true, "remaining": ack.remaining})),
            Err(code) => {
                tracing::info!(tool = "say_to", code, "mcp tool refused");
                refuse(code)
            }
        }
    }

    /// `send_image` (design `ai-talk-group.md` §6.3, SEC-TALK-18): the switches, the lock and
    /// the per-run rate first, a caption with a live token or completion code never (it is
    /// posted and relayed), then the group reads, checks, stores and posts it.
    async fn do_send_image(&self, caller: Arc<Binding>, a: SendImageArgs) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::SendImage, &caller) {
            return r;
        }
        if a.caption.as_deref().is_some_and(|c| self.holds_secret(c)) {
            tracing::info!(tool = "send_image", "mcp tool refused: secret in text");
            return refuse("message.contains_secret");
        }
        match self
            .group
            .send_image(&caller, &a.path, a.caption.as_deref())
            .await
        {
            Ok(ack) => answer(json!({"accepted": true, "imageId": ack.image_id})),
            Err(code) => {
                tracing::info!(tool = "send_image", code, "mcp tool refused");
                refuse(code)
            }
        }
    }

    fn do_list_agents(&self, caller: &Binding) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::ListAgents, caller) {
            return r;
        }
        let agents: Vec<Value> = self
            .group
            .agents(caller)
            .into_iter()
            .take(MAX_LIST_ITEMS)
            .map(|a| json!({"handle": a.handle, "name": a.name, "state": a.state}))
            .collect();
        answer(json!({ "agents": agents }))
    }

    fn do_list_projects(&self, caller: &Binding) -> ToolOutcome {
        if let Some(r) = self.admit(Tool::ListProjects, caller) {
            return r;
        }
        let projects: Vec<String> = self
            .group
            .projects(caller)
            .into_iter()
            .take(MAX_LIST_ITEMS)
            .collect();
        answer(json!({ "projects": projects }))
    }
}

/// Every async tool runs detached ([`detached`]); the two list tools are synchronous.
impl ToolBackend for OrchToolBackend {
    fn list_agents(&self, caller: Arc<Binding>, _: NoArgs) -> ToolFuture<'_> {
        Box::pin(std::future::ready(self.inner.do_list_agents(&caller)))
    }
    fn list_projects(&self, caller: Arc<Binding>, _: NoArgs) -> ToolFuture<'_> {
        Box::pin(std::future::ready(self.inner.do_list_projects(&caller)))
    }
    fn send_message(&self, caller: Arc<Binding>, args: SendMessageArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_send_message(caller, args).await })
    }
    fn get_messages(&self, caller: Arc<Binding>, args: GetMessagesArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_get_messages(caller, args).await })
    }
    fn delegate_task(&self, caller: Arc<Binding>, args: DelegateTaskArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_delegate(caller, args).await })
    }
    fn ask_agent(&self, caller: Arc<Binding>, args: AskAgentArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_ask(caller, args).await })
    }
    fn request_review(&self, caller: Arc<Binding>, args: RequestReviewArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_review(caller, args).await })
    }
    fn get_task_status(&self, caller: Arc<Binding>, args: TaskIdArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_task(Tool::GetTaskStatus, caller, args).await })
    }
    fn get_task_result(&self, caller: Arc<Binding>, args: TaskIdArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_task(Tool::GetTaskResult, caller, args).await })
    }
    fn schedule_task(&self, caller: Arc<Binding>, args: ScheduleTaskArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_schedule(caller, args).await })
    }
    fn request_approval(&self, caller: Arc<Binding>, args: RequestApprovalArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_confirm(caller, args).await })
    }
    fn get_approval_result(
        &self,
        caller: Arc<Binding>,
        args: ApprovalResultArgs,
    ) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_approval_result(caller, args).await })
    }
    fn say_to(&self, caller: Arc<Binding>, args: SayToArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_say_to(caller, args).await })
    }
    fn send_image(&self, caller: Arc<Binding>, args: SendImageArgs) -> ToolFuture<'_> {
        let i = self.inner.clone();
        detached(async move { i.do_send_image(caller, args).await })
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn the_limiter_counts_per_run_and_class_and_forgets_after_a_minute() {
        let l = RunLimiter::default();
        for _ in 0..RateClass::Draft.limit() {
            assert!(l.admit("run:a", RateClass::Draft, 1_000));
        }
        assert!(!l.admit("run:a", RateClass::Draft, 1_000));
        // Another run, another class: their own windows.
        assert!(l.admit("run:b", RateClass::Draft, 1_000));
        assert!(l.admit("run:a", RateClass::Post, 1_000));
        assert!(l.admit("run:a", RateClass::Draft, 1_000 + RATE_WINDOW_MS));
    }

    #[test]
    fn review_keys_are_stable_and_distinct() {
        let a = RequestReviewArgs {
            target: "b".into(),
            project: "p".into(),
            subject: "the change".into(),
            reference: None,
        };
        let mut b = a.clone();
        b.reference = Some("abc123".into());
        assert_eq!(review_key(&a), review_key(&a.clone()));
        assert_ne!(review_key(&a), review_key(&b));
        // Item 11: another target or project is another review, never the first one's handle.
        let mut other_target = a.clone();
        other_target.target = "c".into();
        let mut other_project = a.clone();
        other_project.project = "q".into();
        assert_ne!(review_key(&a), review_key(&other_target));
        assert_ne!(review_key(&a), review_key(&other_project));
        assert_ne!(review_key(&other_target), review_key(&other_project));
        // Field boundaries are part of the key ("ab"+"c" is not "a"+"bc").
        let mut x = a.clone();
        x.target = "ab".into();
        x.project = "c".into();
        let mut y = a.clone();
        y.target = "a".into();
        y.project = "bc".into();
        assert_ne!(review_key(&x), review_key(&y));
        // An empty ref and no ref differ.
        let mut empty_ref = a.clone();
        empty_ref.reference = Some(String::new());
        assert_ne!(review_key(&a), review_key(&empty_ref));
        assert!(review_key(&a).len() <= crate::orch::queue::MAX_IDEMPOTENCY_KEY_BYTES);
    }
}
