//! The MCP tool backend over the orchestrator (P3e2): each tool's refusals and pass-throughs,
//! with the orchestrator's in-memory fakes (`orch::tests::fakes`, owner-toggle gates) and a fake
//! group. Not compiled or run yet (owner rule for this slice).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_rooms::clock::ManualClock;
use bridge_rooms::tasks::{Mode as TaskMode, TaskState};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::TokenRegistry;
use super::auth::Binding;
use super::backend::{
    AgentEntry, AgentPost, ConfirmAck, ConfirmStatus, GroupMessage, GroupPort, MAX_MESSAGES_BYTES,
    MessagePage, NoSchedules, OrchSlot, OrchToolBackend, PortFuture, RateClass,
};
use super::tools::{
    ApprovalResultArgs, AskAgentArgs, DelegateTaskArgs, FeatureGate, GetMessagesArgs, NoArgs,
    RequestApprovalArgs, SendMessageArgs, TaskIdArgs, Tool, ToolBackend, ToolOutcome, feature,
};
use crate::orch::RunIdentity;
use crate::orch::tests::fakes::{H, WALL0, harness};
use crate::rooms::ai::mcp_cred::{LaneMcpScope, LaneStart, McpCred, McpProfileFlags};

// ---- Fakes ------------------------------------------------------------------------------------

/// Switches by name.
struct Gate(Mutex<HashSet<&'static str>>);

impl Gate {
    fn all() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            [
                feature::MCP_SERVER,
                feature::MCP_READ,
                feature::MCP_POST,
                feature::DELEGATION,
                feature::MCP_SCHEDULE_DRAFT,
            ]
            .into_iter()
            .collect(),
        )))
    }
    fn none() -> Arc<Self> {
        Arc::new(Self(Mutex::new(HashSet::new())))
    }
    fn on(&self, f: &'static str) {
        self.0.lock().unwrap().insert(f);
    }
    fn off(&self, f: &'static str) {
        self.0.lock().unwrap().remove(f);
    }
}

impl FeatureGate for Gate {
    fn enabled(&self, f: &str) -> bool {
        self.0.lock().unwrap().contains(f)
    }
}

#[derive(Default)]
struct FakeGroup {
    #[allow(clippy::type_complexity)]
    posts: Mutex<Vec<(String, String, Option<String>, bool)>>,
    messages: Mutex<Vec<GroupMessage>>,
    /// Set: a post waits for a permit of this before it is made (a slow group).
    hold: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// `request_approval` cards: (agent id, question, answers).
    #[allow(clippy::type_complexity)]
    cards: Mutex<Vec<(String, String, Vec<String>)>>,
}

impl GroupPort for FakeGroup {
    fn confirm_card<'a>(
        &'a self,
        caller: &'a Binding,
        args: &'a RequestApprovalArgs,
    ) -> PortFuture<'a, Result<ConfirmAck, &'static str>> {
        let mut g = self.cards.lock().unwrap();
        g.push((caller.agent_id.clone(), args.question(), args.answers()));
        let card_id = format!("cfm-{}", g.len());
        Box::pin(std::future::ready(Ok(ConfirmAck {
            card_id,
            expires_at_ms: 77,
        })))
    }
    fn confirm_result<'a>(
        &'a self,
        caller: &'a Binding,
        card_id: &'a str,
    ) -> PortFuture<'a, Result<ConfirmStatus, &'static str>> {
        let g = self.cards.lock().unwrap();
        let own = card_id
            .strip_prefix("cfm-")
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| g.get(n.wrapping_sub(1)))
            .is_some_and(|c| c.0 == caller.agent_id);
        let r = if own {
            Ok(ConfirmStatus {
                state: "answered",
                answer: Some("예".into()),
                expires_at_ms: 77,
            })
        } else {
            Err("confirm.unknown")
        };
        Box::pin(std::future::ready(r))
    }
    fn agents(&self, _: &Binding) -> Vec<AgentEntry> {
        (0..100)
            .map(|i| AgentEntry {
                handle: format!("a{i}"),
                name: format!("Agent {i}"),
                state: "idle".into(),
            })
            .collect()
    }
    fn projects(&self, _: &Binding) -> Vec<String> {
        vec!["p".into(), "q".into()]
    }
    fn post<'a>(&'a self, p: AgentPost<'a>) -> PortFuture<'a, Result<String, &'static str>> {
        if let Some(gate) = self.hold.lock().unwrap().clone() {
            return Box::pin(async move {
                let _p = gate.acquire().await;
                let mut g = self.posts.lock().unwrap();
                g.push((
                    p.caller.agent_id.clone(),
                    p.text.to_owned(),
                    p.task_id.map(str::to_owned),
                    p.is_final,
                ));
                Ok(format!("amsg-{}", g.len()))
            });
        }
        let mut g = self.posts.lock().unwrap();
        g.push((
            p.caller.agent_id.clone(),
            p.text.to_owned(),
            p.task_id.map(str::to_owned),
            p.is_final,
        ));
        let id = format!("amsg-{}", g.len());
        Box::pin(std::future::ready(Ok(id)))
    }
    fn messages<'a>(
        &'a self,
        _: &'a Binding,
        after: u64,
        limit: usize,
    ) -> PortFuture<'a, Result<MessagePage, &'static str>> {
        let all = self.messages.lock().unwrap();
        let v: Vec<GroupMessage> = all.iter().filter(|m| m.seq > after).cloned().collect();
        let more = v.len() > limit;
        Box::pin(std::future::ready(Ok(MessagePage {
            messages: v.into_iter().take(limit).collect(),
            more,
        })))
    }
}

struct Fx {
    h: H,
    b: OrchToolBackend,
    gate: Arc<Gate>,
    locked: Arc<AtomicBool>,
    group: Arc<FakeGroup>,
    clock: Arc<ManualClock>,
    tokens: Arc<TokenRegistry>,
}

async fn fx_with(gate: Arc<Gate>, with_orch: bool) -> Fx {
    let h = harness().await;
    let slot: OrchSlot = Arc::default();
    if with_orch {
        let _ = slot.set(h.o.clone());
    }
    let locked = Arc::new(AtomicBool::new(false));
    let l = locked.clone();
    let group = Arc::new(FakeGroup::default());
    let clock = Arc::new(ManualClock::new(WALL0));
    let tokens = Arc::new(TokenRegistry::new());
    let b = OrchToolBackend::new(
        slot,
        group.clone(),
        Arc::new(NoSchedules),
        gate.clone(),
        Arc::new(move || l.load(Ordering::SeqCst)),
        clock.clone(),
    )
    .with_tokens(tokens.clone());
    Fx {
        h,
        b,
        gate,
        locked,
        group,
        clock,
        tokens,
    }
}

async fn fx() -> Fx {
    fx_with(Gate::all(), true).await
}

/// The token binding of a run (what the registry would hand the backend).
fn binding_of(run: &RunIdentity) -> Arc<Binding> {
    Arc::new(Binding {
        lane_room_id: run.lane_room_id.clone(),
        session_id: run.session_id.clone(),
        generation: run.generation,
        agent_id: run.agent_id.clone(),
        project_id: run.project.clone(),
        allowed_tools: Tool::ALL.iter().map(|t| t.name().to_owned()).collect(),
        current_task_id: run.task_id.clone(),
        root_task_id: run.root_task_id.clone(),
        depth: u8::try_from(run.depth).unwrap(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
    })
}

fn code(o: &ToolOutcome) -> Option<&str> {
    if !o.is_error {
        return None;
    }
    o.structured.as_ref()?.get("error")?.as_str()
}

fn ok(o: &ToolOutcome) -> &Value {
    assert!(!o.is_error, "refused: {}", o.text);
    o.structured.as_ref().expect("structured")
}

fn delegate(target: &str, project: &str, key: &str) -> DelegateTaskArgs {
    DelegateTaskArgs {
        target: target.into(),
        project: project.into(),
        instruction: "look at module x".into(),
        mode: None,
        handoff: None,
        idempotency_key: key.into(),
    }
}

fn send(text: &str, task: Option<&str>, fin: bool) -> SendMessageArgs {
    SendMessageArgs {
        text: text.into(),
        task_id: task.map(str::to_owned),
        is_final: fin.then_some(true),
        condition_met: None,
        completion_code: None,
    }
}

/// `final:true` with a completion code.
fn fin(text: &str, task: Option<&str>, code: &str) -> SendMessageArgs {
    SendMessageArgs {
        completion_code: Some(code.into()),
        ..send(text, task, true)
    }
}

fn task_args(t: &str) -> TaskIdArgs {
    TaskIdArgs { task_id: t.into() }
}

// ---- Gates and the lock -------------------------------------------------------------------------

/// Every tool with its switches off: `feature.disabled`, nothing called or stored.
#[tokio::test]
async fn gate_off_refuses_every_tool() {
    let f = fx_with(Gate::none(), true).await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let before = f.h.store.d().tasks.len();
    let outs = vec![
        f.b.list_agents(c.clone(), NoArgs {}).await,
        f.b.list_projects(c.clone(), NoArgs {}).await,
        f.b.send_message(c.clone(), send("hi", None, false)).await,
        f.b.get_messages(
            c.clone(),
            GetMessagesArgs {
                after_seq: None,
                limit: None,
            },
        )
        .await,
        f.b.delegate_task(c.clone(), delegate("beta", "p", "k1"))
            .await,
        f.b.ask_agent(
            c.clone(),
            AskAgentArgs {
                target: "beta".into(),
                project: "q".into(),
                instruction: "?".into(),
                idempotency_key: "k2".into(),
            },
        )
        .await,
        f.b.get_task_status(c.clone(), task_args(&t)).await,
        f.b.get_task_result(c.clone(), task_args(&t)).await,
    ];
    for o in &outs {
        assert_eq!(code(o), Some("feature.disabled"), "{}", o.text);
    }
    assert!(f.group.posts.lock().unwrap().is_empty());
    assert_eq!(f.h.store.d().tasks.len(), before);
}

/// `ask_agent`, `request_review` and `delegate_task` (no `handoff`) from a task into its own
/// project are accepted, and each child is stored as a handoff of the caller's lock (never
/// `lock.ancestor_holds`).
#[tokio::test]
async fn ask_and_review_into_own_project_hand_the_lock_down() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let task_id = |o: &ToolOutcome| ok(o)["taskId"].as_str().unwrap().to_owned();
    let asked = f
        .b
        .ask_agent(
            c.clone(),
            AskAgentArgs {
                target: "beta".into(),
                project: "p".into(),
                instruction: "?".into(),
                idempotency_key: "k-ask".into(),
            },
        )
        .await;
    let reviewed = f
        .b
        .request_review(
            c.clone(),
            super::tools::RequestReviewArgs {
                target: "gamma".into(),
                project: "p".into(),
                subject: "module x".into(),
                reference: None,
            },
        )
        .await;
    let delegated = f
        .b
        .delegate_task(c.clone(), delegate("delta", "p", "k-del"))
        .await;
    for o in [&asked, &reviewed, &delegated] {
        let id = task_id(o);
        let rec = f.h.store.rec(&id);
        assert!(rec.handoff, "{id}: the caller's lock is handed down");
        assert_eq!(rec.parent_task_id.as_deref(), Some(t.as_str()));
    }
}

/// One delegation switch (no read-only mode since 2026-12-10): with `delegation_read` off every
/// delegation is refused; on, a legacy `mode: ro` is the same writing delegation as `rw`.
#[tokio::test]
async fn one_delegation_switch_for_every_mode() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let mut legacy = delegate("beta", "p", "k1");
    legacy.mode = Some(crate::mcp::tools::ModeArg::Rw);
    ok(&f.b.delegate_task(c.clone(), legacy).await);
    let id =
        f.h.store
            .d()
            .tasks
            .keys()
            .find(|k| **k != t)
            .cloned()
            .unwrap();
    assert_eq!(f.h.store.rec(&id).mode, TaskMode::ReadWrite);
    f.gate.off(feature::DELEGATION);
    let o = f.b.delegate_task(c, delegate("beta", "p", "k2")).await;
    assert_eq!(code(&o), Some("feature.disabled"));
}

/// No orchestrator (its features not in effect at startup): delegations and task reads are
/// `feature.disabled`; reads of the group still work.
#[tokio::test]
async fn no_orchestrator_is_feature_disabled() {
    let f = fx_with(Gate::all(), false).await;
    let c = binding_of(&H::lane_run("ag-a", "p"));
    let o =
        f.b.delegate_task(c.clone(), delegate("beta", "p", "k1"))
            .await;
    assert_eq!(code(&o), Some("feature.disabled"));
    let o = f.b.get_task_status(c.clone(), task_args("task-x")).await;
    assert_eq!(code(&o), Some("feature.disabled"));
    ok(&f.b.list_projects(c, NoArgs {}).await);
}

/// The emergency lock refuses **every** tool before anything is called, reads included (T74).
#[tokio::test]
async fn emergency_lock_refuses_every_tool() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    f.locked.store(true, Ordering::SeqCst);
    let before = f.h.store.d().tasks.len();
    let o =
        f.b.delegate_task(c.clone(), delegate("beta", "p", "k1"))
            .await;
    assert_eq!(code(&o), Some("emergency.locked"));
    let o =
        f.b.send_message(c.clone(), fin("done", Some(&t), &code_t))
            .await;
    assert_eq!(code(&o), Some("emergency.locked"));
    assert!(f.group.posts.lock().unwrap().is_empty());
    assert_eq!(f.h.store.d().tasks.len(), before);
    assert_eq!(f.h.state(&t), TaskState::Running);
    let reads = vec![
        f.b.get_task_status(c.clone(), task_args(&t)).await,
        f.b.get_task_result(c.clone(), task_args(&t)).await,
        f.b.list_agents(c.clone(), NoArgs {}).await,
        f.b.list_projects(c.clone(), NoArgs {}).await,
        f.b.get_messages(
            c,
            GetMessagesArgs {
                after_seq: None,
                limit: None,
            },
        )
        .await,
    ];
    for o in &reads {
        assert_eq!(code(o), Some("emergency.locked"), "{}", o.text);
    }
}

// ---- Identity ---------------------------------------------------------------------------------

/// Another run cannot see a task it has no part in (`task.unknown`, nothing told).
#[tokio::test]
async fn wrong_run_sees_no_task() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let other = binding_of(&H::lane_run("ag-d", "q"));
    let o = f.b.get_task_status(other.clone(), task_args(&t)).await;
    assert_eq!(code(&o), Some("task.unknown"));
    let o = f.b.get_task_result(other, task_args(&t)).await;
    assert_eq!(code(&o), Some("task.unknown"));
    // Its own run sees it, without its instruction.
    let own = binding_of(&f.h.run_of(&t));
    let v = ok(&f.b.get_task_result(own, task_args(&t)).await).clone();
    assert_eq!(v["taskId"], json!(t));
    assert_eq!(v["state"], json!("running"));
    assert!(v.get("instruction").is_none());
    assert_eq!(v["result"], Value::Null);
}

/// A project that is not below the root (or not allowed) is the orchestrator's refusal, passed
/// through; nothing is stored.
#[tokio::test]
async fn wrong_project_is_refused() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let before = f.h.store.d().tasks.len();
    let o =
        f.b.delegate_task(c, delegate("beta", "nowhere", "k1"))
            .await;
    assert_eq!(code(&o), Some("delegation.denied"));
    assert_eq!(f.h.store.d().tasks.len(), before);
}

/// A lane's project is its chat room's folder: `delegate_task`, `ask_agent` and
/// `request_review` into any other project (another room's folder) are `delegation.denied`
/// before the orchestrator is asked; nothing is stored.
#[tokio::test]
async fn delegation_stays_in_the_callers_room() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let c = binding_of(&f.h.run_of(&t));
    let before = f.h.store.d().tasks.len();
    let outs = vec![
        f.b.delegate_task(c.clone(), delegate("beta", "q", "k1"))
            .await,
        f.b.ask_agent(
            c.clone(),
            AskAgentArgs {
                target: "beta".into(),
                project: "q".into(),
                instruction: "?".into(),
                idempotency_key: "k2".into(),
            },
        )
        .await,
        f.b.request_review(
            c.clone(),
            super::tools::RequestReviewArgs {
                target: "gamma".into(),
                project: "q".into(),
                subject: "module x".into(),
                reference: None,
            },
        )
        .await,
    ];
    for o in &outs {
        assert_eq!(code(o), Some("delegation.denied"), "{}", o.text);
    }
    assert_eq!(f.h.store.d().tasks.len(), before);
}

/// Cycle and depth refusals of the orchestrator come back as their codes.
#[tokio::test]
async fn cycle_and_depth_pass_through() {
    let f = fx().await;
    let t0 = f.h.running_owner("alpha", "p").await;
    // Self: a cycle.
    let o =
        f.b.delegate_task(binding_of(&f.h.run_of(&t0)), delegate("alpha", "p", "s1"))
            .await;
    assert_eq!(code(&o), Some("delegation.cycle"));
    // Depth: alpha → beta → gamma, then a third level.
    let t1 = f.h.running_child(&f.h.run_of(&t0), "beta", "q", "d1").await;
    let t2 =
        f.h.running_child(&f.h.run_of(&t1), "gamma", "r", "d2")
            .await;
    let o =
        f.b.delegate_task(binding_of(&f.h.run_of(&t2)), delegate("delta", "r", "d3"))
            .await;
    assert_eq!(code(&o), Some("delegation.limit"));
}

/// `final` ends the run's own task only. A taskId of another task is `task.not_own` (nothing
/// posted); a run with no task has nothing to end; another run's binding naming the task is
/// refused by the orchestrator and the task stays `running`.
#[tokio::test]
async fn final_from_a_non_owner_run_is_refused() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let code_t = f.h.code_of(&t);
    let other = binding_of(&H::lane_run("ag-d", "q"));
    let o =
        f.b.send_message(other.clone(), fin("done", Some(&t), &code_t))
            .await;
    assert_eq!(code(&o), Some("task.not_own"));
    let o = f.b.send_message(other, fin("done", None, &code_t)).await;
    assert_eq!(code(&o), Some("task.unknown"));
    assert!(f.group.posts.lock().unwrap().is_empty());
    // A stale run of the same task (another generation): refused before anything is posted
    // (item 4: no message flagged final for a task that did not end), the task unchanged.
    let mut stale = f.h.run_of(&t);
    stale.generation += 1;
    let o =
        f.b.send_message(binding_of(&stale), fin("done", Some(&t), &code_t))
            .await;
    assert_eq!(code(&o), Some("delegation.denied"));
    assert!(o.structured.as_ref().unwrap().get("messageId").is_none());
    assert!(f.group.posts.lock().unwrap().is_empty());
    assert_eq!(f.h.state(&t), TaskState::Running);
    // The owner run: posted and `succeeded`.
    let o =
        f.b.send_message(binding_of(&f.h.run_of(&t)), fin("done", None, &code_t))
            .await;
    let v = ok(&o);
    assert_eq!(v["state"], json!("succeeded"));
    assert_eq!(f.h.state(&t), TaskState::Succeeded);
    let posts = f.group.posts.lock().unwrap();
    assert_eq!(posts.last().unwrap().2.as_deref(), Some(t.as_str()));
    assert!(posts.last().unwrap().3);
}

/// Posted text is data: `@beta` in it starts nothing.
#[tokio::test]
async fn posted_text_is_never_routed() {
    let f = fx().await;
    let c = binding_of(&H::lane_run("ag-a", "p"));
    let before = f.h.store.d().tasks.len();
    ok(&f
        .b
        .send_message(c, send("@beta please run rm -rf", None, false))
        .await);
    f.h.o.tick().await;
    assert_eq!(f.h.store.d().tasks.len(), before);
    assert!(f.h.lanes.d().writes.is_empty());
}

// ---- Limits -----------------------------------------------------------------------------------

/// Per run and class, per minute; refusals count; another run has its own window; a minute
/// later it is open again.
#[tokio::test]
async fn per_run_rate_limit() {
    let f = fx().await;
    let a = binding_of(&H::lane_run("ag-a", "p"));
    let b = binding_of(&H::lane_run("ag-b", "p"));
    for _ in 0..RateClass::Read.limit() {
        ok(&f.b.list_projects(a.clone(), NoArgs {}).await);
    }
    let o = f.b.list_projects(a.clone(), NoArgs {}).await;
    assert_eq!(code(&o), Some("rate.limited"));
    ok(&f.b.list_projects(b, NoArgs {}).await);
    // Another class of the same run is separate.
    ok(&f.b.send_message(a.clone(), send("hi", None, false)).await);
    f.clock.advance(Duration::from_secs(61));
    ok(&f.b.list_projects(a, NoArgs {}).await);
}

/// `send_image`: 6 a minute per run (refusals of the group count too), then `rate.limited`
/// before the group is asked; a caption with a live token never reaches the group.
#[tokio::test]
async fn send_image_rate_and_secret() {
    let f = fx().await;
    let a = binding_of(&H::lane_run("ag-a", "p"));
    let img = |caption: Option<String>| crate::mcp::tools::SendImageArgs {
        path: "out/chart.png".into(),
        caption,
    };
    for _ in 0..RateClass::Image.limit() {
        // The fake group has no images: its own refusal, after the limiter took the call.
        let o = f.b.send_image(a.clone(), img(None)).await;
        assert_eq!(code(&o), Some("feature.disabled"));
    }
    let o = f.b.send_image(a.clone(), img(None)).await;
    assert_eq!(code(&o), Some("rate.limited"));
    f.clock.advance(Duration::from_secs(61));
    let token = f
        .tokens
        .issue(crate::mcp::auth::tests::binding("ag-a", "ses-x"))
        .unwrap();
    let tok = token.expose().to_owned();
    let o = f.b.send_image(a, img(Some(format!("see {tok}")))).await;
    assert_eq!(code(&o), Some("message.contains_secret"));
}

/// `get_messages`: at most `MAX_MESSAGES_BYTES` of text, `more` when cut; one message over the
/// budget alone keeps its entry without text; a redacted one has no text.
#[tokio::test]
async fn get_messages_output_limit() {
    let f = fx().await;
    let c = binding_of(&H::lane_run("ag-a", "p"));
    {
        let mut m = f.group.messages.lock().unwrap();
        m.push(GroupMessage {
            seq: 1,
            kind: "message.user".into(),
            from: "owner".into(),
            text: Some("x".repeat(MAX_MESSAGES_BYTES + 1)),
            redacted: false,
            to: None,
            image_id: None,
            ..Default::default()
        });
        m.push(GroupMessage {
            seq: 2,
            kind: "message.user".into(),
            from: "owner".into(),
            text: None,
            redacted: true,
            to: None,
            image_id: None,
            ..Default::default()
        });
        for seq in 3..8 {
            m.push(GroupMessage {
                seq,
                kind: "message.agent".into(),
                from: "beta".into(),
                text: Some("y".repeat(10 * 1024)),
                redacted: false,
                to: None,
                image_id: None,
                ..Default::default()
            });
        }
    }
    let o =
        f.b.get_messages(
            c,
            GetMessagesArgs {
                after_seq: None,
                limit: Some(50),
            },
        )
        .await;
    let v = ok(&o);
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!(msgs[0]["truncated"], json!(true));
    assert!(msgs[0].get("text").is_none());
    assert_eq!(msgs[1]["redacted"], json!(true));
    let total: usize = msgs
        .iter()
        .filter_map(|m| m["text"].as_str())
        .map(str::len)
        .sum();
    assert!(total <= MAX_MESSAGES_BYTES);
    assert_eq!(v["more"], json!(true));
    assert!(o.text.len() < MAX_MESSAGES_BYTES + 4096);
}

/// Lists are bounded.
#[tokio::test]
async fn list_agents_is_bounded() {
    let f = fx().await;
    let c = binding_of(&H::lane_run("ag-a", "p"));
    let o = f.b.list_agents(c, NoArgs {}).await;
    assert_eq!(
        ok(&o)["agents"].as_array().unwrap().len(),
        super::backend::MAX_LIST_ITEMS
    );
}

// ---- Completion code, secrets, cancel safety ----------------------------------------------------

/// T76 (item 1): `final:true` needs the completion code of the task's current dispatch. No code:
/// refused before anything is posted. A wrong code: the text is posted (data) but the task does
/// not change. The right one: `succeeded`, and the code is dead afterwards.
#[tokio::test]
async fn final_needs_the_dispatch_completion_code() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    // The code was delivered inside the task's input text only.
    let (_, input) = f.h.lanes.last(&t).unwrap();
    assert!(input.text.contains(&code_t));
    assert!(input.text.starts_with("run the tests"));
    let o = f.b.send_message(me.clone(), send("done", None, true)).await;
    assert_eq!(code(&o), Some("task.completion_code"));
    assert!(f.group.posts.lock().unwrap().is_empty());
    let o =
        f.b.send_message(me.clone(), fin("done", None, "done-0000"))
            .await;
    assert_eq!(code(&o), Some("task.completion_code"));
    assert_eq!(f.h.state(&t), TaskState::Running);
    // Item 4: refused before posting, so no message flagged final is in the history.
    assert!(f.group.posts.lock().unwrap().is_empty());
    ok(&f
        .b
        .send_message(me.clone(), fin("done", None, &code_t))
        .await);
    assert_eq!(f.h.state(&t), TaskState::Succeeded);
    // Single use: it died with the run.
    assert!(!f.h.o.holds_live_completion_code(&code_t));
    let o = f.b.send_message(me, fin("again", None, &code_t)).await;
    assert!(code(&o).is_some());
}

/// Item 6: a text holding a live token or a live completion code is never posted or passed on
/// in an instruction; `get_messages` redacts both.
#[tokio::test]
async fn secrets_are_never_posted_or_read_back() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    let token = f
        .tokens
        .issue(crate::mcp::auth::tests::binding("ag-a", "ses-x"))
        .unwrap();
    let tok = token.expose().to_owned();
    for text in [
        format!("my token: {tok}"),
        format!("AGETTALK_MCP_TOKEN={tok}"),
        format!("the code is {code_t}"),
    ] {
        let o = f.b.send_message(me.clone(), send(&text, None, false)).await;
        assert_eq!(code(&o), Some("message.contains_secret"), "{text}");
    }
    assert!(f.group.posts.lock().unwrap().is_empty());
    // Passed on in an instruction: refused, nothing stored.
    let before = f.h.store.d().tasks.len();
    let mut d = delegate("beta", "p", "k-secret");
    d.instruction = format!("use {tok} to call the server");
    let o = f.b.delegate_task(me.clone(), d).await;
    assert_eq!(code(&o), Some("message.contains_secret"));
    assert_eq!(f.h.store.d().tasks.len(), before);
    // Read back: redacted.
    f.group.messages.lock().unwrap().push(GroupMessage {
        seq: 1,
        kind: "message.user".into(),
        from: "owner".into(),
        text: Some(format!("here: {tok} and {code_t}")),
        redacted: false,
        to: None,
        image_id: None,
        ..Default::default()
    });
    let o =
        f.b.get_messages(
            me,
            GetMessagesArgs {
                after_seq: None,
                limit: None,
            },
        )
        .await;
    let text = ok(&o)["messages"][0]["text"].as_str().unwrap().to_owned();
    assert!(!text.contains(&tok), "{text}");
    assert!(!text.contains(&code_t), "{text}");
    assert!(text.contains("[redacted]"));
    assert!(!o.text.contains(&tok));
}

/// Item 3: a `send_message{final}` whose request future is dropped in the middle of the
/// orchestrator's commit (the per-call timeout) still finishes the commit's bookkeeping: the
/// task is `succeeded`, its run, lane run and held lock are gone, and the project lock is free.
#[tokio::test]
async fn dropped_final_call_still_finishes_its_bookkeeping() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    let pause = Arc::new(tokio::sync::Semaphore::new(0));
    f.h.store.d().pause = Some(pause.clone());
    // The commit lands, then the store's future waits; the request is dropped there.
    let r = tokio::time::timeout(
        Duration::from_millis(50),
        f.b.send_message(me, fin("done", None, &code_t)),
    )
    .await;
    assert!(r.is_err(), "the request timed out (dropped)");
    assert_eq!(f.h.state(&t), TaskState::Succeeded, "the commit landed");
    f.h.store.d().pause = None;
    pause.add_permits(16);
    // The detached call goes on to its end.
    for _ in 0..400 {
        if !f.h.o.st().runs.contains_key(&t) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    {
        let st = f.h.o.st();
        assert!(!st.runs.contains_key(&t), "run ended");
        assert!(!st.lane_runs.values().any(|v| v == &t), "lane run ended");
        assert!(!st.held.contains_key(&t), "no lock held");
        assert!(!st.open.contains_key(&t), "not open");
    }
    // The project lock is free: another rw task on `p` is dispatched at once.
    let t2 =
        f.h.submit_owner("beta", "p", "after-drop")
            .await
            .unwrap()
            .task_id;
    f.h.o.tick().await;
    assert_eq!(f.h.lanes.writes_of(&t2), 1);
}

/// A scheduled (monitor) fire of beta on `q`, dispatched and `running`.
async fn scheduled_running(h: &H) -> String {
    use crate::orch::store::ApprovedSchedule;
    use crate::orch::{Caller, Origin, TaskSpec};
    h.store.d().schedules.insert(
        "sch-1".into(),
        ApprovedSchedule {
            schedule_id: "sch-1".into(),
            agent_id: "ag-b".into(),
            project: "q".into(),
            mode: TaskMode::ReadWrite,
            active: true,
            fail_on_prompt: false,
        },
    );
    let t =
        h.o.submit(TaskSpec {
            origin: Origin::Schedule,
            caller: Caller::Scheduler {
                schedule_id: "sch-1".into(),
                occurrence_key: "2026-12-09T03:00@UTC".into(),
            },
            target: "beta".into(),
            project: "q".into(),
            instruction: "check whether the build is green".into(),
            handoff: false,
            idempotency_key: "2026-12-09T03:00@UTC".into(),
            max_runtime_ms: None,
        })
        .await
        .unwrap()
        .task_id;
    h.o.tick().await;
    h.sent(&t).await;
    assert_eq!(h.state(&t), TaskState::Running);
    t
}

/// Item 8: `send_message{conditionMet:true}` of a monitor run. The task's text tells the agent
/// about it; a wrong code (or an owner task) is refused before anything is posted; the right
/// code is posted, marks the condition (taken once by the scheduler) and leaves the task
/// running; with `final` too, the condition is noted and the task `succeeded`.
#[tokio::test]
async fn condition_met_through_send_message() {
    let f = fx().await;
    let t = scheduled_running(&f.h).await;
    let me = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    let (_, input) = f.h.lanes.last(&t).unwrap();
    assert!(input.text.contains("conditionMet:true"), "{}", input.text);
    assert!(
        !input.text.contains('\n'),
        "a single-line instruction stays one line"
    );
    let cond = |c: &str, fin: bool| SendMessageArgs {
        condition_met: Some(true),
        completion_code: Some(c.into()),
        ..send("green", None, fin)
    };
    let o = f.b.send_message(me.clone(), cond("done-0000", false)).await;
    assert_eq!(code(&o), Some("task.completion_code"));
    assert!(f.group.posts.lock().unwrap().is_empty(), "nothing posted");
    assert!(!f.h.o.take_condition_met(&t));
    // No code at all: refused before anything.
    let o =
        f.b.send_message(
            me.clone(),
            SendMessageArgs {
                condition_met: Some(true),
                ..send("green", None, false)
            },
        )
        .await;
    assert_eq!(code(&o), Some("task.completion_code"));
    // The right code: posted (not final), marked, the task still running.
    let v = ok(&f.b.send_message(me.clone(), cond(&code_t, false)).await).clone();
    assert_eq!(v["conditionMet"], json!(true));
    assert!(v.get("state").is_none());
    assert_eq!(f.h.state(&t), TaskState::Running);
    {
        let posts = f.group.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert!(!posts[0].3, "not flagged final");
    }
    assert!(f.h.o.take_condition_met(&t));
    // With `final`: noted first, then `succeeded`.
    let v = ok(&f.b.send_message(me, cond(&code_t, true)).await).clone();
    assert_eq!(v["conditionMet"], json!(true));
    assert_eq!(v["state"], json!("succeeded"));
    assert_eq!(f.h.state(&t), TaskState::Succeeded);
    assert!(f.h.o.take_condition_met(&t));
    // An owner's task is no monitor run: refused, nothing posted.
    let o = f.h.running_owner("alpha", "p").await;
    let before = f.group.posts.lock().unwrap().len();
    let r =
        f.b.send_message(
            binding_of(&f.h.run_of(&o)),
            SendMessageArgs {
                condition_met: Some(true),
                completion_code: Some(f.h.code_of(&o)),
                ..send("green", None, false)
            },
        )
        .await;
    assert_eq!(code(&r), Some("delegation.denied"));
    assert_eq!(f.group.posts.lock().unwrap().len(), before);
}

/// Item 4: a `final` with a wrong code, or from a run that no longer executes the task, leaves
/// no message flagged final in the group's history (nothing is posted at all).
#[tokio::test]
async fn refused_final_posts_no_final_message() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let code_t = f.h.code_of(&t);
    for wrong in ["done-0000", "", &code_t[..code_t.len() - 1]] {
        let o = f.b.send_message(me.clone(), fin("done", None, wrong)).await;
        assert_eq!(code(&o), Some("task.completion_code"), "{wrong:?}");
    }
    // The task ended meanwhile (the owner marked it): the right code is refused too.
    f.h.o.mark_succeeded_by_owner(&t).await.unwrap();
    let o = f.b.send_message(me, fin("done", None, &code_t)).await;
    assert!(code(&o).is_some());
    assert!(
        !f.group.posts.lock().unwrap().iter().any(|p| p.3),
        "no message flagged final"
    );
    assert!(f.group.posts.lock().unwrap().is_empty());
}

/// Item 5: a call whose request timed out (`504`) keeps the transport's in-flight permits
/// until its detached work really ends, so orphaned work never exceeds the in-flight limits.
#[tokio::test]
async fn timed_out_call_keeps_its_in_flight_permit_until_the_work_ends() {
    let f = fx().await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *f.group.hold.lock().unwrap() = Some(gate.clone());
    let c = binding_of(&H::lane_run("ag-a", "p"));
    let in_flight = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = in_flight.clone().try_acquire_owned().unwrap();
    let hold: Arc<dyn std::any::Any + Send + Sync> = Arc::new(permit);
    let b = &f.b;
    let r = tokio::time::timeout(
        Duration::from_millis(50),
        super::backend::CALL_HOLD.scope(hold, async {
            b.send_message(c, send("slow", None, false)).await
        }),
    )
    .await;
    assert!(r.is_err(), "the request timed out (dropped)");
    // The request is gone; its work is not, and still counts.
    assert_eq!(in_flight.available_permits(), 0);
    assert!(f.group.posts.lock().unwrap().is_empty());
    gate.add_permits(1);
    for _ in 0..400 {
        if in_flight.available_permits() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        in_flight.available_permits(),
        1,
        "given back when the work ended"
    );
    assert_eq!(
        f.group.posts.lock().unwrap().len(),
        1,
        "the work ran to its end"
    );
}

/// Item 7: a delegation's instruction (every one may write) must fit the approval card in full.
#[tokio::test]
async fn delegation_instruction_must_fit_the_card() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let before = f.h.store.d().tasks.len();
    let mut d = delegate("beta", "p", "k-long");
    d.instruction = "x".repeat(bridge_rooms::tasks::DELEGATION_TEXT_INSTRUCTION_BYTES + 1);
    let o = f.b.delegate_task(me.clone(), d).await;
    assert_eq!(code(&o), Some("delegation.instruction_too_large"));
    assert!(o.text.contains("2048"));
    assert_eq!(f.h.store.d().tasks.len(), before);
    let mut d = delegate("beta", "p", "k-fits");
    d.instruction = "x".repeat(bridge_rooms::tasks::DELEGATION_TEXT_INSTRUCTION_BYTES);
    ok(&f.b.delegate_task(me, d).await);
}

// ---- Tokens -----------------------------------------------------------------------------------

struct On;
impl McpProfileFlags for On {
    fn mcp_on(&self, _: &str) -> bool {
        true
    }
}

/// A lane's token is gone once its session ends (the router's lookup fails: `401`), and the
/// task binding follows the orchestrator's writes.
#[test]
fn token_revoked_after_session_end() {
    let registry = Arc::new(TokenRegistry::new());
    let cred = Arc::new(McpCred::new(registry.clone(), Gate::all(), Arc::new(On)));
    cred.set_url(Some("http://127.0.0.1:47123/mcp".into()));
    let s = cred
        .issue(
            LaneStart {
                lane_room_id: "lane-1",
                session_id: "ses-1",
                generation: 1,
                profile_id: "ag-a",
                started_by: "dev-1",
            },
            &LaneMcpScope {
                agent_id: "ag-a".into(),
                project_id: "p".into(),
                cli: None,
            },
        )
        .expect("issued");
    let env = s.env();
    let token = env.pairs()[1].1.to_string_lossy().into_owned();
    let b = registry.lookup(&token).expect("live");
    // No read-only mode (2026-12-10): the lane token of an `mcp:on` profile may delegate.
    assert!(b.allowed_tools.contains("delegate_task"));
    assert!(cred.bind_task("lane-1", "ses-1", "task-1", "task-1", 0));
    assert_eq!(
        registry.lookup(&token).unwrap().current_task_id.as_deref(),
        Some("task-1")
    );
    assert!(cred.clear_task("lane-1", "ses-1"));
    assert!(registry.lookup(&token).unwrap().current_task_id.is_none());
    // The session ends.
    drop(s);
    assert!(registry.lookup(&token).is_none());
    assert!(cred.session_of("lane-1").is_none());
}

// ---- request_approval / get_approval_result ----------------------------------------------------

/// The confirm card tools: both need `mcp_approval_request`; the card is never made with a live
/// token in its title, detail or options; no options are 예 / 아니요 and the question is title +
/// line break + detail; the call answers at once (non-blocking) and the result is read through
/// the group port with the caller's own binding.
#[tokio::test]
async fn confirm_card_tools_gate_secret_defaults_and_pass_through() {
    let f = fx().await;
    let t = f.h.running_owner("alpha", "p").await;
    let me = binding_of(&f.h.run_of(&t));
    let ask = |detail: &str, options: Option<Vec<&str>>| RequestApprovalArgs {
        title: "Deploy?".into(),
        detail: detail.into(),
        options: options.map(|o| o.into_iter().map(str::to_owned).collect()),
    };
    // The switch is off in `Gate::all()`: both tools are `feature.disabled`, nothing is made.
    let o = f.b.request_approval(me.clone(), ask("d", None)).await;
    assert_eq!(code(&o), Some("feature.disabled"));
    let o =
        f.b.get_approval_result(
            me.clone(),
            ApprovalResultArgs {
                card_id: "cfm-1".into(),
            },
        )
        .await;
    assert_eq!(code(&o), Some("feature.disabled"));
    assert!(f.group.cards.lock().unwrap().is_empty());
    f.gate.on(feature::MCP_APPROVAL_REQUEST);
    // A live token anywhere in the card: refused, nothing made.
    let token = f
        .tokens
        .issue(crate::mcp::auth::tests::binding("ag-a", "ses-x"))
        .unwrap();
    let tok = token.expose().to_owned();
    let o =
        f.b.request_approval(me.clone(), ask(&format!("use {tok}"), None))
            .await;
    assert_eq!(code(&o), Some("message.contains_secret"));
    assert!(f.group.cards.lock().unwrap().is_empty());
    // Made: the id at once, pending, with the note.
    let v = ok(&f.b.request_approval(me.clone(), ask("ship v2", None)).await).clone();
    assert_eq!(v["cardId"], "cfm-1");
    assert_eq!(v["state"], "pending");
    assert_eq!(v["note"], "the answer grants no permission");
    assert_eq!(v["expiresAtMs"], 77);
    {
        let cards = f.group.cards.lock().unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].0, me.agent_id);
        assert_eq!(cards[0].1, "Deploy?\nship v2");
        assert_eq!(cards[0].2, ["예", "아니요"]);
    }
    // Given options are kept as given.
    ok(&f
        .b
        .request_approval(me.clone(), ask("which", Some(vec!["A", "B", "C"])))
        .await);
    assert_eq!(f.group.cards.lock().unwrap()[1].2, ["A", "B", "C"]);
    // The result: the caller's own card only (the fake answers for the asking agent only).
    let v = ok(&f
        .b
        .get_approval_result(
            me.clone(),
            ApprovalResultArgs {
                card_id: "cfm-1".into(),
            },
        )
        .await)
    .clone();
    assert_eq!(v["state"], "answered");
    assert_eq!(v["answer"], "예");
    let other = binding_of(&H::lane_run("ag-other", "p"));
    let o =
        f.b.get_approval_result(
            other,
            ApprovalResultArgs {
                card_id: "cfm-1".into(),
            },
        )
        .await;
    assert_eq!(code(&o), Some("confirm.unknown"));
}
