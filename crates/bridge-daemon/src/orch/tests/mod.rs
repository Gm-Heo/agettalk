//! Orchestrator tests (SEC-DLG-01..09) with the in-memory fakes of `fakes.rs`. These use
//! [`fakes::TestGates`] (owner toggle only, so a gate can be shut per test); the last
//! test runs with the real gates and the owner switches off and shows every entry refused.

/// Shared with the MCP backend tests (`mcp/backend_tests.rs`).
pub(crate) mod fakes;

use std::sync::Arc;
use std::time::Duration;

use bridge_rooms::challenge::{ChallengeKind, sha256};
use bridge_rooms::clock::{Clock, ManualClock};
use bridge_rooms::features::Feature;
use bridge_rooms::tasks::{DelegationError, LockError, Mode, TaskState};

use super::lanes::{Delivery, LaneSignal};
use super::principal::{Caller, Principal, SystemReason};
use super::queue::TaskSpec;
use super::store::{ApprovedSchedule, DeliveryMark, Origin, StandingScope};
use super::{
    ApprovalProof, Canceller, DELIVERY_WATCH_MS, HeldDecision, OrchError, Orchestrator,
    TASK_IDLE_MS,
};
use fakes::{
    FakeLanes, FakeSink, FakeStore, GROUP, H, WALL0, env_default, harness, harness_raw, stored,
};

fn mins(n: u64) -> Duration {
    Duration::from_secs(60 * n)
}

// ----------------------------------------------------------------------------- SEC-DLG-01, 02

/// SEC-DLG-01: an agent never delegates to itself.
#[tokio::test]
async fn sec_dlg_01_self_delegation_refused() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    let run = h.run_of(&t);
    let e = h
        .delegate(&run, "alpha", "q", false, "k1")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Delegation(DelegationError::SelfTarget));
    assert_eq!(e.code(), "delegation.cycle");
    // A lane the owner talks to directly cannot either.
    let e = h
        .delegate(&H::lane_run("ag-b", "p"), "beta", "q", false, "k2")
        .await
        .unwrap_err();
    assert_eq!(e.code(), "delegation.cycle");
    assert_eq!(h.store.d().tasks.len(), 1, "nothing stored");
}

/// SEC-DLG-02: A → B → A is refused (ancestor agents, the lane a tree came from included).
#[tokio::test]
async fn sec_dlg_02_ancestor_cycle_refused() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    let b = h.running_child(&h.run_of(&t), "beta", "q", "k1").await;
    let e = h
        .delegate(&h.run_of(&b), "alpha", "r", false, "k2")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Delegation(DelegationError::Cycle));
    // B → C is fine.
    h.delegate(&h.run_of(&b), "gamma", "r", false, "k3")
        .await
        .unwrap();
}

/// SEC-DLG-02: a tree delegated from a lane without a task keeps that lane's agent as an
/// ancestor (gamma's lane → delta → gamma is a cycle).
#[tokio::test]
async fn sec_dlg_02_running_ancestor_lane_refused() {
    let h = harness().await;
    let root = h
        .running_child(&H::lane_run("ag-c", "p"), "delta", "q", "k1")
        .await;
    let e = h
        .delegate(&h.run_of(&root), "gamma", "r", false, "k2")
        .await
        .unwrap_err();
    assert_eq!(e.code(), "delegation.cycle");
}

// ---------------------------------------------------------------------------------- SEC-DLG-03

/// SEC-DLG-03: depth ≤ 2 and children ≤ 4.
#[tokio::test]
async fn sec_dlg_03_depth_children_tree() {
    let h = harness().await;
    let t0 = h.running_owner("alpha", "p").await;
    let t1 = h.running_child(&h.run_of(&t0), "beta", "q", "d1").await;
    let t2 = h.running_child(&h.run_of(&t1), "gamma", "r", "d2").await;
    assert_eq!(h.store.rec(&t2).depth, 2);
    let e = h
        .delegate(&h.run_of(&t2), "delta", "p", false, "d3")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Delegation(DelegationError::Depth));
    assert_eq!(e.code(), "delegation.limit");

    // Children: t1 and three more make four, then refused.
    let run = h.run_of(&t0);
    let targets = ["gamma", "delta", "gamma"];
    for (i, target) in targets.iter().enumerate() {
        h.delegate(&run, target, "q", false, &format!("c{i}"))
            .await
            .unwrap();
    }
    let e = h
        .delegate(&run, "gamma", "r", false, "c9")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Delegation(DelegationError::Children));
}

/// SEC-DLG-03: at most 6 delegation calls per run per minute; at most 2 delegated runs at once.
#[tokio::test]
async fn sec_dlg_03_concurrency_and_rate() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let targets = ["beta", "gamma", "delta", "beta", "gamma", "delta"];
    for (i, t) in targets.iter().enumerate() {
        h.delegate(&run, t, "q", false, &format!("r{i}"))
            .await
            .unwrap();
    }
    let e = h
        .delegate(&run, "beta", "r", false, "r9")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Delegation(DelegationError::Rate));
    h.advance(mins(1));
    h.delegate(&run, "beta", "r", false, "r10").await.unwrap();

    // Concurrency: three delegations covered by standing approvals, on three lanes and three
    // projects (every task takes its project's write lock, so one project would run one).
    let h = harness().await;
    for (agent, digest, project) in [("ag-b", 2u8, "p"), ("ag-c", 3, "q"), ("ag-d", 4, "r")] {
        h.store.d().standing.push((
            format!("sa-{agent}"),
            StandingScope {
                target_agent: agent.into(),
                project: project.into(),
                profile_digest: [digest; 32],
                from_agent: None,
            },
            1,
        ));
    }
    let run = H::lane_run("ag-a", "q");
    let mut ids = Vec::new();
    for (i, (t, project)) in [("beta", "p"), ("gamma", "q"), ("delta", "r")]
        .iter()
        .enumerate()
    {
        let th = h
            .delegate(&run, t, project, false, &format!("s{i}"))
            .await
            .unwrap();
        assert_eq!(th.state, TaskState::Queued, "standing approval used");
        ids.push(th.task_id);
    }
    h.o.tick().await;
    let written: usize = ids.iter().map(|t| h.lanes.writes_of(t)).sum();
    assert_eq!(written, 2, "at most two delegated runs at once");
    let waiting = ids
        .iter()
        .filter(|t| h.state(t) == TaskState::Queued)
        .count();
    assert_eq!(waiting, 1);
}

/// A tick in which nothing changed leaves no wake-up behind: the dispatcher sleeps until the
/// next tick instead of spinning (it once woke itself on every empty lock step, and read the
/// outbox in a busy loop; after shutdown that was a warning per read).
#[tokio::test]
async fn an_idle_tick_does_not_wake_the_dispatcher() {
    let h = harness().await;
    let woken = || tokio::time::timeout(Duration::from_millis(20), h.o.notify.notified());
    // Whatever recovery left behind.
    let _ = woken().await;
    h.o.tick().await;
    assert!(woken().await.is_err(), "an idle tick woke the dispatcher");
}

// ---------------------------------------------------------------------------------- SEC-DLG-04

/// SEC-DLG-04: both the caller and the target must be allowed in the project.
#[tokio::test]
async fn sec_dlg_04_project_permission_both_sides() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    h.env.d().denied.insert(("ag-a".to_owned(), "q".to_owned()));
    let e = h
        .delegate(&run, "beta", "q", false, "k1")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Denied("project"));
    assert_eq!(e.code(), "delegation.denied");
    h.env.d().denied.insert(("ag-b".to_owned(), "r".to_owned()));
    let e = h
        .delegate(&run, "beta", "r", false, "k2")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Denied("project"));
    // Unknown project, unknown or inactive target.
    assert_eq!(
        h.delegate(&run, "beta", "nope", false, "k3")
            .await
            .unwrap_err(),
        OrchError::Denied("project")
    );
    h.env.agent_mut("ag-c", |a| a.active = false);
    assert_eq!(
        h.delegate(&run, "gamma", "p", false, "k4")
            .await
            .unwrap_err(),
        OrchError::Denied("target")
    );
    assert!(h.store.d().tasks.is_empty());
}

/// SEC-DLG-04: every task may write (no read-only mode since 2026-12-10), so only an agent with
/// MCP on takes one, whatever the origin; nothing is stored for a refused one.
#[tokio::test]
async fn sec_dlg_04_target_needs_mcp_on() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let e = h
        .delegate(&run, "nomcp", "q", false, "k1")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Denied("target"));
    let e = h.submit_owner("nomcp", "q", "g1").await.unwrap_err();
    assert_eq!(e, OrchError::Denied("target"));
    assert!(h.store.d().tasks.is_empty());
}

// ---------------------------------------------------------------------------------- SEC-DLG-05

/// SEC-DLG-05: two rw tasks in one project are never dispatched together.
#[tokio::test]
async fn sec_dlg_05_two_rw_never_together() {
    let h = harness().await;
    let t1 = h.submit_owner("alpha", "p", "g1").await.unwrap().task_id;
    let t2 = h.submit_owner("beta", "p", "g2").await.unwrap().task_id;
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t1), 1);
    assert_eq!(h.lanes.writes_of(&t2), 0);
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    h.sent(&t1).await;
    h.o.mark_succeeded_by_owner(&t1).await.unwrap();
    h.o.tick().await;
    assert_eq!(
        h.lanes.writes_of(&t2),
        1,
        "the next writer goes after the first"
    );
    // The first one's input can never be written any more.
    let (_, first) = h.lanes.last(&t1).unwrap();
    assert!(!first.guard.still_valid());
    let (_, second) = h.lanes.last(&t2).unwrap();
    assert!(second.guard.still_valid());
}

/// SEC-DLG-05: a fence that is no longer current is refused right before the write.
#[tokio::test]
async fn sec_dlg_05_stale_fence_refused() {
    let h = harness().await;
    let t = h.submit_owner("alpha", "p", "g1").await.unwrap().task_id;
    h.o.tick().await;
    let (_, input) = h.lanes.last(&t).unwrap();
    assert!(input.guard.still_valid(), "queued, not yet written");
    // The task is cancelled before the lane's turn: its lock goes, the fence is stale.
    h.o.cancel(&t, Canceller::Pc).await.unwrap();
    assert!(!input.guard.still_valid());
    // A new boot's lock table: no earlier fence is ever valid there.
    let h2 = harness().await;
    let t2 = h2.submit_owner("alpha", "p", "g1").await.unwrap().task_id;
    h2.o.tick().await;
    let (_, fresh) = h2.lanes.last(&t2).unwrap();
    assert!(fresh.guard.still_valid());
    assert!(!input.guard.still_valid());
}

/// SEC-DLG-05: handoff round trip: parent `waiting_child` with an invalid fence, child with a
/// new one; the child ends, the parent runs again with another new fence.
#[tokio::test]
async fn sec_dlg_05_handoff_round_trip() {
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let (_, p_input) = h.lanes.last(&parent).unwrap();
    let run = h.run_of(&parent);
    let child = h
        .delegate(&run, "beta", "p", true, "h1")
        .await
        .unwrap()
        .task_id;
    assert_eq!(
        h.state(&child),
        TaskState::PendingApproval,
        "rw is always signed"
    );
    h.approve(&child).await.unwrap();
    h.o.tick().await;
    assert_eq!(h.state(&parent), TaskState::WaitingChild);
    assert!(
        !p_input.guard.still_valid(),
        "the parent's fence is invalid"
    );
    let (_, c_input) = h.lanes.last(&child).unwrap();
    assert!(c_input.guard.still_valid());
    h.sent(&child).await;
    h.o.complete_by_run(&h.run_of(&child), &child, &h.code_of(&child))
        .await
        .unwrap();
    assert_eq!(h.state(&child), TaskState::Succeeded);
    assert_eq!(h.state(&parent), TaskState::Running);
    assert!(p_input.guard.still_valid(), "the parent got a new fence");
    assert!(!c_input.guard.still_valid());
}

/// SEC-DLG-05: an ancestor's lock that was not handed down to the caller is refused at once (no
/// wait, no deadlock): the grandparent holds `p` and the caller works in `q`.
#[tokio::test]
async fn sec_dlg_05_ancestor_holds_immediate() {
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let mid = h.running_child(&h.run_of(&parent), "beta", "q", "h0").await;
    let e = h
        .delegate(&h.run_of(&mid), "gamma", "p", false, "h1")
        .await
        .unwrap_err();
    assert_eq!(e.code(), "lock.ancestor_holds");
    // The caller cannot hand down a lock it does not hold either.
    let e = h
        .delegate(&h.run_of(&mid), "gamma", "p", true, "h2")
        .await
        .unwrap_err();
    assert_eq!(e.code(), "lock.ancestor_holds");
    assert_eq!(h.state(&parent), TaskState::Running, "the holder is untouched");

    // A handoff of a lock the caller does not hold is refused too.
    let h = harness().await;
    let other = h.running_owner("gamma", "q").await;
    let e = h
        .delegate(&h.run_of(&other), "beta", "r", true, "h2")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Lock(LockError::NotHolder));
}

/// The child handed `parent`'s lock is approved and dispatched: the parent `waiting_child` with
/// a fence that is no longer valid, the child `running` with a valid one.
async fn dispatch_handed_down(h: &H, parent: &str, child: &str) {
    let (_, p_input) = h.lanes.last(parent).unwrap();
    assert!(h.store.rec(child).handoff, "handed down without being asked");
    h.approve(child).await.unwrap();
    h.o.tick().await;
    assert_eq!(h.state(parent), TaskState::WaitingChild);
    assert!(!p_input.guard.still_valid(), "the parent's fence is invalid");
    let (_, c_input) = h.lanes.last(child).unwrap();
    assert!(c_input.guard.still_valid());
    h.sent(child).await;
    assert_eq!(h.state(child), TaskState::Running);
}

/// The handed-down child ends: the lock goes back to the parent (running, a new valid fence).
async fn finish_handed_down(h: &H, parent: &str, child: &str) {
    let (_, p_input) = h.lanes.last(parent).unwrap();
    let (_, c_input) = h.lanes.last(child).unwrap();
    h.o.complete_by_run(&h.run_of(child), child, &h.code_of(child))
        .await
        .unwrap();
    assert_eq!(h.state(child), TaskState::Succeeded);
    assert_eq!(h.state(parent), TaskState::Running);
    assert!(p_input.guard.still_valid(), "the parent got its lock back");
    assert!(!c_input.guard.still_valid());
}

/// SEC-DLG-05: a task on `p` asks another agent on `p` (`ask_agent`: no handoff asked for):
/// the caller holds `p`, so its lock is handed down; it comes back when the child ends.
#[tokio::test]
async fn sec_dlg_05_ask_into_own_project_hands_the_lock_down() {
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let child = h
        .delegate(&h.run_of(&parent), "beta", "p", false, "ask1")
        .await
        .unwrap()
        .task_id;
    assert_eq!(h.state(&child), TaskState::PendingApproval);
    dispatch_handed_down(&h, &parent, &child).await;
    finish_handed_down(&h, &parent, &child).await;
}

/// SEC-DLG-05: the same for `request_review` into the caller's own project.
#[tokio::test]
async fn sec_dlg_05_review_into_own_project_hands_the_lock_down() {
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let child = h
        .o
        .submit(TaskSpec {
            origin: Origin::Review,
            caller: Caller::Run(h.run_of(&parent)),
            target: "beta".into(),
            project: "p".into(),
            instruction: "Review request: module x".into(),
            handoff: false,
            idempotency_key: "review-1".into(),
            max_runtime_ms: None,
        })
        .await
        .unwrap()
        .task_id;
    dispatch_handed_down(&h, &parent, &child).await;
    finish_handed_down(&h, &parent, &child).await;
}

/// SEC-DLG-05: a deep chain on one project, A → B → C: each hands the lock down (only the
/// deepest holds a valid fence) and gets it back as its child ends, in order.
#[tokio::test]
async fn sec_dlg_05_deep_chain_on_one_project() {
    let h = harness().await;
    let a = h.running_owner("alpha", "p").await;
    let b = h
        .delegate(&h.run_of(&a), "beta", "p", false, "deep1")
        .await
        .unwrap()
        .task_id;
    dispatch_handed_down(&h, &a, &b).await;
    let c = h
        .delegate(&h.run_of(&b), "gamma", "p", false, "deep2")
        .await
        .unwrap()
        .task_id;
    dispatch_handed_down(&h, &b, &c).await;
    assert_eq!(h.state(&a), TaskState::WaitingChild, "still waiting for B");
    let (_, a_input) = h.lanes.last(&a).unwrap();
    assert!(!a_input.guard.still_valid());
    finish_handed_down(&h, &b, &c).await;
    assert_eq!(h.state(&a), TaskState::WaitingChild, "B still holds it");
    assert!(!a_input.guard.still_valid());
    finish_handed_down(&h, &a, &b).await;
}

/// SEC-DLG-05 (2026-12-14): a lock wait has no time limit. A non-ancestor holder that works for
/// 10 hours keeps the next writer `waiting_lock` (never `lock_timeout`); once the holder ends,
/// the waiter runs.
#[tokio::test]
async fn sec_dlg_05_a_lock_wait_has_no_time_limit() {
    let h = harness().await;
    let t1 = h.running_owner("alpha", "p").await;
    let t2 = h.submit_owner("beta", "p", "g2").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    // The holder keeps printing for 10 hours.
    for _ in 0..(10 * 12) {
        h.advance(mins(5));
        h.signal(&t1, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t1), TaskState::Running);
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    assert_eq!(h.lanes.writes_of(&t2), 0);
    // The holder's process ends: the lock goes to the waiter.
    h.signal(&t1, LaneSignal::Exited).await;
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t2), 1);
}

/// SEC-DLG-05 (2026-12-14): two running trees that delegate into each other's project (A holds
/// `p` and its child waits for `q`; B holds `q` and its child asks for `p`) are no deadlock: a
/// parent that delegates into another project keeps running, so both children just wait (no
/// time limit) and each runs once the holder of its project is done. (A cycle of handed-off,
/// blocked parents is refused at once: `bridge-rooms` `a_cross_tree_cycle_is_refused_at_once`.)
#[tokio::test]
async fn sec_dlg_05_cross_project_children_of_running_parents_just_wait() {
    let h = harness().await;
    let a = h.running_owner("alpha", "p").await;
    let b = h.running_owner("beta", "q").await;
    let ca = h
        .delegate(&h.run_of(&a), "gamma", "q", false, "ca")
        .await
        .unwrap()
        .task_id;
    h.approve(&ca).await.unwrap();
    h.o.tick().await;
    assert_eq!(h.state(&ca), TaskState::WaitingLock);
    let cb = h
        .delegate(&h.run_of(&b), "delta", "p", false, "cb")
        .await
        .unwrap()
        .task_id;
    h.approve(&cb).await.unwrap();
    h.o.tick().await;
    assert_eq!(h.state(&cb), TaskState::WaitingLock, "not lock_deadlock");
    // Both holders keep working for 5 hours; both children wait.
    for _ in 0..(5 * 12) {
        h.advance(mins(5));
        h.signal(&a, LaneSignal::Output).await;
        h.signal(&b, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&ca), TaskState::WaitingLock);
    assert_eq!(h.state(&cb), TaskState::WaitingLock);
    h.signal(&b, LaneSignal::Exited).await;
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&ca), 1);
    assert_eq!(h.lanes.writes_of(&cb), 0, "A still holds p");
}

/// H1 (2026-12-14): a task waiting for the holder's lock does not keep the holder's own
/// handoff child off its lane: A holds `p`, X (another tree) waits for `p` on lane beta/p, and
/// A's child into `p` on beta/p still starts with the handed-down lock.
#[tokio::test]
async fn a_lock_waiter_does_not_keep_the_holders_child_off_its_lane() {
    let h = harness().await;
    let a = h.running_owner("alpha", "p").await;
    let x = h.submit_owner("beta", "p", "gx").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&x), TaskState::WaitingLock);
    let child = h
        .delegate(&h.run_of(&a), "beta", "p", false, "h1")
        .await
        .unwrap()
        .task_id;
    dispatch_handed_down(&h, &a, &child).await;
    assert_eq!(h.state(&x), TaskState::WaitingLock);
    finish_handed_down(&h, &a, &child).await;
    assert_eq!(h.lanes.writes_of(&x), 0, "A holds p again");
}

/// H1 (2026-12-14): two delegated tasks of other trees waiting for `p` fill both delegated
/// slots; the holder's handoff child takes its parent's place and starts anyway.
#[tokio::test]
async fn lock_waiters_in_the_delegated_slots_do_not_block_the_holders_child() {
    let h = harness().await;
    let a = h.running_owner("alpha", "p").await;
    let b = h.running_owner("beta", "q").await;
    let c = h.running_owner("gamma", "r").await;
    let d1 = h
        .delegate(&h.run_of(&b), "delta", "p", false, "d1")
        .await
        .unwrap()
        .task_id;
    h.approve(&d1).await.unwrap();
    let d2 = h
        .delegate(&h.run_of(&c), "beta", "p", false, "d2")
        .await
        .unwrap()
        .task_id;
    h.approve(&d2).await.unwrap();
    h.o.tick().await;
    assert_eq!(h.state(&d1), TaskState::WaitingLock);
    assert_eq!(h.state(&d2), TaskState::WaitingLock);
    let child = h
        .delegate(&h.run_of(&a), "gamma", "p", false, "h2")
        .await
        .unwrap()
        .task_id;
    dispatch_handed_down(&h, &a, &child).await;
    finish_handed_down(&h, &a, &child).await;
}

// ---------------------------------------------------------------------------------- SEC-DLG-06

/// SEC-DLG-06: an approved action whose live data changed before dispatch runs zero times.
#[tokio::test]
async fn sec_dlg_06_digest_mismatch_zero_execution() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let t = h
        .delegate(&run, "beta", "q", false, "k1")
        .await
        .unwrap()
        .task_id;
    h.approve(&t).await.unwrap();
    assert_eq!(h.state(&t), TaskState::Queued);
    h.env.agent_mut("ag-b", |a| a.profile_digest = [9; 32]);
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Failed);
    assert_eq!(h.reason(&t).as_deref(), Some("approval_stale"));
    assert_eq!(h.lanes.writes_of(&t), 0);

    // Changed before the signature arrives: the approval is stale, the task stays pending.
    let t2 = h
        .delegate(&run, "gamma", "q", false, "k2")
        .await
        .unwrap()
        .task_id;
    let req = h.o.approval_challenge(&t2, "brg-1", "dev-1").await.unwrap();
    h.env.d().projects[1].file_id = "fid-moved".into();
    let proof = ApprovalProof::for_test(
        ChallengeKind::DelegationApprove,
        &t2,
        "dev-1",
        GROUP,
        sha256(req.text.as_bytes()),
    );
    assert_eq!(
        h.o.approve(&proof).await.unwrap_err(),
        OrchError::ApprovalStale
    );
    assert_eq!(h.state(&t2), TaskState::PendingApproval);
}

/// SEC-DLG-06: without a valid signature nothing runs.
#[tokio::test]
async fn sec_dlg_06_no_signature_zero_execution() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let t = h
        .delegate(&run, "beta", "q", false, "k1")
        .await
        .unwrap()
        .task_id;
    for _ in 0..5 {
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::PendingApproval);
    // A signature over other text, of another kind, for another task, another group.
    let wrong = [
        ApprovalProof::for_test(
            ChallengeKind::DelegationApprove,
            &t,
            "dev-1",
            GROUP,
            [0; 32],
        ),
        ApprovalProof::for_test(ChallengeKind::AiApprove, &t, "dev-1", GROUP, [0; 32]),
        ApprovalProof::for_test(
            ChallengeKind::DelegationApprove,
            &t,
            "dev-1",
            "grp-x",
            [0; 32],
        ),
    ];
    for p in &wrong {
        assert!(h.o.approve(p).await.is_err());
    }
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::PendingApproval);
    assert_eq!(h.lanes.writes_of(&t), 0);
    assert!(h.lanes.d().ensured.is_empty());
}

/// Several chat rooms: a task's approval is bound to the room its project is
/// (`OrchEnv::room_of_project`). A proof signed in another room is stale, and so is one for a
/// task whose room is gone; the signed text names the right room.
#[tokio::test]
async fn proof_from_another_room_is_stale() {
    let h = harness().await;
    h.env
        .d()
        .project_rooms
        .insert("q".into(), "grp-q".into());
    let run = H::lane_run("ag-a", "q");
    let t = h
        .delegate(&run, "beta", "q", false, "k1")
        .await
        .unwrap()
        .task_id;
    let req = h.o.approval_challenge(&t, "brg-1", "dev-1").await.unwrap();
    assert_eq!(req.binding.room_id, "grp-q");
    let digest = sha256(req.text.as_bytes());
    let other = ApprovalProof::for_test(ChallengeKind::DelegationApprove, &t, "dev-1", GROUP, digest);
    assert_eq!(
        h.o.approve(&other).await.unwrap_err(),
        OrchError::ApprovalStale
    );
    assert_eq!(h.state(&t), TaskState::PendingApproval);
    let own = ApprovalProof::for_test(ChallengeKind::DelegationApprove, &t, "dev-1", "grp-q", digest);
    h.o.approve(&own).await.unwrap();
    assert_eq!(h.state(&t), TaskState::Queued);
}

/// SEC-DLG-06 (2026-12-14): a pending approval has no time limit. Hours later (five here) it is
/// still pending with zero runs, and the owner's signature then sends it (the live action is
/// checked as ever: a change since is `approval.stale`). The emergency lock rejects every pending
/// one (`rejected{emergency_locked}`), zero runs, and a signature made before the lock is refused.
#[tokio::test]
async fn sec_dlg_06_pending_waits_for_owner_and_emergency_lock_rejects() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let t = h
        .delegate(&run, "beta", "q", false, "k1")
        .await
        .unwrap()
        .task_id;
    let req = h.o.approval_challenge(&t, "brg-1", "dev-1").await.unwrap();
    for _ in 0..5 {
        h.advance(mins(60));
        h.o.tick().await;
    }
    // (5 hours: within the tree's 8-hour wall budget, which is not about the wait.)
    assert_eq!(h.state(&t), TaskState::PendingApproval, "5 hours later");
    assert_eq!(h.lanes.writes_of(&t), 0);
    // A change of the live action since: stale, nothing changes.
    h.env.agent_mut("ag-b", |a| a.profile_digest = [9; 32]);
    let proof = ApprovalProof::for_test(
        ChallengeKind::DelegationApprove,
        &t,
        "dev-1",
        GROUP,
        sha256(req.text.as_bytes()),
    );
    assert_eq!(
        h.o.approve(&proof).await.unwrap_err(),
        OrchError::ApprovalStale
    );
    assert_eq!(h.state(&t), TaskState::PendingApproval);
    h.env.agent_mut("ag-b", |a| a.profile_digest = [2; 32]);
    h.o.approve(&proof).await.unwrap();
    assert_eq!(h.state(&t), TaskState::Queued);
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t), 1, "sent once the owner signed");

    // The emergency lock ends every pending approval; nothing runs.
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let mut pending = Vec::new();
    for (i, target) in ["beta", "gamma"].iter().enumerate() {
        let t = h
            .delegate(&run, target, "q", false, &format!("e{i}"))
            .await
            .unwrap()
            .task_id;
        pending.push(t);
    }
    let req =
        h.o.approval_challenge(&pending[0], "brg-1", "dev-1")
            .await
            .unwrap();
    h.env.d().emergency = true;
    h.o.tick().await;
    for t in &pending {
        assert_eq!(h.state(t), TaskState::Rejected);
        assert_eq!(h.reason(t).as_deref(), Some("emergency_locked"));
        assert_eq!(h.lanes.writes_of(t), 0);
    }
    let proof = ApprovalProof::for_test(
        ChallengeKind::DelegationApprove,
        &pending[0],
        "dev-1",
        GROUP,
        sha256(req.text.as_bytes()),
    );
    assert_eq!(
        h.o.approve(&proof).await.unwrap_err(),
        OrchError::EmergencyLocked
    );
    h.env.d().emergency = false;
    assert_eq!(
        h.o.approve(&proof).await.unwrap_err(),
        OrchError::AlreadyTerminal
    );
    h.o.tick().await;
    assert!(pending.iter().all(|t| h.lanes.writes_of(t) == 0));
}

/// M3 (2026-12-14): the emergency lock purges what waits to run: a `waiting_lock` and a
/// `queued` task are `cancelled{emergency_locked}` (system) and never written, the lock wait
/// is gone; the running holder is left to the rooms.
#[tokio::test]
async fn the_emergency_lock_purges_queued_and_lock_waiting_tasks() {
    let h = harness().await;
    let t1 = h.running_owner("alpha", "p").await;
    let t2 = h.submit_owner("beta", "p", "g2").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    let t3 = h.submit_owner("beta", "p", "g3").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t3), TaskState::Queued, "its lane is t2's");
    h.env.d().emergency = true;
    h.o.tick().await;
    for t in [&t2, &t3] {
        assert_eq!(h.state(t), TaskState::Cancelled);
        assert_eq!(h.reason(t).as_deref(), Some("emergency_locked"));
    }
    assert_eq!(h.state(&t1), TaskState::Running);
    h.env.d().emergency = false;
    h.signal(&t1, LaneSignal::Exited).await;
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t2), 0);
    assert_eq!(h.lanes.writes_of(&t3), 0);
}

/// 2026-12-14 review: an emergency lock that cannot be read refuses new work (fail closed) but
/// purges nothing: pending approvals, queued and lock-waiting tasks stay as they are.
#[tokio::test]
async fn an_unreadable_emergency_lock_purges_nothing() {
    let h = harness().await;
    let _t1 = h.running_owner("alpha", "p").await;
    let t2 = h.submit_owner("beta", "p", "g2").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    let t3 = h.submit_owner("beta", "p", "g3").await.unwrap().task_id;
    let run = H::lane_run("ag-a", "p");
    let d = h
        .delegate(&run, "gamma", "q", false, "u1")
        .await
        .unwrap()
        .task_id;
    h.env.d().emergency_unread = true;
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    assert_eq!(h.state(&t3), TaskState::Queued);
    assert_eq!(h.state(&d), TaskState::PendingApproval);
    assert!(h.submit_owner("beta", "q", "g4").await.is_err(), "refused");
}

/// SEC-DLG-06: a prompt the PTY detected is never pre-approved: a standing approval covers the
/// delegation, not the CLI's prompt; only the owner's answer moves the task on. (Every
/// delegation writes since 2026-12-10; the standing approval only sends the task.)
#[tokio::test]
async fn sec_dlg_06_pty_prompt_never_preapproved() {
    let h = harness().await;
    h.store.d().standing.push((
        "sa-1".into(),
        StandingScope {
            target_agent: "ag-b".into(),
            project: "q".into(),
            profile_digest: [2; 32],
            from_agent: None,
        },
        5,
    ));
    let run = H::lane_run("ag-a", "p");
    let t = h.delegate(&run, "beta", "q", false, "k1").await.unwrap();
    assert_eq!(t.state, TaskState::Queued);
    let t = t.task_id;
    h.o.tick().await;
    h.sent(&t).await;
    h.signal(&t, LaneSignal::PromptDetected).await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    for _ in 0..3 {
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    assert_eq!(h.lanes.writes_of(&t), 1, "nothing written for the prompt");
    h.signal(&t, LaneSignal::PromptAnswered).await;
    assert_eq!(h.state(&t), TaskState::Running);
}

/// SEC-DLG-06: a standing approval counts only in its scope and while it has uses left.
#[tokio::test]
async fn sec_dlg_06_standing_scope_expiry_uses() {
    let h = harness().await;
    h.store.d().standing.push((
        "sa-1".into(),
        StandingScope {
            target_agent: "ag-b".into(),
            project: "q".into(),
            profile_digest: [2; 32],
            from_agent: Some("ag-a".into()),
        },
        1,
    ));
    let run = H::lane_run("ag-a", "p");
    let other_project = h.delegate(&run, "beta", "r", false, "k1").await.unwrap();
    assert_eq!(other_project.state, TaskState::PendingApproval);
    let first = h.delegate(&run, "beta", "q", false, "k2").await.unwrap();
    assert_eq!(first.state, TaskState::Queued);
    let used_up = h.delegate(&run, "beta", "q", false, "k3").await.unwrap();
    assert_eq!(used_up.state, TaskState::PendingApproval);
    // The feature off: never used.
    h.store.d().standing[0].2 = 5;
    h.env.d().toggles.set(Feature::StandingApprovals, false);
    let off = h.delegate(&run, "beta", "q", false, "k4").await.unwrap();
    assert_eq!(off.state, TaskState::PendingApproval);
}

// ---------------------------------------------------------------------------------- SEC-DLG-07

/// SEC-DLG-07 (T66): what an agent prints or posts never creates or routes a task.
#[tokio::test]
async fn sec_dlg_07_agent_text_creates_no_task() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    let before = h.store.d().tasks.len();
    // Output (its text is never even handed over), from the lane and from unknown lanes.
    for _ in 0..10 {
        h.signal(&t, LaneSignal::Output).await;
        h.o.on_lane_signal("lane-ag-b-q", LaneSignal::Output).await;
        h.o.on_lane_signal("lane-ag-b-q", LaneSignal::PromptDetected)
            .await;
    }
    h.o.tick().await;
    assert_eq!(h.store.d().tasks.len(), before);
    // The only entry needs a caller principal that fits the origin.
    let e =
        h.o.submit(TaskSpec {
            origin: Origin::Delegation,
            caller: Caller::Owner {
                device_id: "dev-1".into(),
            },
            target: "beta".into(),
            project: "q".into(),
            instruction: "@beta do it".into(),
            handoff: false,
            idempotency_key: "x".into(),
            max_runtime_ms: None,
        })
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Denied("caller"));
    assert_eq!(h.store.d().tasks.len(), before);
}

// ---------------------------------------------------------------------------------- SEC-DLG-08

fn restart_store() -> FakeStore {
    let s = FakeStore::default();
    let cases = [
        ("running", TaskState::Running, Origin::OwnerMsg),
        ("dispatching", TaskState::Dispatching, Origin::Delegation),
        ("awaiting", TaskState::AwaitingApproval, Origin::Schedule),
        ("waiting_child", TaskState::WaitingChild, Origin::Delegation),
        ("queued_owner", TaskState::Queued, Origin::OwnerMsg),
        ("queued_deleg", TaskState::Queued, Origin::Delegation),
        ("waiting_lock", TaskState::WaitingLock, Origin::Review),
        (
            "pending_deleg",
            TaskState::PendingApproval,
            Origin::Delegation,
        ),
        (
            "pending_owner",
            TaskState::PendingApproval,
            Origin::OwnerMsg,
        ),
        ("held", TaskState::Held, Origin::Delegation),
        ("done", TaskState::Succeeded, Origin::Delegation),
    ];
    for (id, state, origin) in cases {
        s.seed(stored(id, state, origin));
    }
    s
}

/// SEC-DLG-08: in-flight tasks become `needs_confirmation{bridge_restart}`; nothing re-runs.
#[tokio::test]
async fn sec_dlg_08_restart_running_needs_confirmation() {
    let h = harness_raw(restart_store(), true);
    let report = h.o.recover().await.unwrap();
    for id in ["running", "dispatching", "awaiting", "waiting_child"] {
        assert_eq!(h.state(id), TaskState::NeedsConfirmation, "{id}");
        assert_eq!(h.reason(id).as_deref(), Some("bridge_restart"));
    }
    assert_eq!(report.needs_confirmation.len(), 4);
    assert_eq!(h.state("pending_owner"), TaskState::PendingApproval);
    assert_eq!(h.state("held"), TaskState::Held);
    assert_eq!(h.state("done"), TaskState::Succeeded);
}

/// SEC-DLG-08: waiting tasks become `held`; the dispatcher starts nothing after a restart.
#[tokio::test]
async fn sec_dlg_08_restart_queued_held_zero_dispatch() {
    let h = harness_raw(restart_store(), true);
    // Before recovery: no submit, no dispatch.
    assert_eq!(
        h.submit_owner("alpha", "p", "g1").await.unwrap_err(),
        OrchError::Unavailable
    );
    h.o.tick().await;
    assert!(h.lanes.d().ensured.is_empty());
    h.o.recover().await.unwrap();
    for id in [
        "queued_owner",
        "queued_deleg",
        "waiting_lock",
        "pending_deleg",
    ] {
        assert_eq!(h.state(id), TaskState::Held, "{id}");
    }
    for _ in 0..5 {
        h.o.tick().await;
        h.advance(mins(1));
    }
    assert!(h.lanes.d().ensured.is_empty(), "no lane touched");
    assert!(h.lanes.d().writes.is_empty(), "zero dispatch");
    // Only the owner's explicit decision queues one again.
    assert_eq!(
        h.o.resume_held("queued_owner", HeldDecision::Rerun, None)
            .await
            .unwrap_err(),
        OrchError::ApprovalStale,
        "the stored action digest is not the live one (seeded with zeros)"
    );
    assert_eq!(
        h.o.resume_held("queued_deleg", HeldDecision::Rerun, None)
            .await
            .unwrap_err(),
        OrchError::Denied("signature_required")
    );
}

/// SEC-DLG-08: every state change commits its `task.state` row in the same transaction; a
/// failed store changes neither (and recovery stays closed).
#[tokio::test]
async fn sec_dlg_08_outbox_same_transaction() {
    let h = harness_raw(restart_store(), true);
    h.store.d().fail = true;
    assert_eq!(h.o.recover().await.unwrap_err(), OrchError::Unavailable);
    assert!(h.store.d().outbox.is_empty());
    assert_eq!(h.state("running"), TaskState::Running);
    h.o.tick().await;
    assert!(h.lanes.d().ensured.is_empty());
    h.store.d().fail = false;
    h.o.recover().await.unwrap();
    let d = h.store.d();
    assert_eq!(d.changes.len(), d.outbox.len(), "one row per change");
    for ((task, _, to, _), (row, _)) in d.changes.iter().zip(d.outbox.iter()) {
        assert_eq!(row.payload["taskId"], task.as_str());
        assert_eq!(row.payload["state"], to.as_str());
    }
    drop(d);
    // Sent after the commit, in order, then acknowledged.
    let sent = h.sink.rows.lock().unwrap().len();
    assert_eq!(sent, h.store.d().outbox.len());
    assert!(h.store.d().outbox.iter().all(|(_, acked)| *acked));
}

// ---------------------------------------------------------------------------------- SEC-DLG-09

/// SEC-DLG-09: the same (run, idempotencyKey) is the same task.
#[tokio::test]
async fn sec_dlg_09_idempotency_key_same_task() {
    let h = harness().await;
    let run = H::lane_run("ag-a", "p");
    let a = h.delegate(&run, "beta", "q", false, "same").await.unwrap();
    let b = h.delegate(&run, "beta", "q", false, "same").await.unwrap();
    assert_eq!(a.task_id, b.task_id);
    assert!(!a.existing && b.existing);
    assert_eq!(h.store.d().tasks.len(), 1);
    // Another run's same key is another task.
    let other = H::lane_run("ag-c", "p");
    let c = h
        .delegate(&other, "beta", "q", false, "same")
        .await
        .unwrap();
    assert_ne!(c.task_id, a.task_id);
}

// ------------------------------------------------------------------------------ cancel, runs

/// A cancel and a completion racing: the first commit wins, the other is refused.
#[tokio::test]
async fn cancel_race_first_commit_wins() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    let run = h.run_of(&t);
    let code = h.code_of(&t);
    let (c, f) = tokio::join!(
        h.o.cancel(
            &t,
            Canceller::Owner {
                device_id: "dev-1".into()
            }
        ),
        h.o.complete_by_run(&run, &t, &code)
    );
    assert!(c.is_ok() != f.is_ok(), "exactly one wins: {c:?} {f:?}");
    let end = h.state(&t);
    assert!(matches!(end, TaskState::Cancelled | TaskState::Succeeded));

    let t2 = h.running_owner("beta", "q").await;
    let run2 = h.run_of(&t2);
    let code2 = h.code_of(&t2);
    let (f, c) = tokio::join!(
        h.o.complete_by_run(&run2, &t2, &code2),
        h.o.cancel(&t2, Canceller::Pc)
    );
    assert!(c.is_ok() != f.is_ok(), "exactly one wins: {c:?} {f:?}");
    // Nothing changes a terminal task.
    assert!(h.o.cancel(&t2, Canceller::Pc).await.is_err());
}

/// A parent run cancels its own children only; the owner's cancel cascades.
#[tokio::test]
async fn cancel_propagation() {
    let h = harness().await;
    let p = h.running_owner("alpha", "p").await;
    let c1 = h.running_child(&h.run_of(&p), "beta", "q", "c1").await;
    let g = h.running_child(&h.run_of(&c1), "gamma", "r", "g1").await;
    // alpha's run may not cancel its grandchild.
    let e =
        h.o.cancel(&g, Canceller::ParentRun(h.run_of(&p)))
            .await
            .unwrap_err();
    assert_eq!(e, OrchError::Denied("not_parent"));
    // The owner's cancel of the root cascades, deepest first.
    let done = h.o.cancel(&p, Canceller::Pc).await.unwrap();
    assert_eq!(done, vec![g.clone(), c1.clone(), p.clone()]);
    for t in [&p, &c1, &g] {
        assert_eq!(h.state(t), TaskState::Cancelled);
    }
    let stops = h.lanes.d().stops.len();
    assert_eq!(stops, 3, "running lanes are stopped");
}

/// `delivery_unknown` (from the lane or the watchdog): `needs_confirmation`, never written again.
#[tokio::test]
async fn unknown_delivery_never_rewritten() {
    let h = harness().await;
    let t = h.submit_owner("alpha", "p", "g1").await.unwrap().task_id;
    h.o.tick().await;
    let (lane, input) = h.lanes.last(&t).unwrap();
    h.o.on_lane_signal(
        &lane.room_id,
        LaneSignal::Delivery {
            message_id: input.message_id.clone(),
            state: Delivery::Unknown,
        },
    )
    .await;
    assert_eq!(h.state(&t), TaskState::NeedsConfirmation);
    assert_eq!(h.reason(&t).as_deref(), Some("write_unknown"));
    assert!(!input.guard.still_valid());
    for _ in 0..5 {
        h.o.tick().await;
        h.advance(mins(1));
    }
    assert_eq!(h.lanes.writes_of(&t), 1);

    // The watchdog: no answer from the lane at all.
    let t2 = h.submit_owner("beta", "q", "g2").await.unwrap().task_id;
    h.o.tick().await;
    h.advance(Duration::from_millis(DELIVERY_WATCH_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::NeedsConfirmation);
    let (lane2, input2) = h.lanes.last(&t2).unwrap();
    assert!(
        !input2.guard.still_valid(),
        "a copy still queued is never written"
    );
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t2), 1);
    // Item 2: the input may be in the CLI, so the lane is stopped before the lock goes.
    let stops = h.lanes.d().stops.clone();
    assert!(stops.iter().any(|l| l == &lane2), "watchdog stops the lane");
    assert!(
        stops.iter().any(|l| l == &lane),
        "unknown delivery stops the lane"
    );
}

/// Item 2: an rw task whose delivery is unknown (watchdog) keeps nobody writing in its project
/// without its lock: the lane is stopped first, the task stays `needs_confirmation` and is never
/// written again; a cancel while `dispatching` (input handed to the lane) stops the lane too.
#[tokio::test]
async fn unknown_or_cancelled_dispatch_stops_the_lane_before_the_lock_goes() {
    let h = harness().await;
    let t = h.submit_owner("alpha", "p", "w1").await.unwrap().task_id;
    h.o.tick().await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.advance(Duration::from_millis(DELIVERY_WATCH_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::NeedsConfirmation);
    {
        let d = h.lanes.d();
        assert!(d.stops.iter().any(|l| l == &lane));
    }
    for _ in 0..3 {
        h.o.tick().await;
    }
    assert_eq!(h.lanes.writes_of(&t), 1, "never written again");
    assert_eq!(h.state(&t), TaskState::NeedsConfirmation);

    // Cancel while `dispatching` (handed to the lane, no `sent` yet).
    let t2 = h.submit_owner("beta", "q", "w2").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t2), TaskState::Dispatching);
    let (lane2, _) = h.lanes.last(&t2).unwrap();
    h.o.cancel(&t2, Canceller::Pc).await.unwrap();
    assert_eq!(h.state(&t2), TaskState::Cancelled);
    assert!(h.lanes.d().stops.iter().any(|l| l == &lane2));
}

/// An owner task with a 30-minute `maxRuntime`, `running` for `run_mins`, then waiting on a
/// prompt (`awaiting_approval`).
async fn waiting_on_prompt(h: &H, key: &str, run_mins: u64) -> String {
    let t =
        h.o.submit(TaskSpec {
            origin: Origin::OwnerMsg,
            caller: Caller::Owner {
                device_id: "dev-1".into(),
            },
            target: "alpha".into(),
            project: "p".into(),
            instruction: "run the tests".into(),
            handoff: false,
            idempotency_key: key.into(),
            max_runtime_ms: Some(30 * 60 * 1000),
        })
        .await
        .unwrap()
        .task_id;
    h.o.tick().await;
    h.sent(&t).await;
    for _ in 0..run_mins {
        h.advance(mins(1));
        h.signal(&t, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::Running);
    h.signal(&t, LaneSignal::PromptDetected).await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    t
}

/// 2026-12-14 review: a prompt still shown on the lane's screen keeps its task waiting however
/// long, card or not (the owner answers a card-less one by typed text or keys): the task keeps
/// its lock and its lane's lease, the lane is not stopped, and the next task on the project
/// writes nothing. Only once the prompt is gone (its answer or stale signal lost) does the task
/// run again (`running{prompt_cleared}`, `prompt_gone`, after the grace); the lock goes only
/// when the run ends, and then the next task runs.
#[tokio::test]
async fn a_shown_prompt_keeps_the_lock_and_only_a_gone_one_resumes() {
    use super::{PROMPT_GONE_GRACE_MS, TASK_IDLE_MS};
    let h = harness().await;
    let t = waiting_on_prompt(&h, "na", 0).await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    // A card-less prompt is on the screen.
    h.lanes.d().prompts.insert(lane.room_id.clone(), true);
    let next = h.submit_owner("beta", "p", "g-next").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&next), TaskState::WaitingLock);
    for _ in 0..(5 * 12) {
        h.advance(mins(5));
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::AwaitingApproval, "shown: it waits");
    assert_eq!(h.state(&next), TaskState::WaitingLock, "the lock stays");
    assert_eq!(h.lanes.writes_of(&next), 0);
    assert!(
        !h.lanes
            .d()
            .releases
            .iter()
            .any(|(l, _)| l.room_id == lane.room_id),
        "the lease stays the run's"
    );
    assert!(!h.lanes.d().stops.contains(&lane), "never stopped");
    // The prompt left the screen and that signal was lost: it runs again, not before the
    // grace counted from now on, and the lock is still its own.
    h.lanes.d().prompts.insert(lane.room_id.clone(), false);
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Running);
    assert_eq!(h.reason(&t).as_deref(), Some("prompt_gone"));
    assert_eq!(h.lanes.writes_of(&next), 0, "still its lock");
    h.advance(Duration::from_millis(TASK_IDLE_MS));
    h.o.tick().await;
    assert_eq!(
        h.state(&t),
        TaskState::OutputReady,
        "ended, the lane is free"
    );
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&next), 1, "the next task runs after it");

    // Gone right after it was detected: the grace first.
    let h = harness().await;
    let t = waiting_on_prompt(&h, "nb", 0).await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.lanes.d().prompts.insert(lane.room_id.clone(), false);
    h.advance(Duration::from_millis(PROMPT_GONE_GRACE_MS - 1));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    h.advance(Duration::from_millis(1));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Running);
}

/// 2026-12-14: a prompt waits for its owner without a time limit (the owner may answer hours
/// later, after reopening the app): no `wait_timeout`, the lane is not stopped, the lock and the
/// lane's system lease stay the run's (the lease is kept alive every tick). The time it waited
/// does not count against `maxRuntime`: after the answer the run has what was left (here 20 of
/// 30 minutes), and the lease lasts until the moved deadline. A prompt that leaves the screen
/// unanswered (`interaction.resolved{stale}`) makes it `running` again the same way. A process
/// gone while it waits ends the task `failed`; `waiting_child` stays bounded by the parent's
/// own `maxRuntime`.
#[tokio::test]
async fn a_prompt_waits_for_its_owner_and_the_wait_does_not_count() {
    let h = harness().await;
    let t = waiting_on_prompt(&h, "wait-answer", 10).await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    for hour in 1..=6 {
        h.advance(mins(60));
        h.o.tick().await;
        assert_eq!(h.state(&t), TaskState::AwaitingApproval, "{hour} h");
        // The system lease is kept: until what is left of the run (20 minutes) from now, plus
        // one renewal step.
        let d = h.lanes.d();
        let (l, reason, until) = d.extends.last().cloned().expect("extended");
        assert_eq!((l, reason), (lane.clone(), SystemReason::OwnerTask));
        let step = Duration::from_millis(super::WAIT_LEASE_STEP_MS);
        assert_eq!(until, h.clock.now() + mins(20) + step, "{hour} h");
    }
    // Renewed once a step, not every tick.
    let before = h.lanes.d().extends.len();
    for _ in 0..10 {
        h.advance(Duration::from_secs(1));
        h.o.tick().await;
    }
    assert_eq!(h.lanes.d().extends.len(), before, "not every tick");
    h.advance(Duration::from_millis(super::WAIT_LEASE_STEP_MS));
    h.o.tick().await;
    assert_eq!(h.lanes.d().extends.len(), before + 1, "once a step");
    assert!(h.lanes.d().stops.is_empty(), "the lane is not stopped");
    assert!(h.o.st().held.contains_key(&t), "the lock stays the run's");
    assert!(h.lanes.d().releases.is_empty(), "the lease stays the run's");
    // The owner answers six hours later.
    h.signal(&t, LaneSignal::PromptAnswered).await;
    assert_eq!(h.state(&t), TaskState::Running);
    assert_eq!(h.reason(&t).as_deref(), Some("prompt_answered"));
    let until = h.lanes.d().extends.last().map(|e| e.2);
    assert_eq!(
        until,
        Some(h.clock.now() + mins(20)),
        "lease to the moved deadline"
    );
    // 20 minutes of work are left (output every minute keeps the idle clock away).
    for m in 1..20 {
        h.advance(mins(1));
        h.signal(&t, LaneSignal::Output).await;
        h.o.tick().await;
        assert_eq!(h.state(&t), TaskState::Running, "{m} min after the answer");
    }
    h.advance(mins(1));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::TimedOut);
    assert_eq!(h.reason(&t).as_deref(), Some("max_runtime"));

    // The prompt leaves the screen unanswered: running again, nothing answered, and the wait
    // did not count either.
    let h = harness().await;
    let t = waiting_on_prompt(&h, "wait-cleared", 25).await;
    h.advance(mins(90));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    h.signal(&t, LaneSignal::PromptCleared).await;
    assert_eq!(h.state(&t), TaskState::Running);
    assert_eq!(h.reason(&t).as_deref(), Some("prompt_cleared"));
    // A stale prompt of a running task changes nothing.
    h.signal(&t, LaneSignal::PromptCleared).await;
    assert_eq!(h.state(&t), TaskState::Running);
    for _ in 1..5 {
        h.advance(mins(1));
        h.signal(&t, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::Running, "5 minutes were left");
    h.advance(mins(1));
    h.o.tick().await;
    assert_eq!(h.reason(&t).as_deref(), Some("max_runtime"));
    // A second prompt later is a second wait (it does not count either).
    let h = harness().await;
    let t = waiting_on_prompt(&h, "wait-twice", 5).await;
    h.advance(mins(30));
    h.signal(&t, LaneSignal::PromptAnswered).await;
    for _ in 0..5 {
        h.advance(mins(1));
        h.signal(&t, LaneSignal::Output).await;
        h.o.tick().await;
    }
    h.signal(&t, LaneSignal::PromptDetected).await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    h.advance(mins(120));
    h.o.tick().await;
    h.signal(&t, LaneSignal::PromptCleared).await;
    for _ in 1..20 {
        h.advance(mins(1));
        h.signal(&t, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t), TaskState::Running, "20 of 30 minutes worked");
    h.advance(mins(1));
    h.o.tick().await;
    assert_eq!(h.reason(&t).as_deref(), Some("max_runtime"));

    // `waiting_child`: the parent's own `maxRuntime` (5 minutes here) bounds it, while its
    // child (4 hours) is still busy.
    let h = harness().await;
    let parent =
        h.o.submit(TaskSpec {
            origin: Origin::OwnerMsg,
            caller: Caller::Owner {
                device_id: "dev-1".into(),
            },
            target: "alpha".into(),
            project: "p".into(),
            instruction: "run the tests".into(),
            handoff: false,
            idempotency_key: "short-parent".into(),
            max_runtime_ms: Some(5 * 60 * 1000),
        })
        .await
        .unwrap()
        .task_id;
    h.o.tick().await;
    h.sent(&parent).await;
    let child = h
        .delegate(&h.run_of(&parent), "beta", "p", true, "h1")
        .await
        .unwrap()
        .task_id;
    h.approve(&child).await.unwrap();
    h.o.tick().await;
    h.sent(&child).await;
    assert_eq!(h.state(&parent), TaskState::WaitingChild);
    assert_eq!(h.state(&child), TaskState::Running);
    for _ in 0..5 {
        h.advance(mins(1));
        h.signal(&child, LaneSignal::Output).await;
    }
    h.o.tick().await;
    assert_eq!(h.state(&parent), TaskState::TimedOut);
    assert_eq!(h.reason(&parent).as_deref(), Some("wait_timeout"));
    assert!(!h.o.st().runs.contains_key(&parent));

    // A process gone while it waits for a prompt's answer.
    let h = harness().await;
    let t = h.running_owner("gamma", "r").await;
    h.signal(&t, LaneSignal::PromptDetected).await;
    h.signal(&t, LaneSignal::Exited).await;
    assert_eq!(h.state(&t), TaskState::Failed);
    assert_eq!(h.reason(&t).as_deref(), Some("process_exit"));
}

/// A `waiting_child` parent that times out or whose process exits: its handed-off child is
/// `cancelled{parent_ended}` by the system, the child's lane (CLI) is stopped, and the lent lock
/// is free afterwards (a new rw task on the project runs; the ended parent never gets it back).
#[tokio::test]
async fn waiting_child_parent_end_cancels_the_handed_off_child() {
    async fn setup(h: &H, key: &str) -> (String, String) {
        let parent =
            h.o.submit(TaskSpec {
                origin: Origin::OwnerMsg,
                caller: Caller::Owner {
                    device_id: "dev-1".into(),
                },
                target: "alpha".into(),
                project: "p".into(),
                instruction: "run the tests".into(),
                handoff: false,
                idempotency_key: key.into(),
                max_runtime_ms: Some(5 * 60 * 1000),
            })
            .await
            .unwrap()
            .task_id;
        h.o.tick().await;
        h.sent(&parent).await;
        let child = h
            .delegate(&h.run_of(&parent), "beta", "p", true, "h1")
            .await
            .unwrap()
            .task_id;
        h.approve(&child).await.unwrap();
        h.o.tick().await;
        h.sent(&child).await;
        assert_eq!(h.state(&parent), TaskState::WaitingChild);
        assert_eq!(h.state(&child), TaskState::Running);
        (parent, child)
    }
    async fn lock_is_free(h: &H, key: &str) {
        let next = h.submit_owner("gamma", "p", key).await.unwrap().task_id;
        h.o.tick().await;
        assert_eq!(h.lanes.writes_of(&next), 1, "the project lock is free");
    }

    // Timeout of the parent's own maxRuntime.
    let h = harness().await;
    let (parent, child) = setup(&h, "t-parent").await;
    let (child_lane, c_input) = h.lanes.last(&child).unwrap();
    h.advance(mins(5));
    h.signal(&child, LaneSignal::Output).await;
    h.o.tick().await;
    assert_eq!(h.state(&parent), TaskState::TimedOut);
    assert_eq!(h.state(&child), TaskState::Cancelled);
    assert_eq!(h.reason(&child).as_deref(), Some("parent_ended"));
    assert!(h.lanes.d().stops.iter().any(|l| l == &child_lane));
    assert!(!c_input.guard.still_valid(), "the child's fence ended");
    assert!(!h.o.st().runs.contains_key(&child));
    assert!(!h.o.st().held.contains_key(&parent));
    assert!(!h.o.st().held.contains_key(&child));
    lock_is_free(&h, "after-timeout").await;

    // The parent's process exits while it waits.
    let h = harness().await;
    let (parent, child) = setup(&h, "x-parent").await;
    let (child_lane, _) = h.lanes.last(&child).unwrap();
    h.signal(&parent, LaneSignal::Exited).await;
    assert_eq!(h.state(&parent), TaskState::Failed);
    assert_eq!(h.reason(&parent).as_deref(), Some("process_exit"));
    assert_eq!(h.state(&child), TaskState::Cancelled);
    assert_eq!(h.reason(&child).as_deref(), Some("parent_ended"));
    assert!(h.lanes.d().stops.iter().any(|l| l == &child_lane));
    lock_is_free(&h, "after-exit").await;
}

/// Item 9: a child whose parent has ended is never dispatched (`task.parent_ended`).
#[tokio::test]
async fn child_of_an_ended_parent_is_refused_at_the_recheck() {
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let child = h
        .delegate(&h.run_of(&parent), "beta", "q", false, "c1")
        .await
        .unwrap()
        .task_id;
    h.approve(&child).await.unwrap();
    // The parent completes before the child's turn.
    h.o.complete_by_run(&h.run_of(&parent), &parent, &h.code_of(&parent))
        .await
        .unwrap();
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&child), 0);
    assert_eq!(h.state(&child), TaskState::Failed);
    assert_eq!(h.reason(&child).as_deref(), Some("task_parent_ended"));
}

/// Item 9: the owner's cancel and a delegation racing: whichever goes first, no open
/// descendant of the cancelled task is left behind.
#[tokio::test]
async fn cancel_leaves_no_open_descendant_under_a_racing_delegation() {
    let h = harness().await;
    h.store.d().yield_reads = true;
    let p = h.running_owner("alpha", "p").await;
    let run = h.run_of(&p);
    let (c, d) = tokio::join!(
        h.o.cancel(&p, Canceller::Pc),
        h.delegate(&run, "beta", "q", false, "race")
    );
    c.unwrap();
    let tree: Vec<_> = h
        .store
        .d()
        .tasks
        .values()
        .filter(|t| t.root_task_id == p)
        .cloned()
        .collect();
    for t in &tree {
        assert!(t.state.is_terminal(), "{} is {:?}", t.task_id, t.state);
    }
    // Either it was made first (and cancelled) or refused (its caller task ended).
    match d {
        Ok(hd) => assert_eq!(h.state(&hd.task_id), TaskState::Cancelled),
        Err(e) => assert_eq!(e, OrchError::Denied("caller_task")),
    }
}

/// Item 4: concurrent `delegate_task` calls never pass the children limit together.
#[tokio::test]
async fn concurrent_delegations_respect_the_children_limit() {
    let h = harness().await;
    let t0 = h.running_owner("alpha", "p").await;
    h.store.d().yield_reads = true;
    let run = h.run_of(&t0);
    let (a, b, c, d, e) = tokio::join!(
        h.delegate(&run, "beta", "q", false, "x1"),
        h.delegate(&run, "gamma", "q", false, "x2"),
        h.delegate(&run, "delta", "q", false, "x3"),
        h.delegate(&run, "beta", "r", false, "x4"),
        h.delegate(&run, "gamma", "r", false, "x5"),
    );
    let all = [a, b, c, d, e];
    let made = all.iter().filter(|r| r.is_ok()).count();
    assert_eq!(made, 4, "{all:?}");
    assert!(all.contains(&Err(OrchError::Delegation(DelegationError::Children))));
    let children = h
        .store
        .d()
        .tasks
        .values()
        .filter(|t| t.parent_task_id.as_deref() == Some(t0.as_str()))
        .count();
    assert_eq!(children, 4);
}

/// The screen's quiet alone → `output_ready` only after [`TASK_IDLE_MS`] (10 minutes) with no
/// output at all; the session log's turn end (after output that followed the input) → after
/// [`super::TURN_END_QUIET_MS`]; exit → `failed`. Never `succeeded` by itself. Since 2026-12-14
/// no time limit by default: a run busy for 12 hours keeps running (no `maxRuntime`, no lease
/// lapse), and its owner's cancel or its process's end still ends it and frees its lane.
#[tokio::test]
async fn run_watch_outcomes() {
    use super::TURN_END_QUIET_MS;
    assert_eq!(TASK_IDLE_MS, 10 * 60_000);
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    h.advance(Duration::from_millis(TASK_IDLE_MS - 1000));
    h.signal(&t, LaneSignal::Output).await;
    h.advance(Duration::from_millis(TASK_IDLE_MS - 1000));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Running, "output keeps it running");
    h.advance(Duration::from_millis(1000));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::OutputReady);

    let t2 = h.running_owner("beta", "q").await;
    h.signal(&t2, LaneSignal::Exited).await;
    assert_eq!(h.state(&t2), TaskState::Failed);
    assert_eq!(h.reason(&t2).as_deref(), Some("process_exit"));

    // A long build: output every 5 minutes for 12 hours, no turn end. Never ended by time.
    let t3 = h.running_owner("gamma", "r").await;
    let (lane3, input3) = h.lanes.last(&t3).unwrap();
    assert!(
        input3.until > h.clock.now() + Duration::from_secs(100 * 365 * 24 * 3600),
        "the lane's system lease lasts as long as the unlimited run"
    );
    for _ in 0..(12 * 12) {
        h.advance(mins(5));
        h.signal(&t3, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t3), TaskState::Running);
    assert!(!h.lanes.d().stops.contains(&lane3), "never stopped by time");
    // Its process dies: the task fails and its lane slot goes.
    h.signal(&t3, LaneSignal::Exited).await;
    assert_eq!(h.state(&t3), TaskState::Failed);
    assert_eq!(h.reason(&t3).as_deref(), Some("process_exit"));
    assert!(!h.o.st().lane_runs.contains_key(&lane3.room_id));

    // The log's turn end: one before any output is not this run's; after output, a short
    // quiet ends the run.
    let t4 = h.running_owner("delta", "q").await;
    h.signal(&t4, LaneSignal::TurnEnd).await;
    h.advance(Duration::from_millis(TURN_END_QUIET_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t4), TaskState::Running, "an earlier turn's end");
    h.signal(&t4, LaneSignal::Output).await;
    h.signal(&t4, LaneSignal::TurnEnd).await;
    h.advance(Duration::from_millis(TURN_END_QUIET_MS - 1));
    h.o.tick().await;
    assert_eq!(h.state(&t4), TaskState::Running);
    h.advance(Duration::from_millis(1));
    h.o.tick().await;
    assert_eq!(h.state(&t4), TaskState::OutputReady);

    // Busy for 12 hours, then the owner cancels: stopped; the lock is held until the process
    // is gone, then free.
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t5 = h.running_owner("alpha", "p").await;
    let (lane5, _) = h.lanes.last(&t5).unwrap();
    for _ in 0..(12 * 12) {
        h.advance(mins(5));
        h.signal(&t5, LaneSignal::Output).await;
        h.o.tick().await;
    }
    assert_eq!(h.state(&t5), TaskState::Running);
    h.o.cancel(&t5, Canceller::Pc).await.unwrap();
    assert_eq!(h.state(&t5), TaskState::Cancelled);
    assert!(h.lanes.d().stops.contains(&lane5));
    lock_held_until_exit(&h, &[&lane5.room_id], "p", "after-12h").await;
}

/// L1 (2026-12-14): a turn end counts only while the CLI stays quiet after it. The screen's
/// redraw right after the turn end keeps it; output later (a new turn, more after a
/// `max_tokens` stop) drops it, so the short quiet no longer ends the run, until the log's
/// next turn end.
#[tokio::test]
async fn a_turn_end_counts_only_while_the_cli_stays_quiet() {
    use super::{TASK_IDLE_MS, TURN_END_QUIET_MS, TURN_END_REDRAW_MS};
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    h.signal(&t, LaneSignal::Output).await;
    h.signal(&t, LaneSignal::TurnEnd).await;
    // The redraw just after it.
    h.advance(Duration::from_millis(TURN_END_REDRAW_MS - 1));
    h.signal(&t, LaneSignal::Output).await;
    // The CLI goes on.
    h.advance(Duration::from_millis(3_000));
    h.signal(&t, LaneSignal::Output).await;
    h.advance(Duration::from_millis(TURN_END_QUIET_MS * 3));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Running, "the CLI went on after it");
    // Its next turn end, then quiet: done.
    h.signal(&t, LaneSignal::Output).await;
    h.signal(&t, LaneSignal::TurnEnd).await;
    h.advance(Duration::from_millis(TURN_END_REDRAW_MS - 1));
    h.signal(&t, LaneSignal::Output).await;
    h.advance(Duration::from_millis(TURN_END_QUIET_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::OutputReady);
    assert!(TURN_END_QUIET_MS * 3 < TASK_IDLE_MS);
}

/// Only the run's own token completes its task (T76).
#[tokio::test]
async fn final_only_from_own_run() {
    let h = harness().await;
    let t1 = h.running_owner("alpha", "p").await;
    let t2 = h.running_owner("beta", "q").await;
    let run2 = h.run_of(&t2);
    let c1 = h.code_of(&t1);
    let c2 = h.code_of(&t2);
    assert_ne!(c1, c2, "one code per dispatch");
    assert_eq!(
        h.o.complete_by_run(&run2, &t1, &c1).await.unwrap_err(),
        OrchError::Denied("not_own_task")
    );
    let mut forged = h.run_of(&t1);
    forged.lane_room_id = run2.lane_room_id.clone();
    assert_eq!(
        h.o.complete_by_run(&forged, &t1, &c1).await.unwrap_err(),
        OrchError::Denied("not_own_run")
    );
    // The run's own token alone is not enough (T76): the code of this dispatch is required.
    for wrong in ["", "done-0", c2.as_str()] {
        assert_eq!(
            h.o.complete_by_run(&h.run_of(&t1), &t1, wrong)
                .await
                .unwrap_err(),
            OrchError::CompletionCode
        );
    }
    assert_eq!(h.state(&t1), TaskState::Running);
    h.o.complete_by_run(&h.run_of(&t1), &t1, &c1).await.unwrap();
    assert_eq!(h.state(&t1), TaskState::Succeeded);
    // Single use: the code died with the run.
    assert!(!h.o.holds_live_completion_code(&c1));
    assert!(h.o.complete_by_run(&h.run_of(&t1), &t1, &c1).await.is_err());
}

/// T76 (item 1): the code is fresh per dispatch, only in the input text (after the
/// instruction), single line for a single-line instruction (a shell lane takes it), and the
/// note fits the budget of `COMPLETION_NOTE_MAX_BYTES`.
#[tokio::test]
async fn completion_code_is_per_dispatch_and_in_the_text_only() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    let code = h.code_of(&t);
    let (_, input) = h.lanes.last(&t).unwrap();
    assert!(input.text.starts_with("run the tests "));
    assert!(input.text.contains(&code));
    assert!(!input.text.contains('\n'));
    assert!(input.text.len() - "run the tests".len() <= super::COMPLETION_NOTE_MAX_BYTES);
    // Nowhere in the group's events.
    for (row, _) in h.store.d().outbox.iter() {
        assert!(!row.payload.to_string().contains(&code));
    }
    // A multi-line instruction keeps its lines; the note follows a blank line.
    let text = super::dispatch::task_text("line one\nline two", "task-x", "done-ab", false);
    assert!(text.starts_with("line one\nline two\n\n[agettalk: "));
    // Only a schedule fire's note speaks of `conditionMet` (item 8); one line either way.
    assert!(!text.contains("conditionMet"));
    let sched = super::dispatch::task_text("check it", "task-x", "done-ab", true);
    assert!(sched.contains("conditionMet:true"));
    assert!(sched.contains("final:true"));
    assert!(!sched.contains('\n'));
    // The longest task id and code still fit the note budget, the schedule note too.
    for schedule in [false, true] {
        let long = super::dispatch::task_text("x", &"t".repeat(128), &"c".repeat(64), schedule);
        assert!(long.len() - 2 <= super::COMPLETION_NOTE_MAX_BYTES);
    }
}

/// A schedule fire: only from an active approved schedule, always a new generation, idempotent
/// per occurrence.
#[tokio::test]
async fn schedule_fire_uses_its_approved_schedule() {
    let h = harness().await;
    h.store.d().schedules.insert(
        "sch-1".into(),
        ApprovedSchedule {
            schedule_id: "sch-1".into(),
            agent_id: "ag-b".into(),
            project: "q".into(),
            mode: Mode::ReadWrite,
            active: true,
            fail_on_prompt: false,
        },
    );
    let fire = |key: &str| TaskSpec {
        origin: Origin::Schedule,
        caller: Caller::Scheduler {
            schedule_id: "sch-1".into(),
            occurrence_key: key.into(),
        },
        target: "beta".into(),
        project: "q".into(),
        instruction: "nightly tests".into(),
        handoff: false,
        idempotency_key: key.into(),
        max_runtime_ms: None,
    };
    let a = h.o.submit(fire("2026-12-09T03:00@UTC")).await.unwrap();
    assert_eq!(a.state, TaskState::Queued);
    let again = h.o.submit(fire("2026-12-09T03:00@UTC")).await.unwrap();
    assert_eq!(again.task_id, a.task_id);
    h.o.tick().await;
    let ensured = h.lanes.d().ensured.clone();
    assert_eq!(ensured.len(), 1);
    assert_eq!(
        ensured[0].2,
        Principal::System(SystemReason::Schedule),
        "a system principal"
    );
    assert!(ensured[0].3, "a new generation");
    // A paused schedule fires nothing.
    h.store.d().schedules.get_mut("sch-1").unwrap().active = false;
    assert_eq!(
        h.o.submit(fire("2026-12-10T03:00@UTC")).await.unwrap_err(),
        OrchError::Denied("schedule")
    );
}

/// A fire of `sch-1` (agent beta, project q, ro) with `onPrompt` as given, dispatched and sent.
async fn scheduled_running(h: &H, fail_on_prompt: bool) -> String {
    h.store.d().schedules.insert(
        "sch-1".into(),
        ApprovedSchedule {
            schedule_id: "sch-1".into(),
            agent_id: "ag-b".into(),
            project: "q".into(),
            mode: Mode::ReadWrite,
            active: true,
            fail_on_prompt,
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
            instruction: "nightly tests".into(),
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

/// `onPrompt: fail`: a prompt in a scheduled run ends it `failed{on_prompt_fail}` at once (the
/// lane stops, nothing is answered or written); `wait` keeps the old `awaiting_approval`.
#[tokio::test]
async fn schedule_on_prompt_fail_ends_the_run_and_never_answers() {
    let h = harness().await;
    let t = scheduled_running(&h, true).await;
    let (lane, input) = h.lanes.last(&t).unwrap();
    h.signal(&t, LaneSignal::PromptDetected).await;
    assert_eq!(h.state(&t), TaskState::Failed);
    assert_eq!(h.reason(&t).as_deref(), Some("on_prompt_fail"));
    assert!(h.lanes.d().stops.iter().any(|l| l == &lane));
    assert!(!input.guard.still_valid());
    assert_eq!(h.lanes.writes_of(&t), 1, "nothing written for the prompt");
    assert!(!h.o.st().runs.contains_key(&t));
    // `wait`: unchanged.
    let h = harness().await;
    let t = scheduled_running(&h, false).await;
    h.signal(&t, LaneSignal::PromptDetected).await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
}

/// `send_message{conditionMet:true}`: only the run's own token with this dispatch's code, only
/// for a scheduled task; the scheduler takes the mark once.
#[tokio::test]
async fn condition_met_needs_the_own_run_and_a_schedule_task() {
    let h = harness().await;
    let t = scheduled_running(&h, false).await;
    let code = h.code_of(&t);
    assert_eq!(
        h.o.note_condition_met(&h.run_of(&t), &t, "done-0")
            .await
            .unwrap_err(),
        OrchError::CompletionCode
    );
    assert!(!h.o.take_condition_met(&t));
    h.o.note_condition_met(&h.run_of(&t), &t, &code)
        .await
        .unwrap();
    assert!(h.o.take_condition_met(&t));
    assert!(!h.o.take_condition_met(&t), "taken once");
    assert_eq!(
        h.state(&t),
        TaskState::Running,
        "the task itself is unchanged"
    );
    // An owner's task is not a monitor run.
    let o = h.running_owner("alpha", "p").await;
    assert_eq!(
        h.o.note_condition_met(&h.run_of(&o), &o, &h.code_of(&o))
            .await
            .unwrap_err(),
        OrchError::Denied("not_schedule_task")
    );
}

/// `task.state` rows carry no instruction, no path, no token.
#[tokio::test]
async fn task_state_rows_hold_no_secret() {
    let h = harness().await;
    let t = h.running_owner("alpha", "p").await;
    h.o.flush_outbox().await;
    let rows = h.sink.rows.lock().unwrap().clone();
    assert!(!rows.is_empty());
    for r in rows.iter().filter(|r| r.payload["taskId"] == t.as_str()) {
        assert_eq!(r.kind, "task.state");
        assert_eq!(r.room_id, GROUP);
        assert_eq!(r.payload["project"], "p");
        let text = r.payload.to_string();
        assert!(!text.contains("run the tests"), "{text}");
        assert!(r.payload.get("instruction").is_none());
    }
}

// ------------------------------------------------------------------ re-review fixes (2026-12-09)

/// A second rw task (gamma) on `project`: not dispatched while `room`'s stopped lane may still
/// run; dispatched once its process is gone.
async fn lock_held_until_exit(h: &H, rooms: &[&str], project: &str, key: &str) {
    let t2 = h.submit_owner("gamma", project, key).await.unwrap().task_id;
    for _ in 0..3 {
        h.o.tick().await;
        h.advance(Duration::from_secs(1));
    }
    assert_eq!(
        h.lanes.writes_of(&t2),
        0,
        "not while the CLI may still write"
    );
    assert_eq!(h.state(&t2), TaskState::WaitingLock);
    for (i, room) in rooms.iter().enumerate() {
        h.lane_exits(room).await;
        h.o.tick().await;
        let last = i + 1 == rooms.len();
        assert_eq!(
            h.lanes.writes_of(&t2),
            usize::from(last),
            "after {room} exited"
        );
    }
    assert!(h.o.stopping_lanes().is_empty());
}

/// Item 1: on every stop path (cancel, `maxRuntime`, a cancelled prompt wait, `write_unknown`,
/// `on_prompt_fail`) the project lock, the lane's slot and its system lease stay held until the
/// lane's process is gone; a second rw task on the project is dispatched only then.
#[tokio::test]
async fn stopped_lane_keeps_its_lock_until_its_process_is_gone() {
    // Cancel.
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t = h.running_owner("alpha", "p").await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.o.cancel(&t, Canceller::Pc).await.unwrap();
    assert_eq!(h.state(&t), TaskState::Cancelled);
    assert!(h.lanes.d().stops.contains(&lane));
    assert!(
        !h.lanes.d().releases.iter().any(|(l, _)| l == &lane),
        "the lease stays the run's"
    );
    assert_eq!(
        h.o.st().lane_runs.get(&lane.room_id),
        Some(&t),
        "the slot stays taken"
    );
    // A queued task for the same lane waits too.
    let same = h
        .submit_owner("alpha", "p", "same-lane")
        .await
        .unwrap()
        .task_id;
    h.o.tick().await;
    assert_eq!(h.state(&same), TaskState::Queued);
    lock_held_until_exit(&h, &[&lane.room_id], "p", "after-cancel").await;
    assert!(h.lanes.d().releases.iter().any(|(l, _)| l == &lane));

    // A `maxRuntime` the task asked for (none by default since 2026-12-14).
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t = waiting_on_prompt(&h, "max", 0).await;
    h.signal(&t, LaneSignal::PromptAnswered).await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.advance(mins(31));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::TimedOut);
    lock_held_until_exit(&h, &[&lane.room_id], "p", "after-max").await;

    // An unanswered prompt (no time limit since 2026-12-14) that the owner cancels hours later.
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t = h.running_owner("alpha", "p").await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.signal(&t, LaneSignal::PromptDetected).await;
    h.advance(mins(5 * 60));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::AwaitingApproval);
    h.o.cancel(&t, Canceller::Pc).await.unwrap();
    assert_eq!(h.state(&t), TaskState::Cancelled);
    assert!(h.lanes.d().stops.contains(&lane));
    lock_held_until_exit(&h, &[&lane.room_id], "p", "after-wait").await;

    // `write_unknown` (watchdog).
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t = h.submit_owner("alpha", "p", "w1").await.unwrap().task_id;
    h.o.tick().await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.advance(Duration::from_millis(DELIVERY_WATCH_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::NeedsConfirmation);
    // The owner's later decision does not free the lock while the lane may still run.
    h.o.resume_held(&t, HeldDecision::MarkFailed, None)
        .await
        .unwrap();
    lock_held_until_exit(&h, &[&lane.room_id], "p", "after-unknown").await;
}

/// Item 1: a `waiting_child` parent that times out: its lane and its handed-off child's lane are
/// both stopped; the project lock is free only once **both** processes are gone (the child's
/// release hands it back to the ended parent's claim while the parent's CLI may still run).
#[tokio::test]
async fn parent_ended_orphans_keep_the_lock_until_both_lanes_are_gone() {
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let parent =
        h.o.submit(TaskSpec {
            origin: Origin::OwnerMsg,
            caller: Caller::Owner {
                device_id: "dev-1".into(),
            },
            target: "alpha".into(),
            project: "p".into(),
            instruction: "run the tests".into(),
            handoff: false,
            idempotency_key: "orph".into(),
            max_runtime_ms: Some(5 * 60 * 1000),
        })
        .await
        .unwrap()
        .task_id;
    h.o.tick().await;
    h.sent(&parent).await;
    let child = h
        .delegate(&h.run_of(&parent), "beta", "p", true, "h1")
        .await
        .unwrap()
        .task_id;
    h.approve(&child).await.unwrap();
    h.o.tick().await;
    h.sent(&child).await;
    let (p_lane, _) = h.lanes.last(&parent).unwrap();
    let (c_lane, _) = h.lanes.last(&child).unwrap();
    h.advance(mins(5));
    h.signal(&child, LaneSignal::Output).await;
    h.o.tick().await;
    assert_eq!(h.state(&parent), TaskState::TimedOut);
    assert_eq!(h.reason(&child).as_deref(), Some("parent_ended"));
    assert_eq!(h.o.stopping_lanes().len(), 2);
    lock_held_until_exit(
        &h,
        &[&c_lane.room_id, &p_lane.room_id],
        "p",
        "after-orphans",
    )
    .await;
}

/// Item 1: a stopped lane still running past `STOP_WAIT_MS` is reported stuck and keeps the
/// lock (fail closed); it is freed only when the process does end.
#[tokio::test]
async fn stuck_lane_keeps_the_lock() {
    let h = harness().await;
    h.lanes.d().slow_exit = true;
    let t = h.running_owner("alpha", "p").await;
    let (lane, _) = h.lanes.last(&t).unwrap();
    h.o.cancel(&t, Canceller::Pc).await.unwrap();
    h.o.tick().await;
    assert_eq!(
        h.o.stopping_lanes(),
        vec![(lane.room_id.clone(), t.clone(), false)]
    );
    h.advance(Duration::from_millis(super::STOP_WAIT_MS));
    h.o.tick().await;
    assert_eq!(
        h.o.stopping_lanes(),
        vec![(lane.room_id.clone(), t.clone(), true)]
    );
    // Still held minutes later.
    let t2 = h.submit_owner("gamma", "p", "stuck").await.unwrap().task_id;
    h.advance(mins(5));
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t2), 0);
    // The process ends after all (seen by the poll, without a `session.ended`).
    h.lanes.d().lingering.clear();
    h.o.tick().await;
    h.o.tick().await;
    assert_eq!(h.lanes.writes_of(&t2), 1);
}

/// Item 2: a run whose `sent` was marked (its `running` not committed yet) is never turned
/// `unknown` by the watchdog's or the lane's late `delivery_unknown`; the watchdog then commits
/// the `running` that was missing.
#[tokio::test]
async fn a_written_delivery_is_never_turned_unknown() {
    let h = harness().await;
    let t = h.submit_owner("alpha", "p", "w1").await.unwrap().task_id;
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Dispatching);
    h.o.st().runs.get_mut(&t).unwrap().delivery = DeliveryMark::Written;
    let rec = h.o.open_rec(&t).unwrap();
    h.o.delivery_unknown(rec).await;
    let (_, input) = h.lanes.last(&t).unwrap();
    assert_eq!(h.state(&t), TaskState::Dispatching);
    assert!(input.guard.still_valid());
    assert!(h.lanes.d().stops.is_empty());
    assert_eq!(h.o.st().runs[&t].delivery, DeliveryMark::Written);
    h.advance(Duration::from_millis(DELIVERY_WATCH_MS));
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Running);
}

/// Item 2: the watchdog's `needs_confirmation` refused by the history: the run stays `unknown`
/// (its guard ended, a late `sent` changes nothing) and the commit is tried again next tick.
#[tokio::test]
async fn unknown_delivery_commit_is_retried() {
    let h = harness().await;
    let t = h.submit_owner("alpha", "p", "w1").await.unwrap().task_id;
    h.o.tick().await;
    let (lane, input) = h.lanes.last(&t).unwrap();
    h.advance(Duration::from_millis(DELIVERY_WATCH_MS));
    h.store.d().fail = true;
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::Dispatching);
    assert!(!input.guard.still_valid());
    assert_eq!(h.o.st().runs[&t].delivery, DeliveryMark::Unknown);
    assert!(h.lanes.d().stops.is_empty());
    h.sent(&t).await;
    assert_eq!(h.o.st().runs[&t].delivery, DeliveryMark::Unknown);
    h.store.d().fail = false;
    h.o.tick().await;
    assert_eq!(h.state(&t), TaskState::NeedsConfirmation);
    assert_eq!(h.reason(&t).as_deref(), Some("write_unknown"));
    assert!(h.lanes.d().stops.contains(&lane));
    assert_eq!(h.lanes.writes_of(&t), 1);
}

/// Item 3: a descendant that cannot be cancelled is an error for the owner (the task itself is
/// cancelled; the descendant is not hidden); the system's `parent_ended` cascade is tried again
/// every tick until none is left open.
#[tokio::test]
async fn cancel_reports_descendants_left_open() {
    let h = harness().await;
    let p = h.running_owner("alpha", "p").await;
    let c1 = h.running_child(&h.run_of(&p), "beta", "q", "c1").await;
    h.store.d().fail_transitions.insert(c1.clone());
    let e = h.o.cancel(&p, Canceller::Pc).await.unwrap_err();
    assert_eq!(e, OrchError::Unavailable);
    assert_eq!(h.state(&p), TaskState::Cancelled);
    assert_eq!(h.state(&c1), TaskState::Running);
    // The owner cancels it directly once the history takes it.
    h.store.d().fail_transitions.clear();
    h.o.cancel(&c1, Canceller::Pc).await.unwrap();

    // The system cascade of an ended `waiting_child` parent.
    let h = harness().await;
    let parent = h.running_owner("alpha", "p").await;
    let child = h
        .delegate(&h.run_of(&parent), "beta", "p", true, "h1")
        .await
        .unwrap()
        .task_id;
    h.approve(&child).await.unwrap();
    h.o.tick().await;
    h.sent(&child).await;
    assert_eq!(h.state(&parent), TaskState::WaitingChild);
    h.store.d().fail_transitions.insert(child.clone());
    h.signal(&parent, LaneSignal::Exited).await;
    assert_eq!(h.state(&parent), TaskState::Failed);
    assert_eq!(h.state(&child), TaskState::Running);
    assert!(h.o.st().orphans.contains(&parent));
    h.o.tick().await;
    assert_eq!(h.state(&child), TaskState::Running, "still refused");
    h.store.d().fail_transitions.clear();
    h.o.tick().await;
    assert_eq!(h.state(&child), TaskState::Cancelled);
    assert_eq!(h.reason(&child).as_deref(), Some("parent_ended"));
    assert!(h.o.st().orphans.is_empty());
}

/// Item 3: a parent run cancelling its own child takes the child's subtree with it, as the
/// system's `parent_ended` (deepest first); it still may not name a grandchild itself.
#[tokio::test]
async fn parent_run_cancel_takes_the_childs_subtree() {
    let h = harness().await;
    let p = h.running_owner("alpha", "p").await;
    let c1 = h.running_child(&h.run_of(&p), "beta", "q", "c1").await;
    let g = h.running_child(&h.run_of(&c1), "gamma", "r", "g1").await;
    let done =
        h.o.cancel(&c1, Canceller::ParentRun(h.run_of(&p)))
            .await
            .unwrap();
    assert_eq!(done, vec![g.clone(), c1.clone()]);
    assert_eq!(h.state(&c1), TaskState::Cancelled);
    assert_eq!(h.reason(&c1).as_deref(), Some("cancelled"));
    assert_eq!(h.state(&g), TaskState::Cancelled);
    assert_eq!(h.reason(&g).as_deref(), Some("parent_ended"));
    assert_eq!(h.state(&p), TaskState::Running, "the parent itself goes on");
    let lanes = h.lanes.d().stops.len();
    assert_eq!(lanes, 2, "both running lanes are stopped");
}

/// Item 6: a submit the history refused gives the standing approval's use back, so the next
/// delegation it covers is still queued without a signature.
#[tokio::test]
async fn failed_submit_leaves_the_standing_approval_usable() {
    let h = harness().await;
    h.store.d().standing.push((
        "sa-1".into(),
        StandingScope {
            target_agent: "ag-b".into(),
            project: "q".into(),
            profile_digest: [2; 32],
            from_agent: None,
        },
        1,
    ));
    let run = H::lane_run("ag-a", "p");
    h.store.d().fail_submit = true;
    let e = h
        .delegate(&run, "beta", "q", false, "s1")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::Unavailable);
    assert_eq!(h.store.d().standing[0].2, 1, "the use was given back");
    assert_eq!(h.store.d().restored, vec!["sa-1".to_owned()]);
    h.store.d().fail_submit = false;
    let ok = h.delegate(&run, "beta", "q", false, "s2").await.unwrap();
    assert_eq!(ok.state, TaskState::Queued, "still covered");
    assert_eq!(h.store.d().standing[0].2, 0);
}

// ------------------------------------------------------------------------------ switches off

/// With this build's real gates (all built in since 2026-12-10) and the owner's switches at
/// their default (all off), every submit and every approval entry is `feature.disabled`.
#[tokio::test]
async fn disabled_flags_every_submit_feature_disabled() {
    let store = Arc::new(FakeStore::default());
    let env = Arc::new(env_default());
    env.d().toggles = bridge_rooms::features::OwnerToggles::new();
    let lanes = Arc::new(FakeLanes::default());
    let o = Orchestrator::new(
        env.clone(),
        store.clone(),
        lanes.clone(),
        Arc::new(FakeSink::default()),
        Arc::new(ManualClock::new(WALL0)),
    );
    o.recover().await.unwrap();
    let run = H::lane_run("ag-a", "p");
    let callers = [
        (
            Origin::OwnerMsg,
            Caller::Owner {
                device_id: "dev-1".into(),
            },
        ),
        (Origin::Delegation, Caller::Run(run.clone())),
        (Origin::Review, Caller::Run(run.clone())),
        (
            Origin::Schedule,
            Caller::Scheduler {
                schedule_id: "sch-1".into(),
                occurrence_key: "k".into(),
            },
        ),
    ];
    for (origin, caller) in callers {
        let e = o
            .submit(TaskSpec {
                origin,
                caller: caller.clone(),
                target: "beta".into(),
                project: "q".into(),
                instruction: "x".into(),
                handoff: false,
                idempotency_key: "k".into(),
                max_runtime_ms: None,
            })
            .await
            .unwrap_err();
        assert_eq!(e, OrchError::FeatureDisabled, "{origin:?}");
        assert_eq!(e.code(), "feature.disabled");
    }
    assert_eq!(
        o.approval_challenge("tsk-x", "brg-1", "dev-1")
            .await
            .unwrap_err(),
        OrchError::FeatureDisabled
    );
    assert_eq!(
        o.task_for_run(&run, "tsk-x").await.unwrap_err(),
        OrchError::FeatureDisabled
    );
    o.tick().await;
    assert!(store.d().tasks.is_empty());
    assert!(lanes.d().ensured.is_empty());

    // The challenge kind is built in (owner decision 2026-12-10). A kind that is not issuable
    // (its gate off) maps to `feature.disabled`.
    assert!(ChallengeKind::DelegationApprove.issuable());
    assert_eq!(
        super::issue_error(bridge_rooms::RoomError::NotImplemented),
        OrchError::FeatureDisabled
    );
    // Gates that let the feature through but cannot issue the challenge: a signed delegation
    // is refused at submit, so no task waits for an approval that can never come.
    let h = harness_raw(FakeStore::default(), false);
    h.o.recover().await.unwrap();
    let e = h
        .delegate(&H::lane_run("ag-a", "p"), "beta", "q", false, "k")
        .await
        .unwrap_err();
    assert_eq!(e, OrchError::FeatureDisabled);
}
