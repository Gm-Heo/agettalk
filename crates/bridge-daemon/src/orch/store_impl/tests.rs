//! [`StorageTaskStore`] over a real `history.db` (in a test directory) with the orchestrator's
//! fakes: every [`TaskRecord`] field round-trips, compare and set, idempotent submit, the outbox
//! in commit order with its room, runs, the store reads, and restart recovery after a reopen.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bridge_rooms::challenge::sha256;
use bridge_rooms::clock::ManualClock;
use bridge_rooms::tasks::{Mode, TaskState};
use bridge_storage::history::{History, HistoryKey};
use bridge_storage::orchestration::{ModeRecord, ScheduleRecord, ScheduleState, StandingUse};
use bridge_storage::test_support::TestRoot;
use serde_json::json;

use super::{OrchRecordSource, StorageTaskStore, approved_view, run_key};
use crate::orch::outbox::task_state_event;
use crate::orch::principal::Caller;
use crate::orch::queue::TaskSpec;
use crate::orch::store::{
    Cas, DeliveryMark, NewOutbox, NewRun, Origin, StandingScope, StoreError, StoreFuture,
    Submitted, TaskRecord, TaskStore,
};
use crate::orch::tests::fakes::{FakeLanes, FakeSink, GROUP, TestGates, WALL0, env_default};
use crate::orch::{LaneSignal, Orchestrator};

const KEY_SEED: u8 = 9;

/// The store side: standing approvals as `(id, use, uses left)`, schedules by id.
#[derive(Default)]
struct FakeRecords {
    standing: Mutex<Vec<(String, StandingUse, u32)>>,
    used: Mutex<Vec<(StandingUse, i64)>>,
    schedules: Mutex<HashMap<String, ScheduleRecord>>,
}

impl OrchRecordSource for FakeRecords {
    fn consume_standing(&self, use_: StandingUse, now_ms: i64) -> StoreFuture<'_, Option<String>> {
        self.used.lock().unwrap().push((use_.clone(), now_ms));
        let hit = self
            .standing
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(_, u, left)| *u == use_ && *left > 0)
            .map(|(id, _, left)| {
                *left -= 1;
                id.clone()
            });
        Box::pin(std::future::ready(Ok(hit)))
    }

    fn restore_standing<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()> {
        if let Some((_, _, left)) = self
            .standing
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(i, _, _)| i == id)
        {
            *left += 1;
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn schedule<'a>(&'a self, id: &'a str) -> StoreFuture<'a, Option<ScheduleRecord>> {
        let r = self.schedules.lock().unwrap().get(id).cloned();
        Box::pin(std::future::ready(Ok(r)))
    }
}

async fn open(root: &TestRoot) -> History {
    History::open(root.data(), HistoryKey::for_tests(KEY_SEED), None)
        .await
        .unwrap()
        .0
}

fn adapter(h: &History, records: Arc<FakeRecords>) -> StorageTaskStore {
    StorageTaskStore::new(h.clone(), records, Arc::new(ManualClock::new(WALL0)))
}

/// A queued root task an agent delegated from a lane without a task (depth 1), with every field
/// set and references holding `=`, `@`, `:` and `/`.
fn rec(id: &str) -> TaskRecord {
    let instruction = "review module x = y";
    TaskRecord {
        task_id: id.into(),
        root_task_id: id.into(),
        parent_task_id: None,
        origin: Origin::Delegation,
        origin_ref: "run:lane-ag-a-p:ses=1@x:3".into(),
        idempotency_key: format!("key={id}@a:b/c d"),
        from_agent: Some("ag-a".into()),
        from_project: Some("p".into()),
        from_label: "alpha".into(),
        to_agent: "ag-b".into(),
        to_handle: "beta".into(),
        to_name: "Agent beta".into(),
        to_profile_id: "prof-beta".into(),
        to_profile_digest: [2; 32],
        project: "q".into(),
        project_id: "prj-q".into(),
        project_file_id: "fid-2".into(),
        root_revision: 41,
        mode: Mode::ReadWrite,
        instruction: instruction.into(),
        instruction_sha256: sha256(instruction.as_bytes()),
        depth: 1,
        max_runtime_ms: 600_000,
        max_result_bytes: 32 * 1024,
        handoff: true,
        action_digest: [7; 32],
        state: TaskState::Queued,
        reason: None,
        created_ms: WALL0,
        state_since_ms: WALL0,
        tree_started_ms: WALL0 - 1_000,
        schedule_id: None,
    }
}

fn row(t: &TaskRecord, state: TaskState) -> NewOutbox {
    task_state_event(GROUP, t, state, None, t.state_since_ms)
}

async fn submit(s: &StorageTaskStore, t: &TaskRecord) -> Submitted {
    s.submit_task(t.clone(), row(t, t.state)).await.unwrap()
}

/// Walk `id` along `path` (each a CAS from the previous state).
async fn walk(s: &StorageTaskStore, t: &TaskRecord, path: &[TaskState], at: u64) {
    let mut from = t.state;
    for to in path {
        let r = s
            .transition_task_with_outbox(&t.task_id, from, *to, "", at, row(t, *to))
            .await
            .unwrap();
        assert_eq!(r, Cas::Applied, "{} {from:?} -> {to:?}", t.task_id);
        from = *to;
    }
}

#[tokio::test]
async fn every_task_field_round_trips() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let t = rec("tsk-1");
    assert_eq!(submit(&s, &t).await, Submitted::Created);
    assert_eq!(s.get_task("tsk-1").await, Ok(Some(t.clone())));
    assert_eq!(
        s.find_by_key("run:lane-ag-a-p:ses=1@x:3", "key=tsk-1@a:b/c d")
            .await,
        Ok(Some(t.clone()))
    );
    assert_eq!(
        s.find_by_key("run:lane-ag-a-p:ses=1@x:3", "key=tsk-1")
            .await,
        Ok(None)
    );
    // A child (depth 2) and a schedule fire (its key is the occurrence key).
    let child = TaskRecord {
        task_id: "tsk-1a".into(),
        parent_task_id: Some("tsk-1".into()),
        idempotency_key: "c1".into(),
        depth: 2,
        handoff: false,
        ..rec("tsk-1")
    };
    assert_eq!(submit(&s, &child).await, Submitted::Created);
    let fire = TaskRecord {
        task_id: "tsk-2".into(),
        root_task_id: "tsk-2".into(),
        origin: Origin::Schedule,
        origin_ref: "schedule:sch-1".into(),
        idempotency_key: "2026-12-10T03:00@Asia/Seoul".into(),
        from_agent: None,
        from_project: None,
        from_label: "schedule".into(),
        depth: 0,
        schedule_id: Some("sch-1".into()),
        ..rec("tsk-2")
    };
    assert_eq!(submit(&s, &fire).await, Submitted::Created);
    let owner = TaskRecord {
        task_id: "tsk-3".into(),
        root_task_id: "tsk-3".into(),
        origin: Origin::OwnerMsg,
        origin_ref: "owner:dev=1".into(),
        from_agent: None,
        from_project: None,
        from_label: "owner".into(),
        depth: 0,
        ..rec("tsk-3")
    };
    assert_eq!(submit(&s, &owner).await, Submitted::Created);
    let tree = s.tasks_of_tree("tsk-1").await.unwrap();
    assert_eq!(tree, vec![t.clone(), child.clone()]);
    h.close().await.unwrap();

    // After a restart: the same records.
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    for x in [&t, &child, &fire, &owner] {
        assert_eq!(
            s.get_task(&x.task_id).await,
            Ok(Some(x.clone())),
            "{}",
            x.task_id
        );
    }
    // A change keeps every other field; a terminal task drops only its instruction.
    walk(&s, &owner, &[TaskState::Held], WALL0 + 5).await;
    let held = s.get_task("tsk-3").await.unwrap().unwrap();
    assert_eq!(
        held,
        TaskRecord {
            state: TaskState::Held,
            state_since_ms: WALL0 + 5,
            ..owner.clone()
        }
    );
    let r = s
        .transition_task_with_outbox(
            "tsk-3",
            TaskState::Held,
            TaskState::Cancelled,
            "cancelled",
            WALL0 + 6,
            row(&owner, TaskState::Cancelled),
        )
        .await;
    assert_eq!(r, Ok(Cas::Applied));
    let done = s.get_task("tsk-3").await.unwrap().unwrap();
    assert_eq!(
        done,
        TaskRecord {
            state: TaskState::Cancelled,
            reason: Some("cancelled".into()),
            state_since_ms: WALL0 + 6,
            instruction: String::new(),
            ..owner.clone()
        }
    );
    h.close().await.unwrap();
}

/// Out-of-range values are refused, never wrapped or cut; nothing is written.
#[tokio::test]
async fn out_of_range_records_are_refused() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let bad = [
        TaskRecord {
            depth: 256,
            ..rec("tsk-1")
        },
        TaskRecord {
            depth: 3,
            ..rec("tsk-1")
        },
        TaskRecord {
            created_ms: u64::MAX,
            state_since_ms: u64::MAX,
            ..rec("tsk-1")
        },
        TaskRecord {
            project: "a/b".into(),
            ..rec("tsk-1")
        },
        // A task is submitted queued or pending only.
        TaskRecord {
            state: TaskState::Running,
            ..rec("tsk-1")
        },
    ];
    for (i, b) in bad.into_iter().enumerate() {
        let t = b.clone();
        assert_eq!(
            s.submit_task(b, row(&t, t.state)).await,
            Err(StoreError::Unavailable),
            "case {i}"
        );
    }
    assert_eq!(s.get_task("tsk-1").await, Ok(None));
    assert_eq!(s.list_unacked_outbox(10).await, Ok(vec![]));
    h.close().await.unwrap();
}

/// A closed history (shutdown) fails closed like any other failure, but is noted once, not
/// warned about on every request.
#[tokio::test]
async fn a_closed_history_is_unavailable_and_noted_once() {
    use std::sync::atomic::Ordering;
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    assert!(!s.closed_noted.load(Ordering::Relaxed));
    h.close().await.unwrap();
    for _ in 0..3 {
        assert_eq!(s.list_unacked_outbox(10).await, Err(StoreError::Unavailable));
    }
    assert_eq!(s.ack_outbox(1).await, Err(StoreError::Unavailable));
    assert!(s.closed_noted.load(Ordering::Relaxed));
}

/// The same `(originRef, idempotencyKey)` twice is one task and one outbox row.
#[tokio::test]
async fn submit_is_idempotent() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let t = rec("tsk-1");
    assert_eq!(submit(&s, &t).await, Submitted::Created);
    let again = TaskRecord {
        task_id: "tsk-9".into(),
        root_task_id: "tsk-9".into(),
        ..rec("tsk-1")
    };
    assert_eq!(submit(&s, &again).await, Submitted::Existing(t.clone()));
    assert_eq!(s.get_task("tsk-9").await, Ok(None));
    assert_eq!(s.list_unacked_outbox(10).await.unwrap().len(), 1);
    h.close().await.unwrap();
}

/// Compare and set: the first change wins; a stale expectation sees the actual state; an
/// unknown task is a conflict with nothing; neither writes an outbox row.
#[tokio::test]
async fn transitions_are_compare_and_set() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let t = rec("tsk-1");
    submit(&s, &t).await;
    walk(&s, &t, &[TaskState::WaitingLock], WALL0 + 1).await;
    let stale = s
        .transition_task_with_outbox(
            "tsk-1",
            TaskState::Queued,
            TaskState::Held,
            "",
            WALL0 + 2,
            row(&t, TaskState::Held),
        )
        .await;
    assert_eq!(
        stale,
        Ok(Cas::Conflict {
            current: Some(TaskState::WaitingLock)
        })
    );
    let unknown = s
        .transition_task_with_outbox(
            "tsk-none",
            TaskState::Queued,
            TaskState::Held,
            "",
            WALL0 + 2,
            row(&t, TaskState::Held),
        )
        .await;
    assert_eq!(unknown, Ok(Cas::Conflict { current: None }));
    // An edge the history does not take: a failure, nothing written.
    let illegal = s
        .transition_task_with_outbox(
            "tsk-1",
            TaskState::WaitingLock,
            TaskState::Succeeded,
            "",
            WALL0 + 2,
            row(&t, TaskState::Succeeded),
        )
        .await;
    assert_eq!(illegal, Err(StoreError::Unavailable));
    assert_eq!(
        s.list_unacked_outbox(10).await.unwrap().len(),
        2,
        "submit + one change"
    );
    assert_eq!(
        s.get_task("tsk-1").await.unwrap().unwrap().state,
        TaskState::WaitingLock
    );
    h.close().await.unwrap();
}

/// Outbox rows come back in commit order with their room and payload; acknowledged ones go;
/// a row without a group keeps the empty room.
#[tokio::test]
async fn the_outbox_is_in_commit_order_with_its_room() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let a = rec("tsk-a");
    let b = TaskRecord {
        idempotency_key: "kb".into(),
        ..rec("tsk-b")
    };
    submit(&s, &a).await;
    let b_row = NewOutbox {
        room_id: String::new(),
        ..row(&b, TaskState::Queued)
    };
    s.submit_task(b.clone(), b_row).await.unwrap();
    walk(&s, &a, &[TaskState::Held], WALL0 + 1).await;
    let rows = s.list_unacked_outbox(64).await.unwrap();
    let seen: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.room_id.clone(),
                r.payload["taskId"].clone(),
                r.payload["state"].clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (GROUP.to_owned(), json!("tsk-a"), json!("queued")),
            (String::new(), json!("tsk-b"), json!("queued")),
            (GROUP.to_owned(), json!("tsk-a"), json!("held")),
        ]
    );
    assert!(rows.windows(2).all(|w| w[0].id < w[1].id));
    assert_eq!(rows[0].kind, "task.state");
    assert_eq!(rows[0].payload, row(&a, TaskState::Queued).payload);
    s.ack_outbox(rows[0].id).await.unwrap();
    s.ack_outbox(rows[0].id).await.unwrap();
    let left = s.list_unacked_outbox(64).await.unwrap();
    assert_eq!(left, rows[1..].to_vec());
    assert_eq!(s.list_unacked_outbox(1).await.unwrap(), rows[1..2].to_vec());
    assert_eq!(s.list_unacked_outbox(0).await, Ok(vec![]));
    h.close().await.unwrap();
}

/// Runs: started not written; written or unknown recorded (unknown counts as written); ended.
#[tokio::test]
async fn runs_record_their_delivery() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let s = adapter(&h, Arc::default());
    let t = rec("tsk-1");
    submit(&s, &t).await;
    let new_run = || NewRun {
        task_id: "tsk-1".into(),
        lane_room_id: "lane-ag-b-q".into(),
        generation: 3,
        started_ms: WALL0,
    };
    let r1 = s.start_run(new_run()).await.unwrap();
    let r2 = s.start_run(new_run()).await.unwrap();
    assert_ne!(r1, r2);
    s.mark_run_delivery(r1, DeliveryMark::NotWritten, WALL0)
        .await
        .unwrap();
    s.mark_run_delivery(r1, DeliveryMark::Unknown, WALL0)
        .await
        .unwrap();
    s.mark_run_delivery(r2, DeliveryMark::Written, WALL0)
        .await
        .unwrap();
    s.end_run(r2, "succeeded", WALL0 + 1).await.unwrap();
    s.end_run(r2, "succeeded", WALL0 + 2).await.unwrap();
    assert_eq!(
        s.mark_run_delivery(r2, DeliveryMark::Unknown, WALL0 + 3)
            .await,
        Err(StoreError::Unavailable),
        "the run has ended"
    );
    assert_eq!(
        s.mark_run_delivery(u64::MAX, DeliveryMark::Written, WALL0)
            .await,
        Err(StoreError::Unavailable)
    );
    let runs = h.runs_of_task("tsk-1").await.unwrap();
    let by_id = |id: u64| {
        runs.iter()
            .find(|r| r.run_id == run_key(id))
            .unwrap()
            .clone()
    };
    let one = by_id(r1);
    assert!(one.input_written && one.delivery_unknown && one.ended_at_ms.is_none());
    assert_eq!(one.lane_room_id.as_deref(), Some("lane-ag-b-q"));
    assert_eq!(one.generation, 3);
    let two = by_id(r2);
    assert!(two.input_written && !two.delivery_unknown);
    assert_eq!(two.outcome.as_deref(), Some("succeeded"));
    h.close().await.unwrap();
}

/// The store reads: a standing approval is asked for as `delegate.write` of the target's profile
/// with the delegating agent (a legacy `delegate.read` grant of the same scope is never used);
/// a schedule is seen as its approved view.
#[tokio::test]
async fn standing_approvals_and_schedules_come_from_the_store() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let records = Arc::new(FakeRecords::default());
    let s = adapter(&h, records.clone());
    let scope = StandingScope {
        target_agent: "ag-b".into(),
        project: "q".into(),
        profile_digest: [2; 32],
        from_agent: Some("ag-a".into()),
    };
    assert_eq!(s.consume_standing_approval(&scope, WALL0).await, Ok(None));
    let (u, at) = records.used.lock().unwrap()[0].clone();
    assert_eq!(
        u,
        StandingUse {
            action: bridge_storage::orchestration::StandingAction::DelegateWrite,
            from_agent: Some("ag-a".into()),
            to_agent_profile_id: "ag-b".into(),
            to_profile_digest: [2; 32],
            project_name: "q".into(),
        }
    );
    assert_eq!(at, i64::try_from(WALL0).unwrap());
    // A legacy `delegate.read` grant (from when it meant read-only work) of the same scope never
    // authorizes a task now that every task may write.
    let legacy = StandingUse {
        action: bridge_storage::orchestration::StandingAction::DelegateRead,
        ..u.clone()
    };
    records
        .standing
        .lock()
        .unwrap()
        .push(("sa-0".into(), legacy, 5));
    assert_eq!(s.consume_standing_approval(&scope, WALL0).await, Ok(None));
    records.standing.lock().unwrap().push(("sa-1".into(), u, 1));
    assert_eq!(
        s.consume_standing_approval(&scope, WALL0).await,
        Ok(Some("sa-1".into()))
    );
    assert_eq!(s.consume_standing_approval(&scope, WALL0).await, Ok(None));

    assert_eq!(s.approved_schedule("sch-1").await, Ok(None));
    let mut sched = bridge_storage_schedule("sch-1");
    sched.state = ScheduleState::Paused;
    records
        .schedules
        .lock()
        .unwrap()
        .insert("sch-1".into(), sched.clone());
    let view = s.approved_schedule("sch-1").await.unwrap().unwrap();
    assert_eq!(view, approved_view(&sched));
    assert_eq!(view.agent_id, "ag-b");
    assert_eq!(view.project, "q");
    // A legacy `ro` record reads as rw (no read-only mode since 2026-12-10).
    assert_eq!(view.mode, Mode::ReadWrite);
    assert!(!view.active);
    h.close().await.unwrap();
}

/// A schedule record of `ag-b` in `q`, stored with the legacy `mode: "ro"` (before 2026-12-10).
/// Only the fields the view uses matter here.
fn bridge_storage_schedule(id: &str) -> ScheduleRecord {
    let text = json!({
        "id": id,
        "agentProfileId": "ag-b",
        "profileDigest": "02".repeat(32),
        "projectName": "q",
        "projectFileId": "fid-2",
        "instruction": "run the tests",
        "intentJson": "{\"kind\":\"daily\",\"localTime\":\"03:00\"}",
        "tz": "UTC",
        "tzdbVersion": "2025b",
        "anchorUtcMs": 0,
        "nextDueUtcMs": 1,
        "overlap": "skip",
        "retryMax": 0,
        "retryBackoffsSec": [],
        "maxRuntimeSec": 60,
        "endUntilUtcMs": null,
        "endCount": null,
        "missed": "skip",
        "onPrompt": "wait",
        "monitor": null,
        "mode": "ro",
        "state": "active",
        "approvedDigest": "aa".repeat(32),
        "approvedBy": "dev-1",
        "approvedAtMs": 0,
        "cursorLastOccurrenceKey": null,
        "cursorFiredAtMs": null,
        "firedCount": 0,
        "originGroupMessageId": null,
        "draftOwner": null,
        "createdBy": "dev-1",
        "createdAtMs": 0,
        "draftExpiresAtMs": null,
        "retries": []
    });
    let r: ScheduleRecord = serde_json::from_value(text).unwrap();
    assert_eq!(r.mode, ModeRecord::Ro);
    r
}

/// Restart recovery over the real history: in-flight tasks become `needs_confirmation`, waiting
/// ones `held`, each change with its `task.state` row, sent after the commit in order and
/// acknowledged; nothing is dispatched. Then a new owner task runs end to end through the
/// adapter.
#[tokio::test]
async fn restart_recovery_lists_and_settles_every_open_task() {
    let root = TestRoot::new();
    let h = open(&root).await;
    let records = Arc::new(FakeRecords::default());
    let s = adapter(&h, records.clone());
    let owner = |id: &str| TaskRecord {
        task_id: id.into(),
        root_task_id: id.into(),
        origin: Origin::OwnerMsg,
        origin_ref: format!("owner:dev-{id}"),
        from_agent: None,
        from_project: None,
        from_label: "owner".into(),
        depth: 0,
        handoff: false,
        ..rec(id)
    };
    use TaskState as S;
    let cases: [(&str, &[S]); 6] = [
        ("tsk-run", &[S::WaitingLock, S::Dispatching, S::Running]),
        ("tsk-disp", &[S::WaitingLock, S::Dispatching]),
        ("tsk-wait", &[S::WaitingLock]),
        ("tsk-queued", &[]),
        ("tsk-held", &[S::Held]),
        ("tsk-done", &[S::Cancelled]),
    ];
    for (id, path) in cases {
        let t = owner(id);
        submit(&s, &t).await;
        walk(&s, &t, path, WALL0 + 1).await;
    }
    // The previous boot's rows were all sent.
    for r in s.list_unacked_outbox(64).await.unwrap() {
        s.ack_outbox(r.id).await.unwrap();
    }
    assert_eq!(s.open_tasks().await.unwrap().len(), 5);
    h.close().await.unwrap();

    // The next boot.
    let h = open(&root).await;
    let store = Arc::new(adapter(&h, records));
    let env = Arc::new(env_default());
    let lanes = Arc::new(FakeLanes::default());
    let sink = Arc::new(FakeSink::default());
    let clock = Arc::new(ManualClock::new(WALL0 + 60_000));
    let o = Orchestrator::with_gates(
        env,
        store.clone(),
        lanes.clone(),
        sink.clone(),
        clock,
        Box::new(TestGates { issuable: true }),
    );
    let report = o.recover().await.unwrap();
    let mut nc = report.needs_confirmation.clone();
    nc.sort();
    let mut held = report.held.clone();
    held.sort();
    assert_eq!(nc, ["tsk-disp", "tsk-run"]);
    assert_eq!(held, ["tsk-queued", "tsk-wait"]);
    assert_eq!(report.unchanged, 1, "tsk-held");
    for (id, state) in [
        ("tsk-run", S::NeedsConfirmation),
        ("tsk-disp", S::NeedsConfirmation),
        ("tsk-wait", S::Held),
        ("tsk-queued", S::Held),
        ("tsk-held", S::Held),
        ("tsk-done", S::Cancelled),
    ] {
        let t = store.get_task(id).await.unwrap().unwrap();
        assert_eq!(t.state, state, "{id}");
        let changed = nc.iter().chain(held.iter()).any(|x| x == id);
        assert_eq!(
            t.reason.as_deref() == Some("bridge_restart"),
            changed,
            "{id}"
        );
    }
    // Four changes, four rows, sent in commit order and acknowledged.
    let sent = sink.rows.lock().unwrap().clone();
    assert_eq!(sent.len(), 4);
    assert!(sent.windows(2).all(|w| w[0].id < w[1].id));
    assert!(sent.iter().all(|r| r.room_id == GROUP));
    assert_eq!(store.list_unacked_outbox(64).await, Ok(vec![]));
    for _ in 0..3 {
        o.tick().await;
    }
    assert!(lanes.d().writes.is_empty(), "nothing runs again by itself");

    // A new owner task, end to end through the history.
    let th = o
        .submit(TaskSpec {
            origin: Origin::OwnerMsg,
            caller: Caller::Owner {
                device_id: "dev=1".into(),
            },
            target: "alpha".into(),
            project: "p".into(),
            instruction: "run the tests".into(),
            handoff: false,
            idempotency_key: "gmsg=1@x".into(),
            max_runtime_ms: None,
        })
        .await
        .unwrap();
    assert_eq!(th.state, S::Queued);
    o.tick().await;
    let (lane, input) = lanes.last(&th.task_id).expect("written");
    o.on_lane_signal(
        &lane.room_id,
        LaneSignal::Delivery {
            message_id: input.message_id,
            state: crate::orch::Delivery::Sent,
        },
    )
    .await;
    let t = store.get_task(&th.task_id).await.unwrap().unwrap();
    assert_eq!(t.state, S::Running);
    assert_eq!(t.origin_ref, "owner:dev=1");
    let runs = h.runs_of_task(&th.task_id).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].input_written && !runs[0].delivery_unknown);
    // The same key again: the same task.
    let again = store
        .find_by_key("owner:dev=1", "gmsg=1@x")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.task_id, th.task_id);
    drop(o);
    h.close().await.unwrap();
}
