//! The orchestration's task tables in `history.db` (`tasks.rs`): submit and idempotency, trees,
//! compare and set, finished tasks, dependency cycles, runs, occurrences (with the store's
//! cursor across a rolled-back history), the outbox in the transition's commit, retention, and
//! rows that fail their seal.

use std::fs;

use bridge_security::rng::sha256;
use bridge_security::update::Version;

use super::tests::{Dir, switch};
use super::*;
use crate::test_support::TestRoot;

const T: i64 = 1_765_000_000_000;
const DAY: i64 = 86_400_000;
const INSTRUCTION: &str = "summarize the change";

/// A queued root task `id` the owner started.
fn task(id: &str) -> TaskRecord {
    TaskRecord {
        task_id: id.into(),
        root_task_id: id.into(),
        parent_task_id: None,
        depth: 0,
        origin: "owner".into(),
        origin_ref: format!("msg-{id}"),
        idem_key: "k1".into(),
        from_agent: None,
        from_project: None,
        from_label: "owner".into(),
        to_agent: "exec-1".into(),
        to_handle: "alpha".into(),
        to_name: "Agent Alpha".into(),
        agent_profile_id: "exec-1".into(),
        to_profile_digest: [0x11; 32],
        project: "app".into(),
        project_id: "prj-app".into(),
        project_file_id: "fid-1".into(),
        root_revision: 7,
        mode: "ro".into(),
        state: "queued".into(),
        schedule_id: None,
        occurrence_key: None,
        instruction: Some(INSTRUCTION.into()),
        instruction_sha256: sha256(INSTRUCTION.as_bytes()),
        max_runtime_ms: 1_800_000,
        max_result_bytes: 32 * 1024,
        handoff: false,
        action_digest: [0x22; 32],
        tree_started_ms: T,
        result: None,
        reason: None,
        requested_by: "dev-a".into(),
        created_at_ms: T,
        updated_at_ms: T,
        revision: 1,
    }
}

/// A queued child `id` of `parent` in the tree of `root`, delegated by `exec-2`.
fn child(id: &str, parent: &str, root: &str, depth: u8) -> TaskRecord {
    TaskRecord {
        root_task_id: root.into(),
        parent_task_id: Some(parent.into()),
        depth,
        origin: "delegation".into(),
        from_agent: Some("exec-2".into()),
        from_project: Some("app".into()),
        from_label: "beta".into(),
        requested_by: "exec-2".into(),
        ..task(id)
    }
}

fn to(state: &str, at: i64) -> TaskTransition {
    TaskTransition {
        to_state: state.into(),
        result: None,
        reason: None,
        at_ms: at,
    }
}

fn outbox(kind: &str) -> NewOutbox {
    NewOutbox {
        room_id: "grp-1".into(),
        kind: kind.into(),
        payload_json: r#"{"taskId":"t-1"}"#.into(),
        created_at_ms: T,
    }
}

/// Walk `id` from `queued` to `running`.
async fn run_it(h: &History, id: &str) {
    for (from, next) in [
        ("queued", "waiting_lock"),
        ("waiting_lock", "dispatching"),
        ("dispatching", "running"),
    ] {
        let r = h.transition_task(id, from, to(next, T + 1)).await.unwrap();
        assert!(matches!(r, TransitionOutcome::Done(_)), "{id} {from}");
    }
}

/// Make `id` finished (`succeeded`) at `at`.
async fn finish(h: &History, id: &str, at: i64) {
    run_it(h, id).await;
    let r = h
        .transition_task(id, "running", to("succeeded", at))
        .await
        .unwrap();
    assert!(matches!(r, TransitionOutcome::Done(_)));
}

#[tokio::test]
async fn tasks_are_submitted_once_and_their_trees_are_bounded() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let t = task("t-1");
    assert_eq!(
        h.submit_task(t.clone()).await,
        Ok(SubmitOutcome::Created(t.clone()))
    );
    assert_eq!(h.get_task("t-1").await, Ok(Some(t.clone())));
    // The same origin and key again: the stored task, nothing written.
    let again = TaskRecord {
        task_id: "t-other".into(),
        root_task_id: "t-other".into(),
        ..t.clone()
    };
    assert_eq!(
        h.submit_task(again).await,
        Ok(SubmitOutcome::Existing(t.clone()))
    );
    assert_eq!(h.get_task("t-other").await, Ok(None));
    let reused = TaskRecord {
        idem_key: "k2".into(),
        ..t.clone()
    };
    assert_eq!(
        h.submit_task(reused).await,
        Err(HistoryError::Refused("the task id is already in use"))
    );
    for bad in [
        TaskRecord {
            state: "running".into(),
            ..task("t-x")
        },
        TaskRecord {
            revision: 2,
            ..task("t-x")
        },
    ] {
        assert!(matches!(
            h.submit_task(bad).await,
            Err(HistoryError::Refused(_))
        ));
    }
    for bad in [
        TaskRecord {
            mode: "rwx".into(),
            ..task("t-x")
        },
        TaskRecord {
            instruction: Some("x".repeat(MAX_TASK_INSTRUCTION_BYTES + 1)),
            ..task("t-x")
        },
        TaskRecord {
            root_task_id: "t-1".into(),
            ..task("t-x")
        },
        TaskRecord {
            idem_key: "a\u{7}b".into(),
            ..task("t-x")
        },
    ] {
        assert_eq!(
            h.submit_task(bad).await,
            Err(HistoryError::Refused("a task record is malformed"))
        );
    }

    // Children: one level down, in the parent's tree, while it is unfinished.
    let c = TaskRecord {
        idem_key: "c1".into(),
        ..child("t-1a", "t-1", "t-1", 1)
    };
    assert!(matches!(
        h.submit_task(c).await,
        Ok(SubmitOutcome::Created(_))
    ));
    let deep = TaskRecord {
        idem_key: "c2".into(),
        ..child("t-1b", "t-1a", "t-1", 2)
    };
    assert!(matches!(
        h.submit_task(deep).await,
        Ok(SubmitOutcome::Created(_))
    ));
    for (bad, why) in [
        (
            child("t-1c", "t-1b", "t-1", 3),
            "a task record is malformed",
        ),
        (
            child("t-1c", "t-1a", "t-1", 1),
            "the task depth does not follow its parent",
        ),
        (child("t-1c", "t-9", "t-1", 1), "no such parent task"),
        (
            child("t-1c", "t-1a", "t-2", 2),
            "the task is not in its parent's tree",
        ),
    ] {
        let bad = TaskRecord {
            idem_key: "c3".into(),
            ..bad
        };
        assert_eq!(h.submit_task(bad).await, Err(HistoryError::Refused(why)));
    }
    // At most ten tasks in a tree.
    for i in 3..MAX_TREE_TASKS {
        let c = TaskRecord {
            idem_key: format!("c{i}"),
            ..child(&format!("t-1-{i}"), "t-1", "t-1", 1)
        };
        assert!(matches!(
            h.submit_task(c).await,
            Ok(SubmitOutcome::Created(_))
        ));
    }
    let full = TaskRecord {
        idem_key: "c-full".into(),
        ..child("t-1-full", "t-1", "t-1", 1)
    };
    assert_eq!(
        h.submit_task(full).await,
        Err(HistoryError::Refused("the task tree is full"))
    );
    let tree = h.tasks_of_tree("t-1").await.unwrap();
    assert_eq!(tree.len(), MAX_TREE_TASKS);
    // A finished parent takes no new child.
    let lone = task("t-2");
    h.submit_task(lone).await.unwrap();
    finish(&h, "t-2", T + 5).await;
    let late = TaskRecord {
        idem_key: "c-late".into(),
        ..child("t-2a", "t-2", "t-2", 1)
    };
    assert_eq!(
        h.submit_task(late).await,
        Err(HistoryError::Refused("the parent task is finished"))
    );
    h.close().await.unwrap();
}

#[tokio::test]
async fn transitions_are_compare_and_set_and_finished_tasks_never_change() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.submit_task(task("t-1")).await.unwrap();
    // Not the state the caller saw: the actual one, nothing written.
    assert_eq!(
        h.transition_task("t-1", "draft", to("queued", T)).await,
        Ok(TransitionOutcome::Conflict {
            actual_state: "queued".into(),
            revision: 1
        })
    );
    for bad in ["running", "succeeded", "queued"] {
        assert_eq!(
            h.transition_task("t-1", "queued", to(bad, T)).await,
            Err(HistoryError::Refused("the task cannot change that way")),
            "{bad}"
        );
    }
    assert_eq!(
        h.transition_task("t-1", "queued", to("exploded", T)).await,
        Err(HistoryError::Refused("unknown task state"))
    );
    assert_eq!(
        h.transition_task("t-9", "queued", to("held", T)).await,
        Err(HistoryError::Refused("no such task"))
    );
    run_it(&h, "t-1").await;
    // Of two racing finishes, the first wins; the second sees the actual state.
    let done = TaskTransition {
        result: Some("all tests pass".into()),
        reason: Some("final".into()),
        ..to("succeeded", T + 10)
    };
    let TransitionOutcome::Done(r) = h.transition_task("t-1", "running", done).await.unwrap()
    else {
        panic!("not done");
    };
    assert_eq!(r.revision, 5);
    assert_eq!(r.instruction, None, "dropped once finished");
    assert_eq!(r.result.as_deref(), Some("all tests pass"));
    assert_eq!(
        h.transition_task("t-1", "running", to("cancelled", T + 11))
            .await,
        Ok(TransitionOutcome::Conflict {
            actual_state: "succeeded".into(),
            revision: 5
        })
    );
    for next in ["cancelled", "failed", "queued"] {
        assert_eq!(
            h.transition_task("t-1", "succeeded", to(next, T + 12))
                .await,
            Err(HistoryError::Refused("a finished task never changes")),
            "{next}"
        );
    }
    // Time never goes back in the record.
    h.submit_task(task("t-2")).await.unwrap();
    let TransitionOutcome::Done(r) = h
        .transition_task("t-2", "queued", to("held", T - 5))
        .await
        .unwrap()
    else {
        panic!("not done");
    };
    assert_eq!(r.updated_at_ms, T);
    let too_big = TaskTransition {
        result: Some("x".repeat(MAX_TASK_RESULT_BYTES + 1)),
        ..to("cancelled", T)
    };
    assert_eq!(
        h.transition_task("t-2", "held", too_big).await,
        Err(HistoryError::Refused("a task record is malformed"))
    );
    h.close().await.unwrap();
    // Durable.
    let (h, _) = d.open(None).await;
    assert_eq!(h.get_task("t-1").await.unwrap().unwrap().state, "succeeded");
    h.close().await.unwrap();
}

/// The outbox is written in the transition's commit: both or neither (a conflict, a failed
/// commit), and acked entries stay acked.
#[tokio::test]
async fn the_outbox_is_atomic_with_the_transition() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::BeforeCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    h.submit_task(task("t-1")).await.unwrap();
    let (r, ids) = h
        .transition_task_with_outbox(
            "t-1",
            "queued",
            to("held", T + 1),
            vec![outbox("task.state"), outbox("group.event")],
        )
        .await
        .unwrap();
    assert!(matches!(r, TransitionOutcome::Done(_)));
    assert_eq!(ids, [1, 2]);
    // A conflict writes no outbox entry.
    let (r, ids) = h
        .transition_task_with_outbox(
            "t-1",
            "queued",
            to("held", T + 2),
            vec![outbox("task.state")],
        )
        .await
        .unwrap();
    assert!(matches!(r, TransitionOutcome::Conflict { .. }));
    assert!(ids.is_empty());
    // A commit that fails writes neither.
    on.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.transition_task_with_outbox(
            "t-1",
            "held",
            to("queued", T + 3),
            vec![outbox("task.state")]
        )
        .await,
        Err(HistoryError::NotSaved(_))
    ));
    on.store(false, Ordering::SeqCst);
    assert_eq!(h.get_task("t-1").await.unwrap().unwrap().state, "held");
    let pending = h.list_unacked_outbox(10).await.unwrap();
    assert_eq!(pending.iter().map(|e| e.id).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(pending[0].kind, "task.state");
    // Malformed entries are refused before anything is written.
    let bad = NewOutbox {
        payload_json: "{not json".into(),
        ..outbox("task.state")
    };
    assert_eq!(
        h.transition_task_with_outbox("t-1", "held", to("queued", T + 4), vec![bad])
            .await,
        Err(HistoryError::Refused("an outbox entry is malformed"))
    );
    assert_eq!(h.get_task("t-1").await.unwrap().unwrap().state, "held");
    assert_eq!(h.ack_outbox(1, T + 5).await, Ok(true));
    assert_eq!(h.ack_outbox(1, T + 6).await, Ok(false));
    assert_eq!(
        h.ack_outbox(9, T + 6).await,
        Err(HistoryError::Refused("no such outbox entry"))
    );
    assert!(matches!(
        h.list_unacked_outbox(0).await,
        Err(HistoryError::Refused(_))
    ));
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    let pending = h.list_unacked_outbox(10).await.unwrap();
    assert_eq!(pending.iter().map(|e| e.id).collect::<Vec<_>>(), [2]);
    // Retention drops the acked entry; the next id still follows the largest.
    h.ack_outbox(2, T + 7).await.unwrap();
    let purged = h.purge_tasks(T + 8).await.unwrap();
    assert_eq!(purged.outbox, 1, "the largest row stays");
    let (_, ids) = h
        .transition_task_with_outbox(
            "t-1",
            "held",
            to("queued", T + 9),
            vec![outbox("task.state")],
        )
        .await
        .unwrap();
    assert_eq!(ids, [3]);
    h.close().await.unwrap();
}

#[tokio::test]
async fn dependencies_refuse_cycles_and_large_graphs() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    for i in 0..14 {
        let t = TaskRecord {
            origin_ref: format!("o-{i}"),
            ..task(&format!("t-{i}"))
        };
        h.submit_task(t).await.unwrap();
    }
    // A chain t-0 -> t-1 -> t-2.
    assert_eq!(h.insert_dep("t-0", "t-1", "waits_for", T).await, Ok(true));
    assert_eq!(h.insert_dep("t-1", "t-2", "waits_for", T).await, Ok(true));
    assert_eq!(h.insert_dep("t-1", "t-2", "waits_for", T).await, Ok(false));
    for (a, b, why) in [
        ("t-2", "t-0", "the dependency would make a cycle"),
        ("t-1", "t-0", "the dependency would make a cycle"),
        ("t-2", "t-2", "a task can't depend on itself"),
        ("t-2", "t-99", "no such task"),
    ] {
        assert_eq!(
            h.insert_dep(a, b, "waits_for", T).await,
            Err(HistoryError::Refused(why)),
            "{a} -> {b}"
        );
    }
    assert!(matches!(
        h.insert_dep("t-3", "t-4", "blocks", T).await,
        Err(HistoryError::Refused(_))
    ));
    // A chain of 11 tasks from t-3 (more than the walk's 10): refused rather than guessed.
    for i in 3..13 {
        assert_eq!(
            h.insert_dep(&format!("t-{i}"), &format!("t-{}", i + 1), "waits_for", T)
                .await,
            Ok(true)
        );
    }
    assert_eq!(
        h.insert_dep("t-2", "t-3", "waits_for", T).await,
        Err(HistoryError::Refused("the dependency graph is too large"))
    );
    // A child's dependency is written with it.
    let c = TaskRecord {
        idem_key: "c".into(),
        ..child("t-0a", "t-0", "t-0", 1)
    };
    h.submit_task(c).await.unwrap();
    assert_eq!(h.insert_dep("t-0", "t-0a", "child", T).await, Ok(false));
    assert_eq!(
        h.insert_dep("t-0a", "t-0", "waits_for", T).await,
        Err(HistoryError::Refused("the dependency would make a cycle"))
    );
    h.close().await.unwrap();
}

#[tokio::test]
async fn runs_record_their_input_and_end_once() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.submit_task(task("t-1")).await.unwrap();
    let run = RunRecord {
        run_id: "run-1".into(),
        task_id: "t-1".into(),
        lane_room_id: Some("lane-1".into()),
        generation: 3,
        input_written: false,
        delivery_unknown: false,
        started_at_ms: T,
        ended_at_ms: None,
        outcome: None,
    };
    h.start_run(run.clone()).await.unwrap();
    assert_eq!(
        h.start_run(run.clone()).await,
        Err(HistoryError::Refused("the run id is already in use"))
    );
    let orphan = RunRecord {
        run_id: "run-2".into(),
        task_id: "t-9".into(),
        ..run.clone()
    };
    assert_eq!(
        h.start_run(orphan).await,
        Err(HistoryError::Refused("no such task"))
    );
    assert_eq!(h.mark_run_input_written("run-1").await, Ok(true));
    assert_eq!(h.mark_run_input_written("run-1").await, Ok(false));
    assert_eq!(h.end_run("run-1", T + 5, "process_exit").await, Ok(true));
    assert_eq!(h.end_run("run-1", T + 6, "process_exit").await, Ok(false));
    assert_eq!(
        h.mark_run_input_written("run-1").await,
        Err(HistoryError::Refused("the run has ended"))
    );
    let runs = h.runs_of_task("t-1").await.unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].input_written && runs[0].ended_at_ms == Some(T + 5));
    // A finished task takes no new run.
    finish(&h, "t-1", T + 7).await;
    let late = RunRecord {
        run_id: "run-3".into(),
        ..run
    };
    assert_eq!(
        h.start_run(late).await,
        Err(HistoryError::Refused("a finished task never changes"))
    );
    h.close().await.unwrap();
}

fn claim(key: &str, task_id: Option<&str>) -> OccurrenceClaim {
    OccurrenceClaim {
        schedule_id: "sch-a".into(),
        occurrence_key: key.into(),
        claimed_at_ms: T,
        task_id: task_id.map(str::to_string),
    }
}

fn fired(id: &str, key: &str) -> TaskRecord {
    TaskRecord {
        origin: "schedule".into(),
        from_label: "schedule".into(),
        origin_ref: format!("schedule:sch-a@{key}"),
        idem_key: key.into(),
        schedule_id: Some("sch-a".into()),
        occurrence_key: Some(key.into()),
        requested_by: "scheduler".into(),
        ..task(id)
    }
}

#[tokio::test]
async fn an_occurrence_is_claimed_once_with_its_task() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    assert_eq!(
        h.claim_occurrence(claim("k1", Some("t-1")), Some(fired("t-1", "k1")))
            .await,
        Ok(OccurrenceOutcome::Fresh)
    );
    assert!(h.get_task("t-1").await.unwrap().is_some(), "same commit");
    assert_eq!(
        h.claim_occurrence(claim("k1", Some("t-2")), Some(fired("t-2", "k1")))
            .await,
        Ok(OccurrenceOutcome::Duplicate(claim("k1", Some("t-1"))))
    );
    assert_eq!(h.get_task("t-2").await, Ok(None), "nothing written");
    assert_eq!(
        h.claim_occurrence(claim("k2", None), None).await,
        Ok(OccurrenceOutcome::Fresh)
    );
    // The claim and its task must agree.
    assert!(matches!(
        h.claim_occurrence(claim("k3", Some("t-3")), Some(fired("t-3", "k4")))
            .await,
        Err(HistoryError::Refused(_))
    ));
    assert!(matches!(
        h.claim_occurrence(claim("k 3", None), None).await,
        Err(HistoryError::Refused(_))
    ));
    h.close().await.unwrap();
}

/// T81: `history.db` put back to a copy from before a fire forgets the occurrence, but the
/// store's cursor (step 1 of the fence, checked first) still refuses the second fire.
#[tokio::test]
async fn the_store_cursor_blocks_a_second_fire_after_the_history_is_rolled_back() {
    use crate::orchestration::tests::{T0, approve, draft};
    use crate::orchestration::{CursorAdvance, ScheduleState};
    use crate::store::{Store, StoreOptions};
    let root = TestRoot::new();
    let data = root.data();
    let opts = || {
        StoreOptions::new(
            data.clone(),
            crate::test_support::protector(),
            vec![],
            Version(0, 1, 0),
            root.record_root(),
        )
    };
    let (mut store, loaded) = Store::open(opts()).unwrap();
    let created = crate::db::AuditNote {
        at: time::OffsetDateTime::now_utc(),
        event: crate::db::AuditEvent::ExecProfileCreated,
        device_id: None,
        detail: Some("profile=exec-1 class=cli".into()),
    };
    store
        .create_exec_profile(crate::exec_profiles::tests::exec_profile("exec-1"), created)
        .unwrap();
    store.create_schedule(draft("sch-a"), T0, None).unwrap();
    store
        .apply_schedule(
            "sch-a",
            ScheduleState::Draft,
            approve(T0 + 10),
            T0 + 1,
            None,
        )
        .unwrap();
    let key = loaded.history_key.clone();
    let (h, _) = History::open(data.clone(), key.clone(), None)
        .await
        .unwrap();
    h.close().await.unwrap();
    let before = fs::read(data.join(HISTORY_FILE)).unwrap();

    // The fire: (1) the store's cursor, (2) the occurrence, (3) enqueue.
    let (h, _) = History::open(data.clone(), key.clone(), None)
        .await
        .unwrap();
    assert_eq!(
        store.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20)),
        Ok(CursorAdvance::Advanced {
            fired_count: 1,
            ended: false
        })
    );
    assert_eq!(
        h.claim_occurrence(claim("k1", None), None).await,
        Ok(OccurrenceOutcome::Fresh)
    );
    h.close().await.unwrap();

    // The history goes back to before the fire; the store does not.
    fs::write(data.join(HISTORY_FILE), &before).unwrap();
    let (h, _) = History::open(data.clone(), key, None).await.unwrap();
    assert_eq!(
        h.claim_occurrence(claim("k1", None), None).await,
        Ok(OccurrenceOutcome::Fresh),
        "the history forgot"
    );
    assert_eq!(
        store.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20)),
        Ok(CursorAdvance::Conflict {
            current: Some("k1".into())
        }),
        "the store did not: no second fire"
    );
    h.close().await.unwrap();
    drop(store);
}

/// Retention: old finished tasks go with their runs and dependencies; unfinished tasks, and
/// every task of a tree that still has one, stay whatever their age.
#[tokio::test]
async fn retention_never_deletes_unfinished_tasks() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    for id in ["old-done", "old-open", "new-done", "tree"] {
        let t = TaskRecord {
            origin_ref: format!("o-{id}"),
            ..task(id)
        };
        h.submit_task(t).await.unwrap();
    }
    finish(&h, "old-done", T + 1).await;
    finish(&h, "new-done", T + 50 * DAY).await;
    let run = RunRecord {
        run_id: "run-old".into(),
        task_id: "tree".into(),
        lane_room_id: None,
        generation: 1,
        input_written: true,
        delivery_unknown: false,
        started_at_ms: T,
        ended_at_ms: None,
        outcome: None,
    };
    h.start_run(run).await.unwrap();
    // A finished old child of a tree whose root still runs.
    let c = TaskRecord {
        idem_key: "c".into(),
        ..child("tree-a", "tree", "tree", 1)
    };
    h.submit_task(c).await.unwrap();
    finish(&h, "tree-a", T + 2).await;
    h.insert_dep("old-done", "new-done", "waits_for", T)
        .await
        .unwrap();

    let now = T + 100 * DAY;
    let purged = h.purge_tasks(now).await.unwrap();
    assert_eq!(purged.tasks, 1, "{purged:?}");
    assert_eq!(purged.deps, 1);
    assert_eq!(h.get_task("old-done").await, Ok(None));
    for kept in ["old-open", "new-done", "tree", "tree-a"] {
        assert!(h.get_task(kept).await.unwrap().is_some(), "{kept}");
    }
    assert_eq!(h.runs_of_task("tree").await.unwrap().len(), 1);
    assert_eq!(
        h.unfinished_tasks(10)
            .await
            .unwrap()
            .iter()
            .map(|t| t.task_id.as_str())
            .collect::<Vec<_>>(),
        ["old-open", "tree"]
    );
    // Nothing more to do: nothing written.
    assert_eq!(h.purge_tasks(now).await, Ok(PurgedTasks::default()));
    h.close().await.unwrap();
}

/// A task row whose body was swapped, or whose plain columns were edited, is damage: it is
/// never read as a task, and retention refuses to act on it.
#[tokio::test]
async fn task_rows_are_sealed_and_their_columns_checked() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    for id in ["t-1", "t-2"] {
        let t = TaskRecord {
            origin_ref: format!("o-{id}"),
            ..task(id)
        };
        h.submit_task(t).await.unwrap();
    }
    h.claim_occurrence(claim("k1", None), None).await.unwrap();
    h.close().await.unwrap();
    d.raw(|c| {
        c.execute_batch(
            "UPDATE task SET body = (SELECT body FROM task WHERE task_id = 't-2') \
             WHERE task_id = 't-1'; \
             UPDATE task SET state = 'succeeded', finished = 1, updated_at = 0 \
             WHERE task_id = 't-2'; \
             UPDATE occurrence SET occurrence_key = 'k2';",
        )
        .unwrap()
    });
    let (h, _) = d.open(None).await;
    for id in ["t-1", "t-2"] {
        assert!(
            matches!(h.get_task(id).await, Err(HistoryError::Corrupt(_))),
            "{id}"
        );
    }
    assert!(matches!(
        h.purge_tasks(T + 365 * DAY).await,
        Err(HistoryError::Corrupt(_))
    ));
    assert!(matches!(
        h.claim_occurrence(claim("k2", None), None).await,
        Err(HistoryError::Corrupt(_))
    ));
    h.close().await.unwrap();
    let left: i64 = d.raw(|c| {
        c.query_row("SELECT COUNT(*) FROM task", [], |r| r.get(0))
            .unwrap()
    });
    assert_eq!(left, 2, "nothing deleted");
}

/// The schema check covers the new tables: a missing one makes the file damaged (set aside and
/// made anew), never read as "no tasks".
#[tokio::test]
async fn a_history_without_the_task_tables_is_damaged() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.close().await.unwrap();
    d.raw(|c| c.execute_batch("DROP TABLE outbox").unwrap());
    let (h, rep) = d.open(None).await;
    assert!(matches!(rep.reason, Some(NewEpochReason::Damaged { .. })));
    assert_eq!(h.list_unacked_outbox(5).await, Ok(vec![]));
    h.close().await.unwrap();
}

/// A root a run delegated from a lane without a task (depth 1), with every field set to
/// something other than the defaults, and references that hold `=`, `@`, `:`, `/` and spaces.
fn delegated_root(id: &str) -> TaskRecord {
    let instruction = "review module x = y @ z";
    TaskRecord {
        depth: 1,
        origin: "review".into(),
        origin_ref: "run:lane-1:ses=1@a:3".into(),
        idem_key: "key=a@b:c/d + e".into(),
        from_agent: Some("exec-2".into()),
        from_project: Some("web".into()),
        from_label: "beta".into(),
        to_agent: "exec-3".into(),
        to_handle: "gamma".into(),
        to_name: "감마 Gamma".into(),
        agent_profile_id: "exec-3".into(),
        to_profile_digest: [0x33; 32],
        project: "왔다감".into(),
        project_id: "prj-왔다감".into(),
        project_file_id: "0123abcd".into(),
        root_revision: u64::MAX,
        mode: "rw".into(),
        state: "pending_approval".into(),
        instruction: Some(instruction.into()),
        instruction_sha256: sha256(instruction.as_bytes()),
        max_runtime_ms: 14_400_000,
        max_result_bytes: u64::MAX,
        handoff: true,
        action_digest: [0x44; 32],
        tree_started_ms: T - 5,
        requested_by: "exec-2".into(),
        ..task(id)
    }
}

/// Every field comes back as submitted (and after a restart); the `(originRef, idemKey)` pair
/// finds it whatever text the references hold; a finished task keeps everything but the
/// instruction (its hash stays).
#[tokio::test]
async fn every_task_field_round_trips_and_refs_may_hold_any_text() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let t = delegated_root("t-1");
    assert_eq!(
        h.submit_task(t.clone()).await,
        Ok(SubmitOutcome::Created(t.clone()))
    );
    assert_eq!(h.get_task("t-1").await, Ok(Some(t.clone())));
    assert_eq!(
        h.find_task("run:lane-1:ses=1@a:3", "key=a@b:c/d + e").await,
        Ok(Some(t.clone()))
    );
    assert_eq!(
        h.find_task("run:lane-1:ses=1@a:3", "key=a@b:c/d").await,
        Ok(None)
    );
    assert_eq!(
        h.find_task("owner:dev=1", "key=a@b:c/d + e").await,
        Ok(None)
    );
    // The same pair again: the stored task, nothing written.
    let again = TaskRecord {
        task_id: "t-2".into(),
        root_task_id: "t-2".into(),
        ..delegated_root("t-2")
    };
    assert_eq!(
        h.submit_task(again).await,
        Ok(SubmitOutcome::Existing(t.clone()))
    );
    // A device id with `=` inside `owner:<device>`.
    let owner = TaskRecord {
        origin_ref: "owner:dev-AbC=".into(),
        idem_key: "gmsg-1".into(),
        ..task("t-3")
    };
    h.submit_task(owner.clone()).await.unwrap();
    // A child of the depth-1 root is depth 2.
    let c = TaskRecord {
        idem_key: "c=1".into(),
        origin_ref: "run:lane-2:ses-2:1".into(),
        ..child("t-1a", "t-1", "t-1", 2)
    };
    h.submit_task(c.clone()).await.unwrap();
    h.close().await.unwrap();

    let (h, _) = d.open(None).await;
    assert_eq!(h.get_task("t-1").await, Ok(Some(t.clone())));
    assert_eq!(
        h.find_task("owner:dev-AbC=", "gmsg-1").await,
        Ok(Some(owner))
    );
    assert_eq!(h.get_task("t-1a").await, Ok(Some(c)));
    // Finished: the instruction goes, its hash and the rest stay.
    h.transition_task("t-3", "queued", to("cancelled", T + 1))
        .await
        .unwrap();
    let done = h.get_task("t-3").await.unwrap().unwrap();
    assert_eq!(done.instruction, None);
    assert_eq!(done.instruction_sha256, sha256(INSTRUCTION.as_bytes()));
    assert_eq!(done.origin_ref, "owner:dev-AbC=");
    assert_eq!(done.action_digest, [0x22; 32]);
    h.close().await.unwrap();
}

/// The rules of the orchestrator's fields: where a task came from fits its other fields, a
/// root is depth 0 (or 1 when delegated from a lane), the instruction matches its hash, the
/// project is a name, never a path.
#[tokio::test]
async fn task_origin_fields_and_depth_follow_their_rules() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let fire = TaskRecord {
        schedule_id: Some("sch-a".into()),
        occurrence_key: Some("2026-12-10T03:00@Asia/Seoul".into()),
        ..task("t-x")
    };
    let bad = [
        TaskRecord {
            origin: "pc".into(),
            ..task("t-x")
        },
        // A schedule origin without its schedule, and a schedule on an owner task.
        TaskRecord {
            origin: "schedule".into(),
            ..task("t-x")
        },
        fire,
        // Delegations name the delegating agent and its project; nothing else does.
        TaskRecord {
            from_agent: None,
            from_project: None,
            ..child("t-x", "t-1", "t-1", 1)
        },
        TaskRecord {
            from_project: None,
            ..child("t-x", "t-1", "t-1", 1)
        },
        TaskRecord {
            from_agent: Some("exec-2".into()),
            from_project: Some("app".into()),
            ..task("t-x")
        },
        // A depth-1 root only for a delegation.
        TaskRecord {
            depth: 1,
            ..task("t-x")
        },
        TaskRecord {
            depth: 0,
            ..child("t-x", "t-1", "t-1", 1)
        },
        TaskRecord {
            instruction_sha256: [0; 32],
            ..task("t-x")
        },
        TaskRecord {
            project: "a/b".into(),
            ..task("t-x")
        },
        TaskRecord {
            project: String::new(),
            ..task("t-x")
        },
        TaskRecord {
            to_name: "a\u{1b}b".into(),
            ..task("t-x")
        },
        TaskRecord {
            max_runtime_ms: 0,
            ..task("t-x")
        },
        TaskRecord {
            tree_started_ms: -1,
            ..task("t-x")
        },
        TaskRecord {
            origin_ref: "x".repeat(MAX_REF_BYTES + 1),
            ..task("t-x")
        },
    ];
    for (i, b) in bad.into_iter().enumerate() {
        assert_eq!(
            h.submit_task(b).await,
            Err(HistoryError::Refused("a task record is malformed")),
            "case {i}"
        );
    }
    assert_eq!(h.get_task("t-x").await, Ok(None));
    // A depth-1 root, its child at 2, and nothing deeper.
    h.submit_task(delegated_root("t-1")).await.unwrap();
    let c = TaskRecord {
        idem_key: "c1".into(),
        ..child("t-1a", "t-1", "t-1", 2)
    };
    h.submit_task(c).await.unwrap();
    let deeper = TaskRecord {
        idem_key: "c2".into(),
        ..child("t-1b", "t-1a", "t-1", 3)
    };
    assert_eq!(
        h.submit_task(deeper).await,
        Err(HistoryError::Refused("a task record is malformed"))
    );
    let skipped = TaskRecord {
        idem_key: "c3".into(),
        ..child("t-1c", "t-1", "t-1", 1)
    };
    assert_eq!(
        h.submit_task(skipped).await,
        Err(HistoryError::Refused(
            "the task depth does not follow its parent"
        ))
    );
    h.close().await.unwrap();
}

/// A task and its `task.state` outbox entry are one commit: both or neither; a duplicate
/// writes neither; the entry keeps its group room (empty: no group).
#[tokio::test]
async fn a_submit_and_its_outbox_entry_are_one_commit() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::BeforeCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    on.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.submit_task_with_outbox(task("t-1"), vec![outbox("task.state")])
            .await,
        Err(HistoryError::NotSaved(_))
    ));
    on.store(false, Ordering::SeqCst);
    assert_eq!(h.get_task("t-1").await, Ok(None));
    assert_eq!(h.list_unacked_outbox(10).await, Ok(vec![]));

    let (r, ids) = h
        .submit_task_with_outbox(task("t-1"), vec![outbox("task.state")])
        .await
        .unwrap();
    assert_eq!(r, SubmitOutcome::Created(task("t-1")));
    assert_eq!(ids, [1]);
    let again = TaskRecord {
        task_id: "t-9".into(),
        root_task_id: "t-9".into(),
        ..task("t-1")
    };
    let (r, ids) = h
        .submit_task_with_outbox(again, vec![outbox("task.state")])
        .await
        .unwrap();
    assert_eq!(r, SubmitOutcome::Existing(task("t-1")));
    assert!(ids.is_empty(), "a duplicate writes no entry");
    // A malformed entry refuses the task too.
    let bad_room = NewOutbox {
        room_id: "grp\u{7}".into(),
        ..outbox("task.state")
    };
    assert_eq!(
        h.submit_task_with_outbox(task("t-2"), vec![bad_room]).await,
        Err(HistoryError::Refused("an outbox entry is malformed"))
    );
    assert_eq!(h.get_task("t-2").await, Ok(None));
    // No group: an empty room.
    let no_group = NewOutbox {
        room_id: String::new(),
        ..outbox("task.state")
    };
    let t3 = TaskRecord {
        origin_ref: "msg-other".into(),
        ..task("t-3")
    };
    let (_, ids) = h.submit_task_with_outbox(t3, vec![no_group]).await.unwrap();
    assert_eq!(ids, [2]);
    let (_, ids) = h
        .transition_task_with_outbox(
            "t-1",
            "queued",
            to("held", T + 1),
            vec![outbox("task.state")],
        )
        .await
        .unwrap();
    assert_eq!(ids, [3]);
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    let pending = h.list_unacked_outbox(10).await.unwrap();
    assert_eq!(
        pending
            .iter()
            .map(|e| (e.id, e.room_id.as_str(), e.kind.as_str()))
            .collect::<Vec<_>>(),
        [
            (1, "grp-1", "task.state"),
            (2, "", "task.state"),
            (3, "grp-1", "task.state")
        ],
        "commit order, room kept"
    );
    assert_eq!(pending[0].payload_json, r#"{"taskId":"t-1"}"#);
    h.close().await.unwrap();
}

/// `open_tasks` lists every unfinished task (restart recovery), least recently changed first.
#[tokio::test]
async fn open_tasks_lists_every_unfinished_task() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    for id in ["t-1", "t-2", "t-3"] {
        let t = TaskRecord {
            origin_ref: format!("o-{id}"),
            ..task(id)
        };
        h.submit_task(t).await.unwrap();
    }
    run_it(&h, "t-1").await;
    finish(&h, "t-2", T + 3).await;
    let open = h.open_tasks().await.unwrap();
    assert_eq!(
        open.iter()
            .map(|t| (t.task_id.as_str(), t.state.as_str()))
            .collect::<Vec<_>>(),
        [("t-3", "queued"), ("t-1", "running")]
    );
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    assert_eq!(h.open_tasks().await.unwrap().len(), 2, "after a restart");
    h.close().await.unwrap();
}

/// An unknown delivery counts as written (never written again) and is kept as unknown.
#[tokio::test]
async fn an_unknown_delivery_counts_as_written() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.submit_task(task("t-1")).await.unwrap();
    let run = |id: &str| RunRecord {
        run_id: id.into(),
        task_id: "t-1".into(),
        lane_room_id: Some("lane-1".into()),
        generation: 1,
        input_written: false,
        delivery_unknown: false,
        started_at_ms: T,
        ended_at_ms: None,
        outcome: None,
    };
    h.start_run(run("run-1")).await.unwrap();
    assert_eq!(h.mark_run_delivery_unknown("run-1").await, Ok(true));
    assert_eq!(h.mark_run_delivery_unknown("run-1").await, Ok(false));
    assert_eq!(h.mark_run_input_written("run-1").await, Ok(false));
    h.start_run(run("run-2")).await.unwrap();
    assert_eq!(h.mark_run_input_written("run-2").await, Ok(true));
    assert_eq!(
        h.mark_run_delivery_unknown("run-2").await,
        Ok(false),
        "known written"
    );
    // Unknown without written is malformed.
    let bad = RunRecord {
        delivery_unknown: true,
        ..run("run-3")
    };
    assert!(matches!(
        h.start_run(bad).await,
        Err(HistoryError::Refused(_))
    ));
    h.end_run("run-2", T + 1, "succeeded").await.unwrap();
    assert_eq!(
        h.mark_run_delivery_unknown("run-2").await,
        Err(HistoryError::Refused("the run has ended"))
    );
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    let runs = h.runs_of_task("t-1").await.unwrap();
    let flags: Vec<_> = runs
        .iter()
        .map(|r| (r.run_id.as_str(), r.input_written, r.delivery_unknown))
        .collect();
    assert_eq!(flags, [("run-1", true, true), ("run-2", true, false)]);
    h.close().await.unwrap();
}
