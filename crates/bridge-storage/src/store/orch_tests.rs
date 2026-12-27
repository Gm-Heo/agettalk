//! The orchestration records in the store (`ai-talk-orchestration.md` §2.1): invariants across
//! commits, compare and set, revocation with devices and the emergency lock, the rows sealed and
//! covered by the root, and restarts.

use std::collections::BTreeMap;

use super::tests::{TestDir, device, exec_record, note, now, open, open_err};
use super::*;
use crate::exec_profiles::{ExecProfileRecord, ExecStateRecord};
use crate::orchestration::tests::{T0, approve, draft, registration, standing, standing_use};
use crate::orchestration::{
    CliVerifiedVersionRecord, CursorAdvance, DRAFT_TTL_MS, MAX_ACTIVE_SCHEDULES, McpRegMode,
    ScheduleOp, ScheduleRecord, ScheduleRetryRecord, ScheduleState, StandingConsume,
};

fn config(detail: &str) -> AuditNote {
    note(AuditEvent::ConfigChanged, detail)
}

/// A store with the device `dev-a` and the execution profile `exec-1`.
fn setup() -> (TestDir, Store) {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    let created = note(AuditEvent::ExecProfileCreated, "profile=exec-1 class=cli");
    s.create_exec_profile(exec_record("exec-1"), created)
        .unwrap();
    (d, s)
}

/// An approved, active schedule `id` whose next fire is at `T0 + 10`.
fn active(s: &mut Store, id: &str) {
    let d = ScheduleRecord {
        draft_owner: Some(format!("run-{id}")),
        ..draft(id)
    };
    s.create_schedule(d, T0, None).unwrap();
    s.apply_schedule(id, ScheduleState::Draft, approve(T0 + 10), T0 + 1, None)
        .unwrap();
}

/// Every orchestration record once.
fn fill(s: &mut Store) {
    active(s, "sch-a");
    s.create_schedule(draft("sch-d"), T0, None).unwrap();
    s.create_standing_approval(standing("sa-1"), T0, None)
        .unwrap();
    s.put_mcp_registration(registration("exec-1"), config("mcp=registered"))
        .unwrap();
    let v = CliVerifiedVersionRecord {
        adapter: "codex".into(),
        version: "0.46.0".into(),
        marked_at_ms: T0,
    };
    s.set_cli_verified_version(v, config("cli=verified"))
        .unwrap();
    let toggles = BTreeMap::from([("scheduler".to_string(), true)]);
    s.set_ai_features(0, &toggles, config("features=1"))
        .unwrap();
    s.set_mcp_settings(0, 47_831, config("mcp=port")).unwrap();
}

/// Everything survives a restart, and the loaded records are the committed ones.
#[test]
fn orchestration_records_survive_a_restart() {
    let (d, s) = setup();
    drop(s);
    let (mut s, l) = open(&d.0);
    assert!(l.orchestration.is_empty(), "absent until set");
    fill(&mut s);
    let want = s.current.state.orch.clone();
    assert_eq!(want.schedules.len(), 2);
    drop(s);
    let (s, l) = open(&d.0);
    assert_eq!(l.orchestration, want);
    assert_eq!(s.schedules(), want.schedules);
    assert_eq!(s.ai_features().unwrap().revision, 1);
    assert_eq!(s.mcp_settings().unwrap().port, 47_831);
}

/// Schedule invariants hold across commits: 3 open drafts per run, 32 active, an unknown
/// profile refused; refusals write nothing.
#[test]
fn schedule_limits_hold_in_the_store() {
    let (_d, mut s) = setup();
    for i in 0..3 {
        s.create_schedule(draft(&format!("sch-{i}")), T0, None)
            .unwrap();
    }
    let generation = s.current.index.generation;
    assert_eq!(
        s.create_schedule(draft("sch-x"), T0, None),
        Err(StoreError::Refused("too many open schedule drafts"))
    );
    let elsewhere = ScheduleRecord {
        agent_profile_id: "exec-9".into(),
        draft_owner: Some("run-9".into()),
        ..draft("sch-y")
    };
    assert_eq!(
        s.create_schedule(elsewhere, T0, None),
        Err(StoreError::Refused("a schedule names no execution profile"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    // The expired drafts go in the commit of the next draft.
    let later = T0 + DRAFT_TTL_MS;
    let fresh = ScheduleRecord {
        created_at_ms: later,
        draft_expires_at_ms: Some(later + DRAFT_TTL_MS),
        ..draft("sch-z")
    };
    let gone = s.create_schedule(fresh, later, None).unwrap();
    assert_eq!(gone.len(), 3);
    assert_eq!(s.current.index.generation, generation + 1, "one commit");
    assert_eq!(
        s.purge_schedule_drafts(later).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        s.current.index.generation,
        generation + 1,
        "nothing to purge"
    );

    for i in 0..MAX_ACTIVE_SCHEDULES {
        active(&mut s, &format!("act-{i}"));
    }
    let extra = ScheduleRecord {
        draft_owner: Some("run-extra".into()),
        ..draft("act-x")
    };
    s.create_schedule(extra, T0, None).unwrap();
    let generation = s.current.index.generation;
    assert_eq!(
        s.apply_schedule(
            "act-x",
            ScheduleState::Draft,
            approve(T0 + 10),
            T0 + 1,
            None
        ),
        Err(StoreError::Refused("too many active schedules"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    // An ended one makes room.
    s.apply_schedule("act-0", ScheduleState::Active, ScheduleOp::End, T0, None)
        .unwrap();
    s.apply_schedule(
        "act-x",
        ScheduleState::Draft,
        approve(T0 + 10),
        T0 + 1,
        None,
    )
    .unwrap();
}

/// A state change names the state the caller saw; another one is refused with nothing written.
#[test]
fn schedule_changes_are_compare_and_set() {
    let (_d, mut s) = setup();
    active(&mut s, "sch-a");
    s.apply_schedule("sch-a", ScheduleState::Active, ScheduleOp::Pause, T0, None)
        .unwrap();
    let generation = s.current.index.generation;
    assert_eq!(
        s.apply_schedule("sch-a", ScheduleState::Active, ScheduleOp::Pause, T0, None),
        Err(StoreError::Refused("the schedule has changed"))
    );
    assert_eq!(
        s.remove_schedule("sch-a", None),
        Err(StoreError::Refused(
            "only a draft or an ended schedule can be removed"
        ))
    );
    assert_eq!(s.current.index.generation, generation);
    let audited = note(AuditEvent::ConfigChanged, "schedule=sch-a change=ended");
    s.apply_schedule(
        "sch-a",
        ScheduleState::Paused,
        ScheduleOp::End,
        T0,
        Some(audited),
    )
    .unwrap();
    let last = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(last.detail.as_deref(), Some("schedule=sch-a change=ended"));
    s.remove_schedule("sch-a", None).unwrap();
    assert!(s.schedules().is_empty());
}

/// SEC-PROF-11: a schedule follows its profile's new digest only when the profile's record (in
/// the same commit) has that digest and lists the schedule's digest among its vendor digests,
/// and the schedule's approval is the one the caller saw. The audit entry is in the commit; both
/// survive a restart.
#[test]
fn a_schedule_follows_only_a_vendor_update_of_its_profile() {
    let (d, mut s) = setup();
    active(&mut s, "sch-a");
    let follow = |to: u8, was: u8| ScheduleOp::FollowVendor {
        was: [was; 32],
        profile_digest: [to; 32],
        approved_digest: [0xbb; 32],
    };
    let apply = |s: &mut Store, op| s.apply_schedule("sch-a", ScheduleState::Active, op, T0, None);
    let refused = Err(StoreError::Refused("the schedule needs a new approval"));
    // The profile has not changed.
    assert_eq!(apply(&mut s, follow(0x11, 0xaa)), refused);
    // An owner's update (no vendor digests).
    let owner = ExecProfileRecord {
        digest: [0x22; 32],
        ..exec_record("exec-1")
    };
    let updated = note(AuditEvent::ExecProfileUpdated, "profile=exec-1");
    s.update_exec_profile([0x11; 32], owner, updated.clone())
        .unwrap();
    assert_eq!(apply(&mut s, follow(0x22, 0xaa)), refused);
    // A vendor update from the schedule's digest.
    let vendor = ExecProfileRecord {
        digest: [0x33; 32],
        vendor_from: vec![[0x22; 32], [0x11; 32]],
        ..exec_record("exec-1")
    };
    s.update_exec_profile([0x22; 32], vendor, updated).unwrap();
    // Not the profile's digest now (it moved on): a passing state, told apart.
    assert_eq!(
        apply(&mut s, follow(0x22, 0xaa)),
        Err(StoreError::Refused(crate::orchestration::FOLLOW_PROFILE_MOVED))
    );
    // Marked (not approved right now): a passing state too.
    let mark = note(AuditEvent::ExecIdentityMismatch, "profile=exec-1");
    s.set_exec_profile_state(
        "exec-1",
        [0x33; 32],
        ExecStateRecord::NeedsReapproval,
        vec!["file_hash_mismatch".into()],
        mark,
    )
    .unwrap();
    assert_eq!(
        apply(&mut s, follow(0x33, 0xaa)),
        Err(StoreError::Refused(crate::orchestration::FOLLOW_PROFILE_NOT_APPROVED))
    );
    let approved = note(AuditEvent::ExecProfileApproved, "profile=exec-1");
    s.set_exec_profile_state("exec-1", [0x33; 32], ExecStateRecord::Approved, vec![], approved)
        .unwrap();
    let generation = s.current.index.generation;
    // Another approval than the stored one.
    assert_eq!(
        apply(&mut s, follow(0x33, 0xcc)),
        Err(StoreError::Refused("the schedule has changed"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    let audited = note(
        AuditEvent::ScheduleChanged,
        "schedule=sch-a change=vendor_followed by=bridge",
    );
    let r = s
        .apply_schedule(
            "sch-a",
            ScheduleState::Active,
            follow(0x33, 0xaa),
            T0,
            Some(audited),
        )
        .unwrap();
    assert_eq!(r.state, ScheduleState::Active);
    assert_eq!(r.profile_digest, [0x33; 32]);
    assert_eq!(r.approved_digest, Some([0xbb; 32]));
    assert_eq!(r.approved_by.as_deref(), Some("dev-a"));
    let last = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(
        last.detail.as_deref(),
        Some("schedule=sch-a change=vendor_followed by=bridge")
    );
    drop(s);
    let (s, l) = open(&d.0);
    assert_eq!(s.schedules()["sch-a"], r);
    assert_eq!(
        l.exec_profiles["exec-1"].vendor_from,
        vec![[0x22; 32], [0x11; 32]]
    );
}

/// The fire fence, step 1: the cursor moves only from where the caller saw it; a conflict
/// writes nothing; the moved cursor survives a restart.
#[test]
fn the_cursor_is_compare_and_set_and_durable() {
    let (d, mut s) = setup();
    active(&mut s, "sch-a");
    assert_eq!(
        s.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20)),
        Ok(CursorAdvance::Advanced {
            fired_count: 1,
            ended: false
        })
    );
    let generation = s.current.index.generation;
    assert_eq!(
        s.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20)),
        Ok(CursorAdvance::Conflict {
            current: Some("k1".into())
        })
    );
    assert_eq!(
        s.current.index.generation, generation,
        "a conflict writes nothing"
    );
    drop(s);
    let (mut s, l) = open(&d.0);
    let r = &l.orchestration.schedules["sch-a"];
    assert_eq!(r.cursor_last_occurrence_key.as_deref(), Some("k1"));
    assert_eq!(r.next_due_utc_ms, Some(T0 + 20));
    assert_eq!(
        s.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20)),
        Ok(CursorAdvance::Conflict {
            current: Some("k1".into())
        })
    );
}

/// The scheduler's retry state (design §11.4) is kept with its schedule: it survives a restart,
/// its count never goes down, it is bounded and one per occurrence, a draft has none, and a
/// no-op writes nothing.
#[test]
fn schedule_retry_state_is_durable_and_bounded() {
    let (d, mut s) = setup();
    active(&mut s, "sch-a");
    let rec = |key: &str, attempt: u8, retry_at: Option<i64>| ScheduleRetryRecord {
        occurrence_key: key.into(),
        due_utc_ms: T0 + 10,
        nominal_local: Some("2025-01-02T03:00".into()),
        attempt,
        retry_at_ms: retry_at,
        task_id: Some("task-1".into()),
    };
    s.set_schedule_retry("sch-a", "k1", Some(rec("k1", 1, Some(T0 + 70))))
        .unwrap();
    let generation = s.current.index.generation;
    s.set_schedule_retry("sch-a", "k1", Some(rec("k1", 1, Some(T0 + 70))))
        .unwrap();
    s.set_schedule_retry("sch-a", "zz", None).unwrap();
    assert_eq!(
        s.current.index.generation, generation,
        "a no-op writes nothing"
    );
    assert_eq!(
        s.set_schedule_retry("sch-a", "k1", Some(rec("k1", 0, None))),
        Err(StoreError::Refused("the schedule retry count went down"))
    );
    assert_eq!(
        s.set_schedule_retry("sch-a", "k1", Some(rec("k2", 2, None))),
        Err(StoreError::Refused("a malformed schedule retry record"))
    );
    assert!(matches!(
        s.set_schedule_retry("sch-a", "k1", Some(rec("k1", 4, None))),
        Err(StoreError::Refused(_))
    ));
    for k in ["k2", "k3", "k4"] {
        s.set_schedule_retry("sch-a", k, Some(rec(k, 0, None)))
            .unwrap();
    }
    assert_eq!(
        s.set_schedule_retry("sch-a", "k5", Some(rec("k5", 0, None))),
        Err(StoreError::Refused("too many followed schedule fires"))
    );
    s.create_schedule(draft("sch-d"), T0, None).unwrap();
    assert_eq!(
        s.set_schedule_retry("sch-d", "k1", Some(rec("k1", 0, None))),
        Err(StoreError::Refused("a draft has no fires"))
    );
    // A restart keeps the count and the waiting retry.
    drop(s);
    let (mut s, l) = open(&d.0);
    let r = &l.orchestration.schedules["sch-a"];
    assert_eq!(r.retries.len(), 4);
    assert_eq!(r.retries[0], rec("k1", 1, Some(T0 + 70)));
    // The owner's changes keep it (the fire is followed to its outcome), dropping removes it.
    s.apply_schedule(
        "sch-a",
        ScheduleState::Active,
        ScheduleOp::Pause,
        T0 + 2,
        None,
    )
    .unwrap();
    assert_eq!(s.schedules()["sch-a"].retries.len(), 4);
    s.set_schedule_retry("sch-a", "k1", None).unwrap();
    assert_eq!(s.schedules()["sch-a"].retries.len(), 3);
    // A new record never starts with retries.
    let mut fresh = draft("sch-n");
    fresh.retries.push(rec("k1", 0, None));
    assert!(s.create_schedule(fresh, T0, None).is_err());
}

/// Putting back the schedule row from before a fire (a replayed row) is damage: the root
/// covers it, so an old cursor can never come back on its own.
#[test]
fn a_replayed_schedule_row_is_refused() {
    let (d, mut s) = setup();
    active(&mut s, "sch-a");
    drop(s);
    let old: Vec<u8> = d.raw(|c| {
        c.query_row("SELECT body FROM schedule WHERE id = 'sch-a'", [], |r| {
            r.get(0)
        })
        .unwrap()
    });
    let (mut s, _) = open(&d.0);
    s.advance_schedule_cursor("sch-a", None, "k1", T0 + 10, Some(T0 + 20))
        .unwrap();
    drop(s);
    d.raw(|c| {
        c.execute("UPDATE schedule SET body = ?1 WHERE id = 'sch-a'", [&old])
            .unwrap()
    });
    assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)));
}

/// Tampering with any new row (removed, renamed, swapped, planted in another table) is found at
/// start: they are sealed and covered by the root like every other record.
#[test]
fn orchestration_rows_are_sealed_and_covered_by_the_root() {
    let edits: &[(&str, &str)] = &[
        (
            "schedule removed",
            "DELETE FROM schedule WHERE id = 'sch-d'",
        ),
        (
            "schedule renamed",
            "UPDATE schedule SET id = 'sch-b' WHERE id = 'sch-a'",
        ),
        (
            "schedule bodies swapped",
            "UPDATE schedule SET body = (SELECT s.body FROM schedule s WHERE s.id <> schedule.id)",
        ),
        ("standing approval removed", "DELETE FROM standing_approval"),
        (
            "standing approval from a schedule",
            "UPDATE standing_approval SET body = (SELECT body FROM schedule LIMIT 1)",
        ),
        (
            "registration renamed",
            "UPDATE mcp_registration SET id = 'exec-2'",
        ),
        (
            "verified version removed",
            "DELETE FROM cli_verified_version",
        ),
        (
            "verified version planted",
            "INSERT INTO cli_verified_version (id, body) \
             SELECT 'codex@9.9.9', body FROM cli_verified_version",
        ),
        (
            "feature switches removed",
            "DELETE FROM state WHERE id = 'ai_features'",
        ),
        (
            "MCP settings from the feature switches",
            "UPDATE state SET body = (SELECT body FROM state WHERE id = 'ai_features') \
             WHERE id = 'mcp_settings'",
        ),
    ];
    for (what, sql) in edits {
        let (d, mut s) = setup();
        fill(&mut s);
        drop(s);
        d.raw(|c| c.execute_batch(sql).unwrap());
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::Corrupt(_)), "{what}: {e}");
    }
}

/// Two racing uses of the last use: the first wins, the second is told `UsedUp` and writes
/// nothing; expiry and scope refuse without writing.
#[test]
fn standing_approvals_are_consumed_once() {
    let (d, mut s) = setup();
    s.create_standing_approval(standing("sa-1"), T0, None)
        .unwrap();
    let u = standing_use();
    assert_eq!(
        s.consume_standing_approval("sa-1", &u, T0 + 1),
        Ok(StandingConsume::Consumed { remaining: 1 })
    );
    assert_eq!(
        s.consume_standing_approval("sa-1", &u, T0 + 2),
        Ok(StandingConsume::Consumed { remaining: 0 })
    );
    let generation = s.current.index.generation;
    assert_eq!(
        s.consume_standing_approval("sa-1", &u, T0 + 3),
        Ok(StandingConsume::UsedUp)
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    // The use count is durable: a restart does not give a use back.
    drop(s);
    let (mut s, _) = open(&d.0);
    assert_eq!(
        s.consume_standing_approval("sa-1", &u, T0 + 3),
        Ok(StandingConsume::UsedUp)
    );
    s.create_standing_approval(standing("sa-2"), T0, None)
        .unwrap();
    let generation = s.current.index.generation;
    assert_eq!(
        s.consume_standing_approval("sa-2", &u, T0 + 86_400_000),
        Ok(StandingConsume::Expired)
    );
    let other = crate::orchestration::StandingUse {
        project_name: "other".into(),
        ..u.clone()
    };
    assert_eq!(
        s.consume_standing_approval("sa-2", &other, T0 + 1),
        Ok(StandingConsume::OutOfScope)
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    assert_eq!(s.purge_standing_approvals(T0 + 1), Ok(1), "the used-up one");
    assert!(s.standing_approvals().contains_key("sa-2"));
}

/// The orchestrator does not know a standing approval's id: whichever covers the use is taken,
/// the one expiring first; a restricted delegating agent, another target, an expired or a used-up
/// one never counts, and an answer of `None` writes nothing.
#[test]
fn a_matching_standing_approval_is_consumed_without_its_id() {
    let (d, mut s) = setup();
    let u = standing_use();
    assert_eq!(s.consume_matching_standing_approval(&u, T0 + 1), Ok(None));
    // `sa-late` expires later than `sa-early`; `sa-other` is for another delegating agent.
    let late = crate::orchestration::StandingApprovalRecord {
        expires_at_ms: T0 + 2 * 86_400_000,
        max_uses: 1,
        ..standing("sa-late")
    };
    let early = crate::orchestration::StandingApprovalRecord {
        max_uses: 1,
        ..standing("sa-early")
    };
    let other = crate::orchestration::StandingApprovalRecord {
        from_agent: Some("exec-9".into()),
        ..standing("sa-other")
    };
    for r in [late, early, other] {
        s.create_standing_approval(r, T0, None).unwrap();
    }
    assert_eq!(
        s.consume_matching_standing_approval(&u, T0 + 1),
        Ok(Some("sa-early".into()))
    );
    assert_eq!(
        s.consume_matching_standing_approval(&u, T0 + 2),
        Ok(Some("sa-late".into()))
    );
    let generation = s.current.index.generation;
    assert_eq!(
        s.consume_matching_standing_approval(&u, T0 + 3),
        Ok(None),
        "used up"
    );
    let elsewhere = crate::orchestration::StandingUse {
        to_profile_digest: [0x99; 32],
        ..u.clone()
    };
    assert_eq!(
        s.consume_matching_standing_approval(&elsewhere, T0 + 3),
        Ok(None)
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    // `null` delegating agent: any caller; a use without a caller only matches that.
    let any = crate::orchestration::StandingApprovalRecord {
        from_agent: None,
        ..standing("sa-any")
    };
    s.create_standing_approval(any, T0, None).unwrap();
    let no_caller = crate::orchestration::StandingUse {
        from_agent: None,
        ..u.clone()
    };
    assert_eq!(
        s.consume_matching_standing_approval(&no_caller, T0 + 4),
        Ok(Some("sa-any".into()))
    );
    // Expired: never.
    assert_eq!(
        s.consume_matching_standing_approval(&no_caller, T0 + 86_400_000),
        Ok(None)
    );
    // Durable.
    drop(s);
    let (mut s, _) = open(&d.0);
    assert_eq!(s.standing_approvals()["sa-any"].used, 1);
    assert_eq!(s.standing_approvals()["sa-early"].used, 1);
    // A lock: nothing.
    s.set_emergency(true, now()).unwrap();
    assert_eq!(
        s.consume_matching_standing_approval(&no_caller, T0 + 5),
        Ok(None)
    );
}

/// A use taken for a task that was then not stored is given back (durably); nothing to give back
/// (unknown, unused) or a lock writes nothing.
#[test]
fn a_standing_approval_use_is_given_back() {
    let (d, mut s) = setup();
    let u = standing_use();
    let one = crate::orchestration::StandingApprovalRecord {
        max_uses: 1,
        ..standing("sa-1")
    };
    s.create_standing_approval(one, T0, None).unwrap();
    let generation = s.current.index.generation;
    assert_eq!(s.restore_standing_approval("sa-1"), Ok(false), "unused");
    assert_eq!(s.restore_standing_approval("sa-x"), Ok(false), "unknown");
    assert_eq!(s.current.index.generation, generation, "nothing written");
    assert_eq!(
        s.consume_matching_standing_approval(&u, T0 + 1),
        Ok(Some("sa-1".into()))
    );
    assert_eq!(s.consume_matching_standing_approval(&u, T0 + 2), Ok(None));
    assert_eq!(s.restore_standing_approval("sa-1"), Ok(true));
    // Durable, and usable again.
    drop(s);
    let (mut s, _) = open(&d.0);
    assert_eq!(s.standing_approvals()["sa-1"].used, 0);
    assert_eq!(
        s.consume_matching_standing_approval(&u, T0 + 3),
        Ok(Some("sa-1".into()))
    );
    s.set_emergency(true, now()).unwrap();
    assert_eq!(s.restore_standing_approval("sa-1"), Ok(false), "a lock");
}

/// A standing approval needs an active signing device, expires within 30 days, and goes with
/// the device's revocation and with an emergency lock (in the same commit).
#[test]
fn standing_approvals_are_revoked_with_their_device_and_by_a_lock() {
    let (_d, mut s) = setup();
    let unknown = crate::orchestration::StandingApprovalRecord {
        signed_by: "dev-x".into(),
        ..standing("sa-0")
    };
    assert_eq!(
        s.create_standing_approval(unknown, T0, None),
        Err(StoreError::Refused("the signing device is not active"))
    );
    let long = crate::orchestration::StandingApprovalRecord {
        created_at_ms: T0,
        expires_at_ms: T0 + 31 * 86_400_000,
        ..standing("sa-0")
    };
    assert!(s.create_standing_approval(long, T0, None).is_err());
    s.register_device(device("dev-b")).unwrap();
    s.create_standing_approval(standing("sa-1"), T0, None)
        .unwrap();
    let by_b = crate::orchestration::StandingApprovalRecord {
        signed_by: "dev-b".into(),
        ..standing("sa-2")
    };
    s.create_standing_approval(by_b, T0, None).unwrap();
    let generation = s.current.index.generation;
    s.revoke_device("dev-b", now()).unwrap();
    assert_eq!(s.current.index.generation, generation + 1, "one commit");
    assert_eq!(s.standing_approvals().keys().collect::<Vec<_>>(), ["sa-1"]);
    let by_b = crate::orchestration::StandingApprovalRecord {
        signed_by: "dev-b".into(),
        ..standing("sa-3")
    };
    assert_eq!(
        s.create_standing_approval(by_b, T0, None),
        Err(StoreError::Refused("the signing device is not active"))
    );
    s.set_emergency(true, now()).unwrap();
    assert!(s.standing_approvals().is_empty());
    assert_eq!(
        s.consume_standing_approval("sa-1", &standing_use(), T0 + 1),
        Ok(StandingConsume::NotFound)
    );
    assert_eq!(
        s.create_standing_approval(standing("sa-4"), T0, None),
        Err(StoreError::Refused("the Bridge is locked"))
    );
    // Unlocking never brings one back.
    s.set_emergency(false, now()).unwrap();
    assert!(s.standing_approvals().is_empty());
}

/// The feature switches: compare and set on the revision, unknown names refused (never
/// dropped), off switches left out, one audit entry per change.
#[test]
fn feature_switches_are_compare_and_set_and_known_names_only() {
    let (d, mut s) = setup();
    let on = BTreeMap::from([
        ("scheduler".to_string(), true),
        ("mcp_server".to_string(), false),
    ]);
    let f = s.set_ai_features(0, &on, config("features=1")).unwrap();
    assert_eq!(f.revision, 1);
    assert_eq!(f.owner_toggles.keys().collect::<Vec<_>>(), ["scheduler"]);
    let generation = s.current.index.generation;
    assert_eq!(
        s.set_ai_features(0, &on, config("features=2")),
        Err(StoreError::Refused("the feature switches have changed"))
    );
    let unknown = BTreeMap::from([("shell_exec".to_string(), true)]);
    assert_eq!(
        s.set_ai_features(1, &unknown, config("features=2")),
        Err(StoreError::Refused("unknown feature name"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    let off = s
        .set_ai_features(1, &BTreeMap::new(), config("features=0"))
        .unwrap();
    assert_eq!((off.revision, off.owner_toggles.len()), (2, 0));
    assert_eq!(
        s.audit_log(1).unwrap().pop().unwrap().detail.as_deref(),
        Some("features=0")
    );
    // The MCP port: the same compare and set, never 0.
    s.set_mcp_settings(0, 47_831, config("mcp=port")).unwrap();
    assert_eq!(
        s.set_mcp_settings(0, 47_832, config("mcp=port")),
        Err(StoreError::Refused("the MCP settings have changed"))
    );
    assert_eq!(
        s.set_mcp_settings(1, 0, config("mcp=port")),
        Err(StoreError::Refused("malformed MCP settings"))
    );
    drop(s);
    let (s, _) = open(&d.0);
    assert_eq!(s.ai_features().unwrap().revision, 2);
    assert!(!s.ai_features().unwrap().is_on("scheduler"));
    assert_eq!(s.mcp_settings().unwrap().revision, 1);
}

/// MCP registrations name an existing profile and keep no full path; verified versions are
/// set and removed.
#[test]
fn registrations_and_verified_versions() {
    let (_d, mut s) = setup();
    assert_eq!(
        s.put_mcp_registration(registration("exec-9"), config("mcp=registered")),
        Err(StoreError::Refused(
            "an MCP registration names no execution profile"
        ))
    );
    let full_path = crate::orchestration::McpRegistrationRecord {
        target_file_label: r"C:\Users\me\.codex\config.toml".into(),
        ..registration("exec-1")
    };
    assert_eq!(
        s.put_mcp_registration(full_path, config("mcp=registered")),
        Err(StoreError::Refused(
            "an MCP registration record is malformed"
        ))
    );
    s.put_mcp_registration(registration("exec-1"), config("mcp=registered"))
        .unwrap();
    let manual = crate::orchestration::McpRegistrationRecord {
        mode: McpRegMode::Manual,
        ..registration("exec-1")
    };
    s.put_mcp_registration(manual, config("mcp=manual"))
        .unwrap();
    assert_eq!(s.mcp_registrations()["exec-1"].mode, McpRegMode::Manual);
    assert_eq!(
        s.remove_mcp_registration("exec-1", config("mcp=removed")),
        Ok(true)
    );
    assert_eq!(
        s.remove_mcp_registration("exec-1", config("mcp=removed")),
        Ok(false)
    );

    let v = CliVerifiedVersionRecord {
        adapter: "claude".into(),
        version: "2.0.1".into(),
        marked_at_ms: T0,
    };
    s.set_cli_verified_version(v, config("cli=verified"))
        .unwrap();
    let bad = CliVerifiedVersionRecord {
        adapter: "gpt".into(),
        version: "1".into(),
        marked_at_ms: T0,
    };
    assert!(
        s.set_cli_verified_version(bad, config("cli=verified"))
            .is_err()
    );
    assert!(s.cli_verified_versions().contains_key("claude@2.0.1"));
    assert_eq!(
        s.remove_cli_verified_version("claude", "2.0.1", config("cli=removed")),
        Ok(true)
    );
    assert!(s.cli_verified_versions().is_empty());
}
