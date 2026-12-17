//! "바로 전달" (2026-12-17, PROTOCOL §12.2 `participant.next{groupMessageId}`, `ai.sendnow.v1`):
//! one owner message that waits in its folder goes to its agent now, mid-turn too; only that
//! one, once; the folder stays consistent; refused (still waiting) while a prompt is shown.

use super::*;

fn last_text(t: &FakeTerminal) -> String {
    let w = t.written();
    let b = w.last().expect("a write");
    String::from_utf8_lossy(b).trim_end_matches('\r').to_owned()
}

fn now_p(gid: &str, agent: &str, gmid: &str) -> Value {
    json!({"roomId": gid, "agentId": agent, "groupMessageId": gmid})
}

fn gmid_of(ev: &ServerEvent) -> String {
    ev.payload["messageId"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_capability_is_announced() {
    let g = group_rig().await;
    assert!(g.r.live.capabilities().contains(&"ai.sendnow.v1"));
}

/// The busy agent's own next message: written at once into its open turn; the agent keeps the
/// folder (the other agent's message still waits) until it settles; never written twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_agent_gets_its_waiting_message_now_and_keeps_the_folder() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    let a1 = g.a1.clone();
    let (_, running) = both(&mut rx, delivery(&g1, &g.a1, "sent"), move |e| {
        e.kind == "participant.state"
            && e.payload["agentId"] == a1.as_str()
            && e.payload["state"] == "running"
    })
    .await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let g3 = gmid_of(&send(&g.r, &gid, "@codex third", "c-3"));
    // What the phone sees of claude while its own next message waits: `running`, no
    // `waiting_for` (only another agent's turn is shown so; older phones rely on it).
    assert!(
        running.payload.get("reason").is_none(),
        "{:?}",
        running.payload
    );
    assert!(running.payload.get("waitingFor").is_none());
    let a1 = g.a1.clone();
    none_of(&mut rx, move |e| {
        e.kind == "participant.state"
            && e.payload["agentId"] == a1.as_str()
            && e.payload.get("reason").is_some()
    })
    .await;
    assert_eq!(t1.written().len(), 1, "g2 waits for claude's g1 turn");
    assert!(t2.written().is_empty());

    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, delivery(&g2, &g.a1, "sent")).await;
    until(|| t1.written().len() == 2).await;
    assert!(last_text(&t1).contains("second"));
    // Once only.
    let again = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n2",
    )
    .await;
    assert_eq!(code(&again), "ai.not_waiting");
    // Claude's turn still holds the folder: codex's message waits.
    assert!(g.r.ai().group_holds_folder_for_test(&l1));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t2.written().is_empty());

    // Claude answers and settles: codex gets g3; claude gets nothing more.
    t1.output(b"ANSWER\r\n> ");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("ANSWER")
    })
    .await;
    g.r.clock.advance(Duration::from_secs(2));
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
    assert_eq!(t1.written().len(), 2);
}

/// A message that waits for another agent's turn: that turn lets go, this agent gets it now
/// and holds the folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_waiting_for_another_agent_goes_now() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@codex now please", "c-2"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t2.written().is_empty());
    // Not this message's agent: nothing waits for claude under g2.
    let wrong = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-w",
    )
    .await;
    assert_eq!(code(&wrong), "ai.not_waiting");

    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a2, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, delivery(&g2, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
    assert!(last_text(&t2).contains("now please"));
    assert!(g.r.ai().group_holds_folder_for_test(&l2));
    assert!(!g.r.ai().group_holds_folder_for_test(&l1));
    assert_eq!(t1.written().len(), 1);
}

/// SEC-PROC-12: while the lane shows a prompt nothing is typed into it; the message keeps
/// waiting (no `failed`), and goes in its turn later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_while_a_prompt_is_shown_and_it_keeps_waiting() {
    use super::super::approve as ap;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let _det = ap::prompt(&g.r, &mut rx, &l1, b"Continue? (y/n) ").await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(code(&ev), "ai.interaction_pending");
    none_of(&mut rx, delivery(&g2, &g.a1, "failed")).await;
    assert_eq!(t1.written().len(), 1);
    assert!(g.r.ai().group_holds_folder_for_test(&l1));
}

/// An older phone's `participant.next` (no `groupMessageId`) is unchanged; an unknown field is
/// still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn participant_next_without_a_message_and_unknown_fields() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let _ = start(&g, &mut rx, &gid, &g.a1).await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        json!({"roomId": gid, "agentId": g.a1, "bogus": 1}),
        "c-b",
    )
    .await;
    assert_eq!(code(&ev), "proto.invalid");
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
}

/// Claude busy with g1, its own g2 waiting, codex's g3 waiting behind claude.
async fn busy_claude(
    g: &G,
    rx: &mut mpsc::Receiver<ServerEvent>,
) -> (
    String,
    String,
    Arc<FakeTerminal>,
    Arc<FakeTerminal>,
    String,
    String,
) {
    let gid = group(g).await;
    let (l1, t1) = start(g, rx, &gid, &g.a1).await;
    let (_l2, t2) = start(g, rx, &gid, &g.a2).await;
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let g3 = gmid_of(&send(&g.r, &gid, "@codex third", "c-3"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    (gid, l1, t1, t2, g2, g3)
}

fn mark(g: &G, lane: &str, mark: crate::rooms::ai::ReplyMark) -> crate::rooms::ai::AiEvent {
    crate::rooms::ai::AiEvent::ReplyMark {
        room_id: lane.to_owned(),
        generation: g.r.ai().rooms.get(lane).unwrap().generation(),
        mark,
    }
}

/// A turn end that comes after the take and before the write is `sent` settles nothing: the
/// folder stays claude's (codex's g3 waits) until the injected write's own turn end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_end_before_the_write_is_sent_does_not_let_the_folder_go() {
    use crate::rooms::ai::ReplyMark;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    // Bound before g1 is written: the log's turn ends settle it.
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(&g, &l1, ReplyMark::Bound));
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let g3 = gmid_of(&send(&g.r, &gid, "@codex third", "c-3"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    t1.output(b"PART-ONE\r\n> ");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("PART-ONE")
    })
    .await;
    // g1's turn ends between the take and the write.
    let (ai, live, end) = (
        g.r.ai().clone(),
        g.r.live.clone(),
        mark(&g, &l1, ReplyMark::TurnEnd),
    );
    g.r.ai()
        .group_send_now_hook_for_test(move || ai.group_observe_for_test(&live, &end));
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, delivery(&g2, &g.a1, "sent")).await;
    until(|| t1.written().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(g.r.ai().group_holds_folder_for_test(&l1));
    assert!(t2.written().is_empty(), "codex still waits");
    // The injected write's own turn end: now the folder goes on.
    t1.output(b"PART-TWO\r\n> ");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("PART-TWO")
    })
    .await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(&g, &l1, ReplyMark::TurnEnd));
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
}

/// A prompt on the screen that has not settled into a card (the light check lets it through):
/// the lane's strict check refuses the injected text (nothing typed); a turn end put off
/// meanwhile then lets the folder go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsettled_prompt_on_the_screen_refuses_the_injected_write() {
    use crate::rooms::ai::{ReplyMark, SNAPSHOT_EVERY};
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(&g, &l1, ReplyMark::Bound));
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let g3 = gmid_of(&send(&g.r, &gid, "@codex third", "c-3"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The prompt is on the screen, not announced yet (no settle time passed).
    g.r.clock.advance(SNAPSHOT_EVERY);
    t1.output(b"Continue? (y/n) ");
    next(&mut rx, |e| {
        e.kind == "screen.snapshot"
            && e.payload["rows"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["text"].as_str().is_some_and(|t| t.contains("Continue?")))
            })
    })
    .await;
    assert!(!g.r.ai().rooms.get(&l1).unwrap().prompt_shown());
    let (ai, live, end) = (
        g.r.ai().clone(),
        g.r.live.clone(),
        mark(&g, &l1, ReplyMark::TurnEnd),
    );
    g.r.ai()
        .group_send_now_hook_for_test(move || ai.group_observe_for_test(&live, &end));
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let failed = next(&mut rx, delivery(&g2, &g.a1, "failed")).await;
    assert_eq!(failed.payload["reason"], "interaction_pending");
    assert_eq!(t1.written().len(), 1, "nothing typed into the prompt");
    // The put-off settle: codex's g3 goes.
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
}

/// Another device holds the lane's input (as a task run would): refused, still waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_while_another_principal_holds_the_lease() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, l1, t1, _t2, g2, _g3) = busy_claude(&g, &mut rx).await;
    g.r.ai()
        .rooms
        .get(&l1)
        .unwrap()
        .acquire_lease(B, true)
        .unwrap();
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(code(&ev), "lease.not_held");
    assert_eq!(t1.written().len(), 1);
    assert!(g.r.ai().group_holds_folder_for_test(&l1));
}

/// The emergency lock: refused before anything is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_under_the_emergency_lock() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, _l1, t1, _t2, g2, _g3) = busy_claude(&g, &mut rx).await;
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(code(&ev), "emergency.locked");
    assert_eq!(t1.written().len(), 1);
}

/// Claude busy with g1 in a turn that has answered, its log bound (a turn end settles it), its
/// own g2 waiting and codex's g3 behind it.
async fn answered_claude(
    g: &G,
    rx: &mut mpsc::Receiver<ServerEvent>,
) -> (
    String,
    String,
    Arc<FakeTerminal>,
    Arc<FakeTerminal>,
    String,
    String,
) {
    use crate::rooms::ai::ReplyMark;
    let gid = group(g).await;
    let (l1, t1) = start(g, rx, &gid, &g.a1).await;
    let (_l2, t2) = start(g, rx, &gid, &g.a2).await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(g, &l1, ReplyMark::Bound));
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude second", "c-2"));
    let g3 = gmid_of(&send(&g.r, &gid, "@codex third", "c-3"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    t1.output(b"PART-ONE\r\n> ");
    next(rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("PART-ONE")
    })
    .await;
    (gid, l1, t1, t2, g2, g3)
}

/// The injected write fails part-way (`delivery_unknown`, no `sent` or `failed` follows): the
/// turn end put off meanwhile still happens and the folder goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_unknown_injected_write_does_not_keep_the_folder() {
    use crate::rooms::ai::ReplyMark;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, l1, t1, t2, g2, g3) = answered_claude(&g, &mut rx).await;
    let (ai, live, end, term) = (
        g.r.ai().clone(),
        g.r.live.clone(),
        mark(&g, &l1, ReplyMark::TurnEnd),
        t1.clone(),
    );
    g.r.ai().group_send_now_hook_for_test(move || {
        ai.group_observe_for_test(&live, &end);
        term.fail_writes.store(true, Ordering::SeqCst);
    });
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, delivery(&g2, &g.a1, "delivery_unknown")).await;
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
    assert!(!g.r.ai().group_holds_folder_for_test(&l1));
}

/// Two writes on their way, a turn end in between: the first is written, the second fails. The
/// first one's turn still runs, so the put-off settle is not done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_written_injection_drops_the_put_off_settle() {
    use crate::rooms::ai::ReplyMark;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (_gid, l1, _t1, t2, _g2, _g3) = answered_claude(&g, &mut rx).await;
    g.r.ai().group_injecting_for_test(&l1);
    g.r.ai().group_injecting_for_test(&l1);
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(&g, &l1, ReplyMark::TurnEnd));
    assert!(!g.r.ai().group_injected_for_test(&l1, true));
    assert!(!g.r.ai().group_injected_for_test(&l1, false));
    assert!(g.r.ai().group_holds_folder_for_test(&l1));
    assert!(t2.written().is_empty(), "codex still waits");
}

/// A relay step written now and refused at the write ends `skipped{failed}`, not `done` by the
/// put-off turn end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_injected_relay_step_is_not_reported_done() {
    use crate::rooms::ai::{ReplyMark, SNAPSHOT_EVERY};
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let _ = start(&g, &mut rx, &gid, &g.a2).await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(&g, &l1, ReplyMark::Bound));
    let g1 = gmid_of(&send(&g.r, &gid, "@claude first", "c-1"));
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    let g2 = gmid_of(&send(&g.r, &gid, "@claude @codex second", "c-2"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    g.r.clock.advance(SNAPSHOT_EVERY);
    t1.output(b"Continue? (y/n) ");
    next(&mut rx, |e| {
        e.kind == "screen.snapshot"
            && e.payload["rows"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["text"].as_str().is_some_and(|t| t.contains("Continue?")))
            })
    })
    .await;
    let (ai, live, end) = (
        g.r.ai().clone(),
        g.r.live.clone(),
        mark(&g, &l1, ReplyMark::TurnEnd),
    );
    g.r.ai()
        .group_send_now_hook_for_test(move || ai.group_observe_for_test(&live, &end));
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        now_p(&gid, &g.a1, &g2),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let a1 = g.a1.clone();
    let ended = next(&mut rx, move |e| {
        e.kind == "relay.step"
            && e.payload["agentId"] == a1.as_str()
            && e.payload["state"] != "turn"
    })
    .await;
    assert_eq!(ended.payload["state"], "skipped", "{:?}", ended.payload);
    assert_eq!(ended.payload["reason"], "failed");
}
