//! 이어 답하기 (relay turn order, design `ai-talk-group.md` §6.1, PROTOCOL §12.3) over the real
//! `Live`, sequencer and fake lanes: the delivery order, each next target getting the earlier
//! replies between the frame's marks, `relay.step` (stored), `no_reply` skipping on, a newer
//! message superseding, a single target's unseen context once, secrets never relayed, the
//! emergency lock's wipe, `get_messages` with lane replies (never a command's or a secret's
//! turn), a holder answering its message fully before its next step, `participant.next` and a
//! lane's end skipping a step, a log's turn end moving the relay on.

use super::*;

/// The text written to a lane (its last write, without the `\r`).
fn last_text(t: &FakeTerminal) -> String {
    let w = t.written();
    let b = w.last().expect("a write");
    String::from_utf8_lossy(b).trim_end_matches('\r').to_owned()
}

/// The lane `t` answers `reply` and its prompt comes back (the block closes; the quiet then
/// settles the lane).
fn answer(t: &FakeTerminal, reply: &str) {
    t.output(format!("{reply}\r\n> ").as_bytes());
}

/// The lane `t` answers `reply`; once it is shown, the room clock moves past the lane's quiet
/// (`room.activity{quiet}` is on the room clock) so the lane settles and its folder goes on.
async fn answered(g: &G, rx: &mut mpsc::Receiver<ServerEvent>, t: &FakeTerminal, reply: &str) {
    answer(t, reply);
    let r = reply.to_owned();
    next(rx, move |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains(&r)
    })
    .await;
    g.r.clock.advance(Duration::from_secs(2));
}

fn step(gmid: &str, agent: &str, state: &'static str) -> impl Fn(&ServerEvent) -> bool {
    let (gmid, agent) = (gmid.to_owned(), agent.to_owned());
    move |e| {
        e.kind == "relay.step"
            && e.payload["groupMessageId"] == gmid.as_str()
            && e.payload["agentId"] == agent.as_str()
            && e.payload["state"] == state
    }
}

/// Three agents in one room, each with a running lane: `(gid, [(agent, lane, terminal)])`.
async fn three(
    g: &G,
    rx: &mut mpsc::Receiver<ServerEvent>,
) -> (String, Vec<(String, String, Arc<FakeTerminal>)>) {
    let gid = group(g).await;
    let a3 = g.agents[2].clone();
    let ev = gcmd(
        &g.r,
        &owner(A),
        "group.invite",
        json!({"roomId": gid, "profileId": a3}),
        "c-i3",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let mut lanes = Vec::new();
    for a in [g.a1.clone(), g.a2.clone(), a3] {
        let (lane, term) = start(g, rx, &gid, &a).await;
        lanes.push((a, lane, term));
    }
    (gid, lanes)
}

/// An un-addressed message: the targets are a permutation with `relay:true`; the first gets the
/// owner's text as it is; each reply is shown at once; the second gets the first's reply
/// between the marks, the third both; `relay.step` turn/done are stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unaddressed_message_is_relayed_in_a_drawn_order() {
    let g = group_rig_n(3, |_| {}).await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, lanes) = three(&g, &mut rx).await;
    let ev = send(&g.r, &gid, "which is best?", "c-r");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    assert_eq!(user.payload["routing"]["relay"], true);
    let order: Vec<String> = user.payload["routing"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    let mut all: Vec<String> = lanes.iter().map(|(a, _, _)| a.clone()).collect();
    all.sort();
    assert_eq!(sorted, all, "a permutation");
    let term = |a: &str| lanes.iter().find(|(x, _, _)| x == a).unwrap().2.clone();
    let (t1, t2, t3) = (term(&order[0]), term(&order[1]), term(&order[2]));
    // 1: the owner's text as it is (nothing to relay yet).
    next(&mut rx, step(&gmid, &order[0], "turn")).await;
    until(|| !t1.written().is_empty()).await;
    assert_eq!(last_text(&t1), "which is best?");
    assert!(t2.written().is_empty() && t3.written().is_empty());
    answer(&t1, "REPLY-ONE");
    // Shown at once (before the next one's turn).
    let out = next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("REPLY-ONE")
    })
    .await;
    assert_eq!(out.payload["agentId"], order[0].as_str());
    assert!(t2.written().is_empty());
    g.r.clock.advance(Duration::from_secs(2));
    next(&mut rx, step(&gmid, &order[0], "done")).await;
    let turn2 = next(&mut rx, step(&gmid, &order[1], "turn")).await;
    assert_eq!(turn2.payload["step"], 2);
    assert_eq!(turn2.payload["of"], 3);
    assert_eq!(turn2.payload["relayed"]["replies"], json!([order[0]]));
    until(|| !t2.written().is_empty()).await;
    let second = last_text(&t2);
    assert!(
        second.starts_with("[agettalk 단체방 · 이어 답하기 2/3 · "),
        "{second}"
    );
    assert!(second.contains("의 답 · 1번째»\nREPLY-ONE\n«"), "{second}");
    assert!(second.contains("사용자»\nwhich is best?\n«"), "{second}");
    answered(&g, &mut rx, &t2, "REPLY-TWO").await;
    next(&mut rx, step(&gmid, &order[2], "turn")).await;
    until(|| !t3.written().is_empty()).await;
    let third = last_text(&t3);
    assert!(
        third.starts_with("[agettalk 단체방 · 이어 답하기 3/3 · "),
        "{third}"
    );
    assert!(
        third.contains("REPLY-ONE") && third.contains("REPLY-TWO"),
        "{third}"
    );
    assert!(third.find("REPLY-ONE") < third.find("REPLY-TWO"));
    // Stored under the group, without any text.
    let stored: Vec<bridge_storage::history::HistoryEvent> =
        g.r.log
            .events()
            .into_iter()
            .filter(|e| e.kind == "relay.step")
            .collect();
    assert!(stored.len() >= 4, "{}", stored.len());
    for e in &stored {
        assert_eq!(e.room_id, gid);
        let body = String::from_utf8_lossy(&e.body);
        assert!(!body.contains("REPLY-ONE") && !body.contains("which is best"));
    }
}

/// A lane that answers nothing: after `no_reply` its step is `skipped{no_reply}` and the next
/// one gets its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_reply_skips_to_the_next() {
    use crate::rooms::talk::state::NO_REPLY;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@claude @codex check", "c-n");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&gmid, &g.a1, "sent")).await;
    until(|| !t1.written().is_empty()).await;
    g.r.ai().group_age_lane_for_test(&l1, NO_REPLY);
    let skipped = next(&mut rx, step(&gmid, &g.a1, "skipped")).await;
    assert_eq!(skipped.payload["reason"], "no_reply");
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
    // Nothing to relay: the owner's text as it is.
    assert_eq!(last_text(&t2), "check");
}

/// A newer message to the room: the older message's steps that have not had their turn are
/// `superseded`; the agent answering now finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_message_supersedes_waiting_steps() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@claude @codex first", "c-1");
    let g1 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&g1, &g.a1, "sent")).await;
    until(|| !t1.written().is_empty()).await;
    let ev = send(&g.r, &gid, "@codex second", "c-2");
    let g2 = ev.payload["messageId"].as_str().unwrap().to_owned();
    let failed = next(&mut rx, delivery(&g1, &g.a2, "failed")).await;
    assert_eq!(failed.payload["reason"], "superseded");
    assert!(t2.written().is_empty(), "codex waits for claude to finish");
    answered(&g, &mut rx, &t1, "CLAUDE-FIRST").await;
    next(&mut rx, delivery(&g2, &g.a2, "sent")).await;
    until(|| !t2.written().is_empty()).await;
    // The cancelled step's content is context now: claude's reply to the first message.
    let text = last_text(&t2);
    assert!(text.contains("CLAUDE-FIRST"), "{text}");
    assert!(text.contains("사용자»\nsecond\n«"), "{text}");
    assert_eq!(t2.written().len(), 1, "never the first message itself");
}

/// A single `@` target gets what it has not seen once (another agent's reply), never twice;
/// a secret and its reply are never relayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_target_gets_unseen_context_once_and_never_a_secret() {
    const SECRET: &str = "hunter2-very-secret";
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    send(&g.r, &gid, "@codex hi", "c-1");
    until(|| !t2.written().is_empty()).await;
    assert_eq!(last_text(&t2), "hi");
    answered(&g, &mut rx, &t2, "CODEX-ANSWER").await;
    // A secret to codex, and its answer.
    let ev = cmd(
        &g.r,
        &owner(A),
        "message.send",
        json!({"roomId": gid, "text": format!("@codex {SECRET}"), "secret": true}),
        None,
        "c-s",
    );
    let gs = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&gs, &g.a2, "sent")).await;
    until(|| t2.written().len() == 2).await;
    assert_eq!(last_text(&t2), SECRET);
    answer(&t2, &format!("noted {SECRET}"));
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["agentId"] == g.a2.as_str()
    })
    .await;
    g.r.clock.advance(Duration::from_secs(2));
    send(&g.r, &gid, "@claude what did codex say?", "c-2");
    until(|| !t1.written().is_empty()).await;
    let text = last_text(&t1);
    assert!(
        text.starts_with("[agettalk 단체방 · Agent claude에게 · "),
        "{text}"
    );
    assert!(text.contains("[Agent codex] CODEX-ANSWER"), "{text}");
    assert!(text.contains("[사용자 → Agent codex] hi"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains(crate::rooms::talk::relay::SECRET_MESSAGE));
    assert!(text.ends_with("지난 대화를 참고해 사용자 메시지에 답해 주세요."));
    // Once: the next message has nothing new for it (its own reply is not relayed to it).
    answered(&g, &mut rx, &t1, "CLAUDE-SAYS").await;
    send(&g.r, &gid, "@claude and now?", "c-3");
    until(|| t1.written().len() == 2).await;
    assert_eq!(last_text(&t1), "and now?");
}

/// The emergency lock wipes the relay's transcript (SEC-TALK-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_lock_wipes_the_transcript() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    send(&g.r, &gid, "@codex hi", "c-1");
    until(|| !t2.written().is_empty()).await;
    answer(&t2, "CODEX-ANSWER");
    next(&mut rx, |e| e.kind == "message.output").await;
    assert!(g.r.ai().group_transcript_len_for_test(&gid) >= 2);
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    until(|| g.r.ai().group_transcript_len_for_test(&gid) == 0).await;
}

/// `get_messages` reads the lanes' replies too (`message.output`, from = the agent's handle),
/// never a screen block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_messages_returns_lane_replies() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    send(&g.r, &gid, "@codex hi", "c-1");
    until(|| !t2.written().is_empty()).await;
    answer(&t2, "CODEX-ANSWER");
    let out = next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("CODEX-ANSWER")
    })
    .await;
    let seq = out.sequence.expect("stored");
    let generation = u64::from(g.r.ai().rooms.get(&l1).unwrap().generation());
    let caller = super::run_binding(&l1, &g.a1, generation);
    let page =
        g.r.live
            .group_messages_for_test(&caller, 0, 50)
            .await
            .unwrap();
    let m = page
        .messages
        .iter()
        .find(|m| m.kind == "message.output")
        .expect("a lane reply");
    assert_eq!((m.seq, m.from.as_str()), (seq, "codex"));
    assert!(
        m.text
            .as_deref()
            .is_some_and(|t| t.contains("CODEX-ANSWER"))
    );
    assert!(page.messages.iter().any(|m| m.kind == "message.user"));
}

/// SEC-TALK-16: `get_messages` never returns what a CLI command's turn (`!…`, `/…`) or a
/// secret's turn printed, not even as a placeholder; an ordinary turn's reply it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_messages_never_returns_command_or_secret_turns() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    // An ordinary turn (first: a secret masks the lane's output for a while).
    send(&g.r, &gid, "@codex hi", "c-1");
    until(|| !t2.written().is_empty()).await;
    answered(&g, &mut rx, &t2, "PLAIN-REPLY").await;
    // A CLI command's turn.
    send(&g.r, &gid, "@codex !cat ~/.aws/credentials", "c-2");
    until(|| t2.written().len() == 2).await;
    assert_eq!(last_text(&t2), "!cat ~/.aws/credentials");
    answered(&g, &mut rx, &t2, "CMD-OUTPUT-AKIA").await;
    // A secret's turn.
    let ev = cmd(
        &g.r,
        &owner(A),
        "message.send",
        json!({"roomId": gid, "text": "@codex what is it", "secret": true}),
        None,
        "c-s",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    until(|| t2.written().len() == 3).await;
    answer(&t2, "SECRET-TURN-REPLY");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["agentId"] == g.a2.as_str()
    })
    .await;
    let generation = u64::from(g.r.ai().rooms.get(&l1).unwrap().generation());
    let caller = super::run_binding(&l1, &g.a1, generation);
    let page =
        g.r.live
            .group_messages_for_test(&caller, 0, 50)
            .await
            .unwrap();
    let outs: Vec<&crate::mcp::backend::GroupMessage> = page
        .messages
        .iter()
        .filter(|m| m.kind == "message.output")
        .collect();
    assert!(
        outs.iter()
            .any(|m| m.text.as_deref().is_some_and(|t| t.contains("PLAIN-REPLY"))),
        "{outs:?}"
    );
    for m in &outs {
        let t = m.text.as_deref().unwrap_or_default();
        assert!(!t.contains("CMD-OUTPUT") && !t.contains("SECRET-TURN"), "{m:?}");
        assert!(!m.redacted, "not even a placeholder: {m:?}");
    }
}

/// A lane that holds its folder never gets its next relay step while its turn is open: a newer
/// message that puts it first again waits until it settles; what it still prints is the older
/// message's; the older message's waiting step of the other agent is superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_answers_its_message_fully_before_the_next() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@claude @codex first", "c-1");
    let g1 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&g1, &g.a1, "turn")).await;
    until(|| !t1.written().is_empty()).await;
    let ev = send(&g.r, &gid, "@claude @codex second", "c-2");
    let g2 = ev.payload["messageId"].as_str().unwrap().to_owned();
    let failed = next(&mut rx, delivery(&g1, &g.a2, "failed")).await;
    assert_eq!(failed.payload["reason"], "superseded");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t1.written().len(), 1, "g2 waits for claude's g1 turn");
    // Claude's remaining answer to g1 is g1's.
    answer(&t1, "CLAUDE-G1");
    let out = next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("CLAUDE-G1")
    })
    .await;
    assert_eq!(out.payload["turn"]["groupMessageId"], g1.as_str());
    assert_eq!(t1.written().len(), 1);
    // It settles: g1's step is done, then g2's first step is its turn.
    g.r.clock.advance(Duration::from_secs(2));
    next(&mut rx, step(&g1, &g.a1, "done")).await;
    next(&mut rx, step(&g2, &g.a1, "turn")).await;
    until(|| t1.written().len() == 2).await;
    let text = last_text(&t1);
    assert!(text.contains("second"), "{text}");
    assert!(!text.contains("CLAUDE-G1"), "never its own words: {text}");
    assert!(t2.written().is_empty());
}

/// `participant.next` on the waiting agent: the step answering now is `skipped{next}`, and its
/// reply so far reaches the next one marked as partial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_skips_the_answering_step_and_marks_its_reply_partial() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@claude @codex check", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    until(|| !t1.written().is_empty()).await;
    answer(&t1, "HALF-ANSWER");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("HALF-ANSWER")
    })
    .await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.next",
        json!({"roomId": gid, "agentId": g.a2}),
        "c-n",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let skipped = next(&mut rx, step(&gmid, &g.a1, "skipped")).await;
    assert_eq!(skipped.payload["reason"], "next");
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
    let text = last_text(&t2);
    assert!(
        text.contains("의 답 · 1번째 (끝나기 전에 넘김)»\nHALF-ANSWER\n«"),
        "{text}"
    );
}

/// A lane that ends while it answers its step: the step is `skipped{ended}` and the next one
/// gets its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lane_that_ends_mid_step_is_skipped_as_ended() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@claude @codex check", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    until(|| !t1.written().is_empty()).await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.stop",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-stop",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let skipped = next(&mut rx, step(&gmid, &g.a1, "skipped")).await;
    assert_eq!(skipped.payload["reason"], "ended");
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
}

/// A lane with a tied session log: the quiet does not end its step; its log's turn end does,
/// and the relay goes on to the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_end_drives_the_relay_to_the_next_step() {
    use crate::rooms::ai::{AiEvent, ReplyMark};
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let generation = g.r.ai().rooms.get(&l1).unwrap().generation();
    let mark = |mark| AiEvent::ReplyMark {
        room_id: l1.clone(),
        generation,
        mark,
    };
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(ReplyMark::Bound));
    let ev = send(&g.r, &gid, "@claude @codex check", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    until(|| !t1.written().is_empty()).await;
    answer(&t1, "BOUND-REPLY");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("BOUND-REPLY")
    })
    .await;
    // The quiet (and more) passes: a bound lane does not settle on it.
    g.r.clock.advance(Duration::from_secs(2));
    tokio::time::sleep(Duration::from_millis(300)).await;
    g.r.ai()
        .group_age_lane_for_test(&l1, Duration::from_secs(5));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(t2.written().is_empty(), "still claude's turn");
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(ReplyMark::TurnEnd));
    next(&mut rx, step(&gmid, &g.a1, "done")).await;
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
    let text = last_text(&t2);
    assert!(text.contains("BOUND-REPLY"), "{text}");
}

/// 2026-12-14: an asked lane whose session log is lost mid-turn (`Unbound`) and whose room's
/// quiet never comes still ends its step after [`UNBOUND_QUIET_FALLBACK`] with no output, and
/// its answer goes back to the asker (it used to wait for the 30-minute stall).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_asked_lane_that_goes_unbound_still_answers_back() {
    use crate::rooms::ai::{AiEvent, ReplyMark};
    use crate::rooms::talk::state::UNBOUND_QUIET_FALLBACK;
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let generation = g.r.ai().rooms.get(&l1).unwrap().generation();
    let mark = |mark| AiEvent::ReplyMark {
        room_id: l1.clone(),
        generation,
        mark,
    };
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(ReplyMark::Bound));
    let ev = send(&g.r, &gid, "@codex what next?", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    until(|| !t2.written().is_empty()).await;
    assert_eq!(say(&g, &l2, &g.a2, "claude", "your view?").await, Ok(99));
    answered(&g, &mut rx, &t2, "CODEX-FIRST").await;
    next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    until(|| !t1.written().is_empty()).await;
    // Claude answers on the screen; its log is lost mid-turn; the room's quiet never comes
    // (the room clock does not move).
    answer(&t1, "CLAUDE-VIEW");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["text"].to_string().contains("CLAUDE-VIEW")
    })
    .await;
    g.r.ai()
        .group_observe_for_test(&g.r.live, &mark(ReplyMark::Unbound));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t2.written().len(), 1, "not before the fallback");
    g.r.ai()
        .group_age_lane_for_test(&l1, UNBOUND_QUIET_FALLBACK + Duration::from_secs(1));
    next(&mut rx, step(&gmid, &g.a1, "done")).await;
    until(|| t2.written().len() == 2).await;
    let back = last_text(&t2);
    assert!(back.contains("CLAUDE-VIEW"), "{back}");
}

// ------------------------------------------------------ 에이전트끼리 대화 (design §6.2)

/// MCP `say_to` through the group's port, as the run of `agent` in its lane `lane`: the asks
/// left, or the refusal's code.
async fn say(g: &G, lane: &str, agent: &str, to: &str, text: &str) -> Result<u8, &'static str> {
    let generation = u64::from(g.r.ai().rooms.get(lane).unwrap().generation());
    let caller = super::run_binding(lane, agent, generation);
    g.r.live
        .say_to_for_test(&caller, to, text)
        .await
        .map(|a| a.remaining)
}

fn talk(gmid: &str, state: &'static str) -> impl Fn(&ServerEvent) -> bool {
    let gmid = gmid.to_owned();
    move |e| {
        e.kind == "talk.exchange"
            && e.payload["groupMessageId"] == gmid.as_str()
            && e.payload["state"] == state
    }
}

/// SEC-TALK-17 end to end: Codex asks Claude during its turn; the ask is Codex's
/// `message.agent{to}` (stored); Claude's step comes right after Codex's turn with the framed
/// ask; Claude's answer goes back to Codex framed; the count goes down; the owner's own step of
/// Claude still runs after them; `get_messages` shows the ask with `to`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn say_to_asks_and_the_answer_goes_back() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@codex @claude which is best?", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
    assert_eq!(
        say(&g, &l2, &g.a2, "@claude", "what do you think? @codex").await,
        Ok(99)
    );
    let ask = next(&mut rx, |e| e.kind == "message.agent").await;
    assert_eq!(ask.payload["agentId"], g.a2.as_str());
    assert_eq!(ask.payload["to"], g.a1.as_str());
    assert_eq!(ask.payload["groupMessageId"], gmid.as_str());
    assert_eq!(ask.payload["text"], "what do you think? @codex");
    assert!(ask.sequence.is_some(), "stored");
    let running = next(&mut rx, talk(&gmid, "running")).await;
    assert_eq!((running.payload["used"].as_u64(), running.payload["max"].as_u64()), (Some(1), Some(100)));
    // One open ask per caller.
    assert_eq!(say(&g, &l2, &g.a2, "claude", "again").await, Err("talk.busy"));
    // Claude waits for Codex's turn to end.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t1.written().is_empty());
    answered(&g, &mut rx, &t2, "CODEX-FIRST").await;
    next(&mut rx, step(&gmid, &g.a2, "done")).await;
    let turn = next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    assert_eq!(turn.payload["by"], g.a2.as_str());
    assert_eq!(turn.payload["depth"], 1);
    assert_eq!((turn.payload["step"].as_u64(), turn.payload["of"].as_u64()), (Some(3), Some(3)));
    // The ask step's delivery says who caused it (never the owner's step of Claude).
    let sent = next(&mut rx, delivery(&gmid, &g.a1, "sent")).await;
    assert_eq!(sent.payload["by"], g.a2.as_str());
    // Codex's turn ended: it can no longer ask (its output now would not be its turn's).
    assert_eq!(
        say(&g, &l2, &g.a2, "claude", "late").await,
        Err("talk.no_conversation")
    );
    until(|| !t1.written().is_empty()).await;
    let asked = last_text(&t1);
    assert!(
        asked.starts_with("[agettalk 단체방 · Agent codex가 묻습니다 · "),
        "{asked}"
    );
    assert!(
        asked.contains("Agent codex의 질문»\nwhat do you think? @codex\n«"),
        "{asked}"
    );
    assert!(asked.contains("사용자»\nwhich is best?\n«"), "{asked}");
    assert!(asked.contains("CODEX-FIRST"), "{asked}");
    answered(&g, &mut rx, &t1, "CLAUDE-ANSWER").await;
    next(&mut rx, step(&gmid, &g.a1, "done")).await;
    let back = next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    assert_eq!(back.payload["by"], g.a1.as_str());
    assert_eq!(back.payload["depth"], 2);
    until(|| t2.written().len() == 2).await;
    let text = last_text(&t2);
    assert!(
        text.starts_with("[agettalk 단체방 · Agent claude의 답 · "),
        "{text}"
    );
    assert!(
        text.contains("Agent claude의 답»\nCLAUDE-ANSWER\n«"),
        "{text}"
    );
    assert!(!text.contains("what do you think"), "never its own words: {text}");
    answered(&g, &mut rx, &t2, "CODEX-AFTER").await;
    // Claude's own step of the owner's message still runs, after the inserted ones.
    let (own, ended) = both(&mut rx, step(&gmid, &g.a1, "turn"), talk(&gmid, "ended")).await;
    assert!(own.payload.get("by").is_none());
    assert_eq!(ended.payload["used"], 1);
    until(|| t1.written().len() == 2).await;
    let own = last_text(&t1);
    assert!(
        own.starts_with("[agettalk 단체방 · 이어 답하기 2/2 · "),
        "{own}"
    );
    assert!(own.contains("CODEX-AFTER"), "{own}");
    // `get_messages`: the ask, with whom it asked.
    let generation = u64::from(g.r.ai().rooms.get(&l1).unwrap().generation());
    let page =
        g.r.live
            .group_messages_for_test(&super::run_binding(&l1, &g.a1, generation), 0, 50)
            .await
            .unwrap();
    let m = page
        .messages
        .iter()
        .find(|m| m.kind == "message.agent")
        .expect("the ask");
    assert_eq!((m.from.as_str(), m.to.as_deref()), ("codex", Some("claude")));
}

/// SEC-TALK-17: at most a hundred asks per owner message (the answers back never count); the next
/// one is refused and the room is told once (`talk.exchange{capped}`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hundred_asks_then_the_cap() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@codex go", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    until(|| !t2.written().is_empty()).await;
    for i in 0..100u8 {
        assert_eq!(
            say(&g, &l2, &g.a2, "claude", &format!("Q{i}")).await,
            Ok(99 - i),
            "ask {i}"
        );
        answered(&g, &mut rx, &t2, &format!("CODEX-{i}")).await;
        let n = usize::from(i) + 1;
        until(|| t1.written().len() == n).await;
        assert!(last_text(&t1).contains(&format!("질문»\nQ{i}\n«")));
        answered(&g, &mut rx, &t1, &format!("CLAUDE-{i}")).await;
        until(|| t2.written().len() == n + 1).await;
        assert!(last_text(&t2).contains(&format!("CLAUDE-{i}")));
    }
    assert_eq!(say(&g, &l2, &g.a2, "claude", "one more").await, Err("talk.limit"));
    let capped = next(&mut rx, talk(&gmid, "capped")).await;
    assert_eq!(capped.payload["used"], 100);
    assert!(capped.sequence.is_some(), "stored");
    // Once only.
    assert_eq!(say(&g, &l2, &g.a2, "claude", "and more").await, Err("talk.limit"));
    none_of(&mut rx, talk(&gmid, "capped")).await;
}

/// A newer owner message supersedes the earlier message's waiting agent steps and starts a
/// fresh count; the lane still answering the earlier one can no longer ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_message_supersedes_the_talk_and_resets_the_count() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ev = send(&g.r, &gid, "@codex first", "c-1");
    let g1 = ev.payload["messageId"].as_str().unwrap().to_owned();
    until(|| !t2.written().is_empty()).await;
    assert_eq!(say(&g, &l2, &g.a2, "claude", "Q-OLD").await, Ok(99));
    let ev = send(&g.r, &gid, "@codex second", "c-2");
    let g2 = ev.payload["messageId"].as_str().unwrap().to_owned();
    let failed = next(&mut rx, delivery(&g1, &g.a1, "failed")).await;
    assert_eq!(failed.payload["reason"], "superseded");
    // Codex still answers the first message: not the current conversation.
    assert_eq!(
        say(&g, &l2, &g.a2, "claude", "Q-LATE").await,
        Err("talk.no_conversation")
    );
    answered(&g, &mut rx, &t2, "CODEX-FIRST").await;
    next(&mut rx, delivery(&g2, &g.a2, "sent")).await;
    until(|| t2.written().len() == 2).await;
    // A fresh count for the new message.
    assert_eq!(say(&g, &l2, &g.a2, "claude", "Q-NEW").await, Ok(99));
    answered(&g, &mut rx, &t2, "CODEX-SECOND").await;
    until(|| !t1.written().is_empty()).await;
    let text = last_text(&t1);
    assert!(text.contains("질문»\nQ-NEW\n«"), "{text}");
    assert!(!text.contains("질문»\nQ-OLD"), "{text}");
    assert_eq!(t1.written().len(), 1, "the superseded ask never reached claude");
}

/// A step an agent caused, made ready (it holds its folder, not written yet) when the
/// emergency lock's scrub comes before the flush: it fails (with `by`) and lets the folder go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scrub_before_the_flush_leaves_no_folder_held() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (_l2, _t2) = start(&g, &mut rx, &gid, &g.a2).await;
    let ai = g.r.ai();
    assert!(ai.group_ready_step_for_test(&g.r.live, &gid, &l1, &g.a1, &g.a2));
    assert!(ai.group_holds_folder_for_test(&l1));
    ai.group_scrub_for_test(&g.r.live);
    assert!(!ai.group_holds_folder_for_test(&l1), "the folder is let go");
    let failed = next(&mut rx, |e| {
        e.kind == "message.delivery" && e.payload["state"] == "failed"
    })
    .await;
    assert_eq!(failed.payload["agentId"], g.a1.as_str());
    assert_eq!(failed.payload["by"], g.a2.as_str());
    assert!(t1.written().is_empty(), "never written");
}

/// An agent the owner limited cannot ask others (`talk.limited`), even in its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limited_agent_cannot_ask() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    send(&g.r, &gid, "@codex go", "c-1");
    until(|| !t2.written().is_empty()).await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.limited",
        json!({"roomId": gid, "agentId": g.a2, "on": true}),
        "c-lim",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    assert_eq!(say(&g, &l2, &g.a2, "claude", "hi").await, Err("talk.limited"));
}

/// SEC-TALK-17 refusals: itself, an unknown handle, a lane not in the conversation, a static
/// token (no lane of the room), a secret's turn, a stopped target, the emergency lock; the
/// owner's `talk.stop_exchange` cancels what waits and refuses more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn say_to_refusals_and_the_owners_stop() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    // No owner message yet.
    assert_eq!(say(&g, &l2, &g.a2, "claude", "hi").await, Err("talk.no_conversation"));
    let ev = send(&g.r, &gid, "@codex @claude q", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    until(|| !t2.written().is_empty()).await;
    assert_eq!(say(&g, &l2, &g.a2, "@codex", "me?").await, Err("talk.self"));
    assert_eq!(say(&g, &l2, &g.a2, "nobody", "hi").await, Err("talk.unknown_agent"));
    // Claude has had no turn of this message yet.
    assert_eq!(say(&g, &l1, &g.a1, "codex", "hi").await, Err("talk.no_conversation"));
    // A static token names no lane of the room.
    let mut st = super::run_binding("static", &g.a2, 0);
    st.session_id = format!("static:{}", g.a2);
    assert_eq!(
        g.r.live.say_to_for_test(&st, "claude", "hi").await.map(|a| a.remaining),
        Err("talk.denied")
    );
    // The owner stops the talk: the waiting ask is cancelled, no more asks.
    assert_eq!(say(&g, &l2, &g.a2, "claude", "Q").await, Ok(99));
    let ev = gcmd(
        &g.r,
        &owner(A),
        "talk.stop_exchange",
        json!({"roomId": gid}),
        "c-stop",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, talk(&gmid, "stopped")).await;
    assert_eq!(say(&g, &l2, &g.a2, "claude", "Q2").await, Err("talk.stopped"));
    // Claude's own step of the owner's message still runs, without the ask.
    answered(&g, &mut rx, &t2, "CODEX-Q").await;
    let own = next(&mut rx, step(&gmid, &g.a1, "turn")).await;
    assert!(own.payload.get("by").is_none());
    until(|| !t1.written().is_empty()).await;
    assert!(!last_text(&t1).contains("질문»"));
    answered(&g, &mut rx, &t1, "CLAUDE-Q").await;
    // A secret's turn is no conversation.
    let ev = cmd(
        &g.r,
        &owner(A),
        "message.send",
        json!({"roomId": gid, "text": "@codex hush", "secret": true}),
        None,
        "c-s",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    until(|| t2.written().len() == 2).await;
    assert_eq!(say(&g, &l2, &g.a2, "claude", "hi").await, Err("talk.no_conversation"));
    // Its turn ends (the next message to codex waits for it).
    answer(&t2, "NOTED");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["agentId"] == g.a2.as_str()
    })
    .await;
    g.r.clock.advance(Duration::from_secs(2));
    // A stopped target.
    let ev = send(&g.r, &gid, "@codex again", "c-3");
    let g3 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.stop",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-st",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    until(|| {
        g.r.ai()
            .rooms
            .get(&l1)
            .is_none_or(|h| h.phase() != crate::rooms::ai::Phase::Active)
    })
    .await;
    assert_eq!(say(&g, &l2, &g.a2, "claude", "hi").await, Err("talk.unavailable"));
    // The emergency lock.
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    assert_eq!(say(&g, &l2, &g.a2, "claude", "hi").await, Err("emergency.locked"));
}
