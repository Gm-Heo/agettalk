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
