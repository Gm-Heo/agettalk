//! 이미지 결과 (image results, design `ai-talk-group.md` §6.3, SEC-TALK-18) over the real
//! `Live`, sequencer and fake lanes, with a real room folder on disk: `send_image` only in the
//! caller's turn of a plain owner message, only files of its own folder and only images,
//! `message.image` stored without bytes, `image.get` for a device that may view the room,
//! `get_messages` with the id and caption only, the per-message count, the lock.

use bridge_storage::test_support::TestRoot;

use super::*;
use crate::rooms::talk::image::tests::TINY_PNG;

fn step(gmid: &str, agent: &str, state: &'static str) -> impl Fn(&ServerEvent) -> bool {
    let (gmid, agent) = (gmid.to_owned(), agent.to_owned());
    move |e| {
        e.kind == "relay.step"
            && e.payload["groupMessageId"] == gmid.as_str()
            && e.payload["agentId"] == agent.as_str()
            && e.payload["state"] == state
    }
}

/// MCP `send_image` through the group's port, as the run of `agent` in its lane `lane`.
async fn post(
    g: &G,
    lane: &str,
    agent: &str,
    path: &str,
    caption: Option<&str>,
) -> Result<String, &'static str> {
    let generation = u64::from(g.r.ai().rooms.get(lane).unwrap().generation());
    let caller = super::run_binding(lane, agent, generation);
    g.r.live
        .send_image_for_test(&caller, path, caption)
        .await
        .map(|a| a.image_id)
}

/// The lane's folder is `folder` (a real one; the rig's root is not on disk).
fn put_lane_in(g: &G, lane: &str, folder: &std::path::Path) {
    let mut st = g.r.live.rooms.lock().unwrap();
    st.ai_rooms.get_mut(lane).unwrap().record.cwd_canonical =
        Some(folder.to_string_lossy().into_owned());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_talk_18_send_image_end_to_end() {
    let root = TestRoot::new();
    let room = root.join("room");
    std::fs::create_dir_all(room.join("out")).unwrap();
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(room.join("out").join("chart.png"), TINY_PNG).unwrap();
    std::fs::write(room.join("note.png"), b"just some text, renamed").unwrap();
    std::fs::write(room.join("big.png"), vec![0u8; MAX_BIG]).unwrap();
    std::fs::write(root.join("outside").join("secret.png"), TINY_PNG).unwrap();

    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    put_lane_in(&g, &l1, &room);
    put_lane_in(&g, &l2, &room);

    // No owner message yet: no turn to post in.
    assert_eq!(
        post(&g, &l2, &g.a2, "out/chart.png", None).await,
        Err("image.no_conversation")
    );
    let ev = send(&g.r, &gid, "@codex @claude draw it", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;
    // Claude has had no turn of it yet.
    assert_eq!(
        post(&g, &l1, &g.a1, "out/chart.png", None).await,
        Err("image.no_conversation")
    );

    // Paths and contents that are refused (each gives its count back).
    let outside = root.join("outside").join("secret.png");
    let outside = outside.to_string_lossy().into_owned();
    for (p, want) in [
        ("../outside/secret.png", "image.path"),
        ("out/../../outside/secret.png", "image.path"),
        (outside.as_str(), "image.path"),
        ("out/chart.png:hidden", "image.path"),
        (r"\\server\share\chart.png", "image.path"),
        ("note.png", "image.type"),
        ("big.png", "image.too_large"),
        ("out/none.png", "image.unreadable"),
    ] {
        assert_eq!(post(&g, &l2, &g.a2, p, None).await, Err(want), "{p}");
    }

    // A real one: stored, then shown without its bytes.
    let id = post(&g, &l2, &g.a2, "out/chart.png", Some("매출 추이"))
        .await
        .unwrap();
    let ev = next(&mut rx, |e| e.kind == "message.image").await;
    assert!(ev.sequence.is_some(), "stored");
    let p = &ev.payload;
    assert_eq!(p["imageId"], id.as_str());
    assert_eq!(p["agentId"], g.a2.as_str());
    assert_eq!(p["laneId"], l2.as_str());
    assert_eq!(p["groupMessageId"], gmid.as_str());
    assert_eq!(p["caption"], "매출 추이");
    assert_eq!(
        (p["mime"].as_str(), p["width"].as_u64(), p["height"].as_u64()),
        (Some("image/png"), Some(1), Some(1))
    );
    assert_eq!(p["bytes"].as_u64(), Some(TINY_PNG.len() as u64));
    assert!(p.get("data").is_none());
    assert!(g.r.log.state.lock().unwrap().images.contains_key(&id));

    // `image.get`: the owner reads it; an unknown id; a device without the room's view.
    let ev = gcmd(
        &g.r,
        &owner(A),
        "image.get",
        json!({"roomId": gid, "imageId": id}),
        "c-g",
    )
    .await;
    assert_eq!(ev.kind, "image.get.result", "{:?}", ev.payload);
    assert_eq!((ev.payload["part"].as_u64(), ev.payload["parts"].as_u64()), (Some(0), Some(1)));
    assert_eq!(ev.payload["mime"], "image/png");
    use base64::Engine as _;
    let data = base64::engine::general_purpose::STANDARD
        .decode(ev.payload["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(data, TINY_PNG);
    let ev = gcmd(
        &g.r,
        &owner(A),
        "image.get",
        json!({"roomId": gid, "imageId": "img-none"}),
        "c-u",
    )
    .await;
    assert_eq!(code(&ev), "image.unknown");
    let ev = gcmd(
        &g.r,
        &owner(A),
        "image.get",
        json!({"roomId": gid, "imageId": id, "part": 1}),
        "c-p",
    )
    .await;
    assert_eq!(code(&ev), "image.unknown");
    let ev = gcmd(
        &g.r,
        &owner(B),
        "image.get",
        json!({"roomId": gid, "imageId": id}),
        "c-b",
    )
    .await;
    assert_eq!(code(&ev), RoomError::PermDenied.code());
    let ev = gcmd(
        &g.r,
        &device(B, &[perm::ROOM_WRITE]),
        "image.get",
        json!({"roomId": gid, "imageId": id}),
        "c-b2",
    )
    .await;
    assert_eq!(code(&ev), RoomError::PermDenied.code());

    // `get_messages`: the id and the caption, never the image.
    let generation = u64::from(g.r.ai().rooms.get(&l2).unwrap().generation());
    let caller = super::run_binding(&l2, &g.a2, generation);
    let page = g
        .r
        .live
        .group_messages_for_test(&caller, 0, 50)
        .await
        .unwrap();
    let m = page
        .messages
        .iter()
        .find(|m| m.kind == "message.image")
        .expect("the image post");
    assert_eq!(m.image_id.as_deref(), Some(id.as_str()));
    assert_eq!(m.text.as_deref(), Some("매출 추이"));
    assert_eq!(m.from, "codex");

    // At most 10 a message (all agents together).
    for i in 1..10 {
        assert!(post(&g, &l2, &g.a2, "out/chart.png", None).await.is_ok(), "{i}");
    }
    assert_eq!(
        post(&g, &l2, &g.a2, "out/chart.png", None).await,
        Err("image.limit")
    );
    // One without a caption: no text, and not `redacted` (nothing was hidden).
    for _ in 1..10 {
        next(&mut rx, |e| e.kind == "message.image").await;
    }
    let page = g
        .r
        .live
        .group_messages_for_test(&caller, 0, 50)
        .await
        .unwrap();
    let bare = page
        .messages
        .iter()
        .find(|m| m.kind == "message.image" && m.image_id.as_deref() != Some(id.as_str()))
        .expect("a post without a caption");
    assert_eq!((bare.text.as_deref(), bare.redacted), (None, false));

    // A secret message has no talk: no image in its turn.
    t2.output(b"DONE\r\n> ");
    next(&mut rx, |e| {
        e.kind == "message.output" && e.payload["agentId"] == g.a2.as_str()
    })
    .await;
    g.r.clock.advance(Duration::from_secs(2));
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
    assert_eq!(
        post(&g, &l2, &g.a2, "out/chart.png", None).await,
        Err("image.no_conversation")
    );

    // The emergency lock.
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    assert_eq!(
        post(&g, &l2, &g.a2, "out/chart.png", None).await,
        Err("emergency.locked")
    );
    let ev = gcmd(
        &g.r,
        &owner(A),
        "image.get",
        json!({"roomId": gid, "imageId": id}),
        "c-l",
    )
    .await;
    assert_eq!(code(&ev), "emergency.locked");
}

/// The sequencer's queue is full when the event would go (`room.busy`): the stored image is
/// deleted again and the message's count given back; once the queue drains, posts work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_talk_18_an_image_not_sent_is_deleted() {
    let root = TestRoot::new();
    let room = root.join("room");
    std::fs::create_dir_all(&room).unwrap();
    std::fs::write(room.join("chart.png"), TINY_PNG).unwrap();

    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, t2) = start(&g, &mut rx, &gid, &g.a2).await;
    put_lane_in(&g, &l2, &room);
    let ev = send(&g.r, &gid, "@codex @claude draw it", "c-1");
    let gmid = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, step(&gmid, &g.a2, "turn")).await;
    until(|| !t2.written().is_empty()).await;

    // One image goes through and its event holds the sequencer in its append.
    g.r.log.hold.store(true, Ordering::SeqCst);
    let busy = g.r.log.appends_started.load(Ordering::SeqCst);
    let first = post(&g, &l2, &g.a2, "chart.png", None).await.unwrap();
    until(|| g.r.log.appends_started.load(Ordering::SeqCst) > busy).await;
    g.r.ai().fill_seq_for_test();
    assert_eq!(
        post(&g, &l2, &g.a2, "chart.png", None).await,
        Err("room.busy")
    );
    {
        let s = g.r.log.state.lock().unwrap();
        assert_eq!(s.images.keys().cloned().collect::<Vec<_>>(), vec![first]);
    }
    g.r.log.release_hold();
    next(&mut rx, |e| e.kind == "message.image").await;
    // The refused one gave its count back: 9 more fit.
    for i in 1..10 {
        assert!(post(&g, &l2, &g.a2, "chart.png", None).await.is_ok(), "{i}");
    }
    assert_eq!(
        post(&g, &l2, &g.a2, "chart.png", None).await,
        Err("image.limit")
    );
}

/// A follow-up answer after the lane's turn ended (a background command of the owner's message
/// finished, 2026-12-27) may still post, under the same count and the owner's stop; not a lane
/// the message was not written to, and no longer once the owner sent a newer message, whoever
/// it is for. `say_to` stays bound to the open turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_talk_18_a_follow_up_posts_until_the_next_owner_message() {
    use crate::rooms::ai::{AiEvent, ReplyMark};
    let root = TestRoot::new();
    let room = root.join("room");
    std::fs::create_dir_all(&room).unwrap();
    std::fs::write(room.join("chart.png"), TINY_PNG).unwrap();

    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (l2, _t2) = start(&g, &mut rx, &gid, &g.a2).await;
    put_lane_in(&g, &l1, &room);
    put_lane_in(&g, &l2, &room);
    let generation = g.r.ai().rooms.get(&l2).unwrap().generation();
    let mark = |mark| {
        let ev = AiEvent::ReplyMark {
            room_id: l2.clone(),
            generation,
            mark,
        };
        g.r.ai().group_observe_for_test(&g.r.live, &ev);
    };
    let caller = super::run_binding(&l2, &g.a2, u64::from(generation));
    mark(ReplyMark::Bound);

    let ev = send(&g.r, &gid, "@codex build and show it", "c-1");
    let g1 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&g1, &g.a2, "sent")).await;
    // The turn ends (its folder is let go); the background command goes on.
    mark(ReplyMark::TurnEnd);
    assert!(!g.r.ai().group_holds_folder_for_test(&l2), "the turn is over");
    assert!(post(&g, &l2, &g.a2, "chart.png", None).await.is_ok());
    let ev = next(&mut rx, |e| e.kind == "message.image").await;
    assert_eq!(ev.payload["groupMessageId"], g1.as_str());
    // Claude never got the message; asking another agent needs the open turn.
    assert_eq!(
        post(&g, &l1, &g.a1, "chart.png", None).await,
        Err("image.no_conversation")
    );
    assert_eq!(
        g.r.live
            .say_to_for_test(&caller, "claude", "hi")
            .await
            .map(|a| a.remaining),
        Err("talk.no_conversation")
    );
    // The message's count goes on.
    for i in 1..10 {
        assert!(post(&g, &l2, &g.a2, "chart.png", None).await.is_ok(), "{i}");
    }
    assert_eq!(
        post(&g, &l2, &g.a2, "chart.png", None).await,
        Err("image.limit")
    );

    // A newer owner message, to the other agent only: the earlier work posts no more.
    let ev = send(&g.r, &gid, "@claude something else", "c-2");
    let g2 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&g2, &g.a1, "sent")).await;
    assert_eq!(
        post(&g, &l2, &g.a2, "chart.png", None).await,
        Err("image.no_conversation")
    );

    // The owner's stop holds for a follow-up too. (Claude's turn lets the folder go first.)
    let ev = AiEvent::ReplyMark {
        room_id: l1.clone(),
        generation: g.r.ai().rooms.get(&l1).unwrap().generation(),
        mark: ReplyMark::TurnEnd,
    };
    g.r.ai().group_observe_for_test(&g.r.live, &ev);
    let ev = send(&g.r, &gid, "@codex once more", "c-3");
    let g3 = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivery(&g3, &g.a2, "sent")).await;
    mark(ReplyMark::TurnEnd);
    let ev = gcmd(
        &g.r,
        &owner(A),
        "talk.stop_exchange",
        json!({"roomId": gid}),
        "c-stop",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    assert_eq!(
        post(&g, &l2, &g.a2, "chart.png", None).await,
        Err("image.stopped")
    );
}

/// Just over the image limit.
const MAX_BIG: usize = bridge_storage::history::MAX_IMAGE_BYTES + 1;
