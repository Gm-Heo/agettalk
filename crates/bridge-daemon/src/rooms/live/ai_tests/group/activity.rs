//! `participant.activity` (2026-12-14, PROTOCOL §12.3): a lane's tool calls go only to a device
//! that asked (`activity.watch`) and may view the room, the current list at once when it asks,
//! the relay's redaction on summaries, nothing kept after the lane ends or the device leaves.

use super::*;
use crate::rooms::ai::AiEvent;
use crate::rooms::ai::reply::tools::{ToolItem, ToolState};

fn item(id: &str, summary: Option<&str>, state: ToolState, ms: Option<u64>) -> ToolItem {
    ToolItem {
        id: id.to_owned(),
        tool: "Bash".to_owned(),
        summary: summary.map(str::to_owned),
        state,
        started_ms: 1_797_000_000_000,
        ms,
    }
}

fn tools(lane: &str, items: Vec<ToolItem>, earlier: u32) -> AiEvent {
    AiEvent::ToolActivity {
        room_id: lane.to_owned(),
        generation: 1,
        items,
        earlier,
    }
}

fn is_activity(e: &ServerEvent) -> bool {
    e.kind == "participant.activity"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_goes_to_a_watching_viewer_only() {
    let g = group_rig().await;
    let (ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    assert!(g.r.live.capabilities().contains(&"ai.activity.v1"));
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let ai = g.r.ai();
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![item("t1", Some("cargo test"), ToolState::Running, None)],
            0,
        ),
    );
    // Not asked for: an older phone never gets the event (it would close its connection).
    none_of(&mut rx, is_activity).await;

    // Asked: the room's state answers, the current list follows at once.
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid}),
        "c-w",
    )
    .await;
    assert_eq!(r.kind, "room.state", "{:?}", r.payload);
    let a = next(&mut rx, is_activity).await;
    assert_eq!(a.room_id.as_deref(), Some(gid.as_str()));
    assert_eq!(a.sequence, None, "never stored");
    let p = &a.payload;
    assert_eq!(p["v"], 1);
    assert_eq!(p["roomId"], gid.as_str());
    assert_eq!(p["agentId"], g.a1.as_str());
    assert_eq!(p["laneId"], lane.as_str());
    assert!(p.get("earlier").is_none());
    let i = &p["items"][0];
    assert_eq!(i["id"], "t1");
    assert_eq!(i["tool"], "Bash");
    assert_eq!(i["summary"], "cargo test");
    assert_eq!(i["state"], "running");
    assert!(i["startedAt"].as_str().is_some_and(|s| s.ends_with('Z')));
    assert!(i.get("ms").is_none());

    // A change: the whole list again.
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![
                item("t1", Some("cargo test"), ToolState::Done, Some(1200)),
                item("t2", None, ToolState::Failed, Some(5)),
            ],
            3,
        ),
    );
    let a = next(&mut rx, is_activity).await;
    let items = a.payload["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["state"], "done");
    assert_eq!(items[0]["ms"], 1200);
    assert_eq!(items[1]["state"], "failed");
    assert!(items[1].get("summary").is_none());
    assert_eq!(a.payload["earlier"], 3);

    // Without `view` on the room: nothing, though it asked.
    revoke(&g, A, RoomPermission::View);
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![item("t3", Some("ls"), ToolState::Running, None)],
            0,
        ),
    );
    none_of(&mut rx, is_activity).await;
    grant(&g, A, &[RoomPermission::View]);

    // Its last WebSocket closed: what it asked for is gone.
    assert!(ai.activity_watching_for_test(A, &gid));
    drop(ga);
    assert!(!ai.activity_watching_for_test(A, &gid));
    let (_ga, mut rx) = g.r.live.register(A);
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![item("t4", Some("pwd"), ToolState::Running, None)],
            0,
        ),
    );
    none_of(&mut rx, is_activity).await;
}

/// A newer list arrives while the answer to `activity.watch` is sending the older one: the
/// device's last list is the newer one, not the stale copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_list_is_never_followed_by_an_older_one() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let ai = g.r.ai();
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![item("t1", Some("make"), ToolState::Running, None)],
            0,
        ),
    );
    let (hook_ai, live, hook_lane) = (ai.clone(), g.r.live.clone(), lane.clone());
    ai.activity_before_send_for_test(move || {
        hook_ai.group_observe_for_test(
            &live,
            &tools(
                &hook_lane,
                vec![item("t1", Some("make"), ToolState::Done, Some(7))],
                0,
            ),
        );
    });
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid}),
        "c-w",
    )
    .await;
    assert_eq!(r.kind, "room.state", "{:?}", r.payload);
    // The newer one from the note, the older copy that was on its way, the newer one again.
    let mut states = Vec::new();
    for _ in 0..3 {
        let a = next(&mut rx, is_activity).await;
        states.push(a.payload["items"][0]["state"].clone());
    }
    assert_eq!(states, ["done", "running", "done"]);
    none_of(&mut rx, is_activity).await;
}

/// The list is in memory per lane: a lane that ended has none to send to a new watcher.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_lane_has_no_list() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let ai = g.r.ai();
    ai.group_observe_for_test(
        &g.r.live,
        &tools(
            &lane,
            vec![item("t1", Some("make"), ToolState::Running, None)],
            0,
        ),
    );
    let ev = gcmd(
        &g.r,
        &owner(A),
        "participant.stop",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-stop",
    )
    .await;
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    until(|| {
        g.r.ai()
            .rooms
            .get(&lane)
            .is_none_or(|h| !h.phase().is_running())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid}),
        "c-w",
    )
    .await;
    assert_eq!(r.kind, "room.state");
    none_of(&mut rx, is_activity).await;
}

/// `activity.watch` needs the room's `view` and a known chat room; its payload is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_watch_is_checked() {
    let g = group_rig().await;
    let gid = group(&g).await;
    let r = gcmd(
        &g.r,
        &owner(B),
        "activity.watch",
        json!({"roomId": gid}),
        "c-b",
    )
    .await;
    assert_eq!(code(&r), "perm.denied");
    assert!(!g.r.ai().activity_watching_for_test(B, &gid));
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid, "x": 1}),
        "c-x",
    )
    .await;
    assert_eq!(code(&r), "proto.invalid");
}
