//! The agent browser's live view over the real `Live` (PROTOCOL §13.10, design
//! `agent-browser.md` step 6): `browser.state` only to a viewer that asked, frames only to the
//! device that opened the view, never stored (no sequence), the room's ACL read for each.

use std::path::PathBuf;

use bridge_rooms::features::{Feature, OwnerToggles};

use super::*;
use crate::browser::engine::{BoxFut, Browser, Engine, EngineError, PageView, ViewFrame};
use crate::browser::{BrowserManager, Limits};

/// No browser is ever started here: the test drives the hub as the manager would.
struct NoEngine;

impl Engine for NoEngine {
    fn launch(&self, _dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        Box::pin(std::future::ready(Err(EngineError::Unavailable(
            "none".into(),
        ))))
    }
}

#[derive(Default)]
struct Streaming(std::sync::Mutex<Vec<bool>>);

impl PageView for Streaming {
    fn set_streaming(&self, on: bool) {
        self.0.lock().unwrap().push(on);
    }
}

fn jpeg() -> Vec<u8> {
    let mut v = vec![0u8; 64];
    v[..3].copy_from_slice(&[0xff, 0xd8, 0xff]);
    v[62..].copy_from_slice(&[0xff, 0xd9]);
    v
}

fn is_state(e: &ServerEvent) -> bool {
    e.kind == "browser.state"
}

fn is_frame(e: &ServerEvent) -> bool {
    e.kind == "browser.frame"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_view_reaches_only_who_asked_and_may_view() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let root = crate::rooms::tests::scratch_dir();
    let m = BrowserManager::new(
        Arc::new(NoEngine),
        root.data().join("browser"),
        Limits::default(),
    );
    let mut toggles = OwnerToggles::new();
    toggles.set(Feature::McpServer, true);
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                browser_for_test: Some(m.clone()),
                ..Default::default()
            })
            .await
    );
    // Off (the build gate): not announced, refused.
    assert!(!g.r.live.capabilities().contains(&"browser.view.v1"));
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-off",
    )
    .await;
    assert_eq!(code(&r), "feature.disabled");
    g.r.live.orch_wire().unwrap().force_live_view_for_test(true);
    assert!(g.r.live.capabilities().contains(&"browser.view.v1"));

    let hub = m.live_hub().clone();
    hub.context_opened(&lane, "ses-1", Some(gid.as_str()), &g.a1);
    let page = Arc::new(Streaming::default());
    hub.page_attached(&lane, "ses-1", Some(page.clone() as Arc<dyn PageView>));

    // An old phone (no `browser:true`): nothing about the browser, ever.
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid}),
        "c-w0",
    )
    .await;
    assert_eq!(r.kind, "room.state");
    hub.driver(&lane, "ses-1", crate::browser::Driver::Agent);
    none_of(&mut rx, |e| is_state(e) || is_frame(e)).await;

    // Asked: the current state at once, unstored.
    let r = gcmd(
        &g.r,
        &owner(A),
        "activity.watch",
        json!({"roomId": gid, "browser": true}),
        "c-w1",
    )
    .await;
    assert_eq!(r.kind, "room.state");
    let s = next(&mut rx, is_state).await;
    assert_eq!(s.sequence, None, "never stored");
    assert_eq!(s.room_id.as_deref(), Some(gid.as_str()));
    assert_eq!(s.payload["agentId"], g.a1.as_str());
    assert_eq!(s.payload["state"], "agent");
    assert!(s.payload.get("laneId").is_none());

    // The view: needs `view` of the room; closed payloads, agents of the room only.
    let r = gcmd(
        &g.r,
        &owner(B),
        "browser.view.open",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-b",
    )
    .await;
    assert_eq!(code(&r), "perm.denied");
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": g.a1, "laneId": lane}),
        "c-x",
    )
    .await;
    assert_eq!(code(&r), "proto.invalid");
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": "p-nobody"}),
        "c-n",
    )
    .await;
    assert_eq!(code(&r), "agent.not_invited");
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-open",
    )
    .await;
    assert_eq!(r.kind, "browser.state", "{:?}", r.payload);
    assert_eq!(r.payload["state"], "agent");
    assert!(hub.streaming_for_test(&lane, "ses-1"));
    assert_eq!(*page.0.lock().unwrap(), [true]);

    // A frame: to the viewer, unstored.
    hub.frame(
        &lane,
        "ses-1",
        ViewFrame {
            jpeg: jpeg(),
            w: 320,
            h: 200,
            masked: true,
            css_w: 640,
            css_h: 400,
        },
    );
    let f = next(&mut rx, is_frame).await;
    assert_eq!(f.sequence, None, "never stored");
    assert_eq!(f.payload["masked"], true);
    assert_eq!(f.payload["w"], 320);
    let id = f.payload["frameId"].as_u64().unwrap();

    // The ack: no answer.
    let mut acked = gcmd_stream(
        &g.r,
        &owner(A),
        "browser.view.ack",
        json!({"roomId": gid, "agentId": g.a1, "frameId": id}),
        "c-ack",
    );
    assert!(acked.recv().await.is_none());

    // `view` taken away: the view ends by itself (the ticker reads the rights), the phone gets
    // a last `off` with nothing of the page, and the next frame is not sent.
    revoke(&g, A, RoomPermission::View);
    let off = next(&mut rx, is_state).await;
    assert_eq!(off.payload["state"], "off");
    assert_eq!(off.sequence, None);
    assert!(off.payload.get("origin").is_none() && off.payload.get("title").is_none());
    tokio::time::sleep(Duration::from_millis(300)).await;
    hub.frame(
        &lane,
        "ses-1",
        ViewFrame {
            jpeg: jpeg(),
            w: 320,
            h: 200,
            masked: false,
            css_w: 640,
            css_h: 400,
        },
    );
    none_of(&mut rx, is_frame).await;
    assert!(!hub.has_view_for_test(A));
    assert!(!hub.streaming_for_test(&lane, "ses-1"));
    grant(&g, A, &[RoomPermission::View]);

    // Closed by the phone: the screencast stops with the last view.
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-open2",
    )
    .await;
    assert_eq!(r.kind, "browser.state");
    assert!(hub.streaming_for_test(&lane, "ses-1"));
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.close",
        json!({"roomId": gid, "agentId": g.a1}),
        "c-close",
    )
    .await;
    assert_eq!(r.kind, "browser.state");
    assert!(!hub.streaming_for_test(&lane, "ses-1"));
}

/// Remote control's commands (PROTOCOL §13.10, `browser.control.v1`): announced with the view,
/// the view's rights, only on the device's open view, closed input payloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_control_commands_follow_the_view() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let root = crate::rooms::tests::scratch_dir();
    let m = BrowserManager::new(
        Arc::new(NoEngine),
        root.data().join("browser"),
        Limits::default(),
    );
    let mut toggles = OwnerToggles::new();
    toggles.set(Feature::McpServer, true);
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                browser_for_test: Some(m.clone()),
                ..Default::default()
            })
            .await
    );
    assert!(!g.r.live.capabilities().contains(&"browser.control.v1"));
    g.r.live.orch_wire().unwrap().force_live_view_for_test(true);
    assert!(g.r.live.capabilities().contains(&"browser.control.v1"));
    let hub = m.live_hub().clone();
    hub.context_opened(&lane, "ses-1", Some(gid.as_str()), &g.a1);
    let reference = json!({"roomId": gid, "agentId": g.a1});

    // No view open on this device: refused.
    let r = gcmd(&g.r, &owner(A), "browser.control.start", reference.clone(), "c-s0").await;
    assert_eq!(code(&r), "browser.not_viewing");
    // Without `view` of the room: refused like the view.
    let r = gcmd(&g.r, &owner(B), "browser.control.start", reference.clone(), "c-sb").await;
    assert_eq!(code(&r), "perm.denied");
    let r = gcmd(&g.r, &owner(A), "browser.view.open", reference.clone(), "c-open").await;
    assert_eq!(r.kind, "browser.state");
    // The hub has the context, the manager has no page for it: nothing to control.
    let r = gcmd(&g.r, &owner(A), "browser.control.start", reference.clone(), "c-s1").await;
    assert_eq!(code(&r), "browser.no_page");
    assert!(!hub.controlled(&lane, "ses-1"));

    // Inputs: closed, well-formed payloads only; none while not controlling.
    for bad in [
        json!({"roomId": gid, "agentId": g.a1, "kind": "tap", "x": 1.5, "y": 0.5}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "tap", "x": 0.5}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "tap", "x": 0.5, "y": 0.5, "text": "a"}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "text", "text": ""}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "text", "text": "a\nb"}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "key", "key": "KeyV"}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "scroll", "x": 0.5, "y": 0.5, "dy": 9}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "drag", "x": 0.5, "y": 0.5}),
        json!({"roomId": gid, "agentId": g.a1, "kind": "tap", "x": 0.5, "y": 0.5, "lane": "x"}),
    ] {
        let r = gcmd(&g.r, &owner(A), "browser.control.input", bad.clone(), "c-bad").await;
        assert_eq!(code(&r), "proto.invalid", "{bad}");
    }
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.control.input",
        json!({"roomId": gid, "agentId": g.a1, "kind": "text", "text": "안녕하세요"}),
        "c-in",
    )
    .await;
    assert_eq!(code(&r), "browser.not_controlling");
    // `end` without control: answered all the same.
    let r = gcmd(&g.r, &owner(A), "browser.control.end", reference.clone(), "c-end").await;
    assert_eq!(r.kind, "browser.control");
    assert_eq!(r.payload["active"], false);
    assert_eq!(r.sequence, None, "never stored");
}

/// The VM helper for the desktop routing: a screen for every `screen`, every input done.
#[derive(Default)]
struct VmFake {
    inputs: std::sync::Mutex<Vec<bridge_vm::proto::DesktopInput>>,
}

impl crate::desktop::VmClient for VmFake {
    fn call(
        &self,
        req: &bridge_vm::proto::Request,
    ) -> Result<bridge_vm::proto::Response, crate::desktop::CallError> {
        use base64::Engine as _;
        use bridge_vm::proto::{Request, Response, Screen};
        Ok(match req {
            Request::Screen { max_width, .. } => Response::Screen(Box::new(Screen {
                w: (*max_width).min(640),
                h: 480,
                guest_w: 1280,
                guest_h: 960,
                jpeg: base64::engine::general_purpose::STANDARD.encode(jpeg()),
            })),
            Request::Input(i) => {
                self.inputs.lock().unwrap().push(i.clone());
                Response::Done
            }
            _ => Response::Done,
        })
    }
}

/// The desktop VM's view and control (pseudo agent `desktop-vm`) through the group's commands:
/// its own switch, announced with the browser's events even with no agent browser, the room's
/// `view` right, closed payloads, the emergency lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desktop_view_follows_its_switch_the_rights_and_the_lock() {
    use crate::desktop::{DesktopManager, VIEW_AGENT};
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let vm = Arc::new(VmFake::default());
    let m = DesktopManager::new(vm.clone());
    let mut toggles = OwnerToggles::new();
    toggles.set(Feature::McpServer, true);
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                desktop_for_test: Some(m.clone()),
                ..Default::default()
            })
            .await
    );
    let reference = json!({"roomId": gid, "agentId": VIEW_AGENT});

    // Its switch off: not announced, refused.
    assert!(!g.r.live.capabilities().contains(&"desktop.view.v1"));
    assert!(!g.r.live.capabilities().contains(&"browser.view.v1"));
    let r = gcmd(&g.r, &owner(A), "browser.view.open", reference.clone(), "c-off").await;
    assert_eq!(code(&r), "feature.disabled");

    // On, with no agent browser at all: the desktop's view brings the browser's events.
    g.r.live.orch_wire().unwrap().force_live_view_for_test(true);
    let caps = g.r.live.capabilities();
    for c in ["desktop.view.v1", "browser.view.v1", "browser.control.v1"] {
        assert!(caps.contains(&c), "{c}: {caps:?}");
    }

    // The room's `view` right; closed payloads.
    let r = gcmd(&g.r, &owner(B), "browser.view.open", reference.clone(), "c-b").await;
    assert_eq!(code(&r), "perm.denied");
    let r = gcmd(&g.r, &owner(B), "browser.control.start", reference.clone(), "c-bs").await;
    assert_eq!(code(&r), "perm.denied");
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.view.open",
        json!({"roomId": gid, "agentId": VIEW_AGENT, "laneId": "x"}),
        "c-x",
    )
    .await;
    assert_eq!(code(&r), "proto.invalid");

    // Open: the state, then a frame of the VM (unstored).
    let r = gcmd(&g.r, &owner(A), "browser.view.open", reference.clone(), "c-open").await;
    assert_eq!(r.kind, "browser.state", "{:?}", r.payload);
    assert_eq!(r.payload["agentId"], VIEW_AGENT);
    let f = next(&mut rx, is_frame).await;
    assert_eq!(f.sequence, None, "never stored");
    assert_eq!(f.payload["agentId"], VIEW_AGENT);

    // Control: the owner drives, an input reaches the VM (no answer).
    let r = gcmd(&g.r, &owner(A), "browser.control.start", reference.clone(), "c-s").await;
    assert_eq!(r.kind, "browser.control");
    assert_eq!(r.payload["active"], true);
    assert!(m.human_driving());
    let mut input = gcmd_stream(
        &g.r,
        &owner(A),
        "browser.control.input",
        json!({"roomId": gid, "agentId": VIEW_AGENT, "kind": "tap", "x": 0.5, "y": 0.5}),
        "c-in",
    );
    assert!(input.recv().await.is_none());
    for _ in 0..100 {
        if !vm.inputs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(vm.inputs.lock().unwrap().len(), 1);
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.control.input",
        json!({"roomId": gid, "agentId": VIEW_AGENT, "kind": "tap", "x": 1.5, "y": 0.5}),
        "c-bad",
    )
    .await;
    assert_eq!(code(&r), "proto.invalid");

    // The emergency lock: every command refused.
    g.r.fake
        .emergency
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let r = gcmd(&g.r, &owner(A), "browser.view.open", reference.clone(), "c-l1").await;
    assert_eq!(code(&r), "emergency.locked");
    let r = gcmd(
        &g.r,
        &owner(A),
        "browser.control.input",
        json!({"roomId": gid, "agentId": VIEW_AGENT, "kind": "key", "key": "Enter"}),
        "c-l2",
    )
    .await;
    assert_eq!(code(&r), "emergency.locked");
    assert_eq!(vm.inputs.lock().unwrap().len(), 1);
}
