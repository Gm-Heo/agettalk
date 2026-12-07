//! `exec.profile.list` (PROTOCOL §11.3): the execution profiles as a phone sees them.

use super::*;

/// The answer of one `exec.profile.list`, parsed like the service does.
fn list(
    live: &Arc<Live>,
    rec: &DeviceRecord,
    payload: Value,
    room: Option<&str>,
) -> Option<ServerEvent> {
    let mut env = json!({"protocolVersion": 1, "eventId": "e-1", "type": "exec.profile.list",
        "clientRequestId": "c-list", "payload": payload});
    if let Some(room) = room {
        env["roomId"] = json!(room);
    }
    let raw = serde_json::to_vec(&env).unwrap();
    let p = parse_client_frame(&raw).unwrap();
    assert_eq!(p.command, bridge_protocol::ClientCommand::ExecProfileList);
    live.ai_exec_profile_list(rec, &raw, p.room_id.as_deref(), "c-list")
}

/// A rig with three more profiles besides the usual one: one that needs the PC again, one
/// disabled and one with a resume argument list and folders under the user's home.
async fn rig_with_profiles() -> (Rig, String, String, String) {
    let mut registry = ExecProfileRegistry::new();
    let usual = registry.create(spec(ExecClass::Cli), |_| false).unwrap();
    let mut home = spec(ExecClass::Shell);
    home.name = "Home shell".into();
    home.requested_path = r"C:\Users\alice\bin\tool.exe".into();
    home.canonical_path = r"\\?\C:\Users\alice\bin\tool.exe".into();
    home.cwd_choices = vec![
        r"\\?\C:\Users\alice".into(),
        r"\\?\C:\Users\alice\secret-project".into(),
        r"\\?\D:\w".into(),
    ];
    home.resume_args = Some(vec!["--resume-token-xyz".into()]);
    let home_id = registry.create(home, |_| false).unwrap();
    let stale = registry.create(spec(ExecClass::Cli), |_| false).unwrap();
    let gone = registry.create(spec(ExecClass::Cli), |_| false).unwrap();
    registry.disable(&gone).unwrap();
    let records: ExecProfiles = registry
        .iter()
        .map(|p| (p.id().to_owned(), record_of(p)))
        .collect();
    let mut st = RoomsState::load(
        Default::default(),
        &[],
        "00000000-0000-4000-8000-000000000001",
    );
    st.exec = ExecBook::load(records, &|_| false);
    let rooms = Arc::new(Rooms::new(st));
    rooms.exec_mark(&stale, &[ReapprovalReason::FileHashMismatch]);
    let fake = Arc::new(Fake::default());
    let live = Live::start(
        rooms.clone(),
        Arc::new(FakeBackend {
            fake: fake.clone(),
            rooms,
        }),
        Arc::new(NoKeys),
    );
    let launch = Arc::new(Launch::default());
    let clock = Arc::new(ManualClock::new(1_000_000));
    let log = MemLog::new();
    assert!(
        live.enable_ai(
            Arc::new(FakeLauncher(launch.clone())),
            clock.clone(),
            Arc::new(|_: &str| None),
            Arc::new(log.clone()),
        )
        .await
    );
    let r = Rig {
        live,
        log,
        fake,
        launch,
        clock,
        profile: usual,
    };
    (r, home_id, stale, gone)
}

/// `room.create` is needed (`room.read`/`room.write`/`room.approve` alone are refused); the
/// answer has the approved and the reapproval-needing profiles, not the disabled one; folders
/// are indexes only; nothing of a path or an argument is in it.
#[tokio::test]
async fn exec_profile_list_needs_room_create_and_shows_no_path() {
    let (r, home, stale, gone) = rig_with_profiles().await;
    for perms in [
        &[perm::ROOM_READ][..],
        &[perm::ROOM_READ, perm::ROOM_WRITE, perm::ROOM_APPROVE][..],
        &[][..],
    ] {
        let ev = list(&r.live, &device(B, perms), json!({}), None).unwrap();
        assert_eq!(code(&ev), "perm.denied", "{perms:?}");
    }

    let ev = list(&r.live, &owner(A), json!({}), None).unwrap();
    assert_eq!(ev.kind, "exec.profile.list.result");
    assert_eq!(ev.client_request_id.as_deref(), Some("c-list"));
    assert_eq!(ev.room_id, None);
    assert_eq!(ev.sequence, None, "an answer, never stored");
    let p = &ev.payload;
    assert_eq!(p["v"], 1);
    assert_eq!(p["truncated"], false);
    let items = p["items"].as_array().unwrap();
    let ids: Vec<&str> = items
        .iter()
        .map(|i| i["profileId"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 3, "{ids:?}");
    for id in [r.profile.as_str(), home.as_str(), stale.as_str()] {
        assert!(ids.contains(&id), "{id}");
    }
    assert!(
        !ids.contains(&gone.as_str()),
        "a disabled profile is hidden"
    );
    let find = |id: &str| items.iter().find(|i| i["profileId"] == id).unwrap();
    let h = find(&home);
    assert_eq!(h["name"], "Home shell");
    assert_eq!(h["shell"], true);
    assert_eq!(h["resume"], true);
    assert_eq!(h["state"], "approved");
    assert_eq!(h["cwdSlots"], json!([{"index":0},{"index":1},{"index":2}]));
    assert_eq!(find(&stale)["state"], "needs_reapproval");
    assert_eq!(find(&r.profile)["resume"], false);
    // `owner` has no `room.approve`: no digest.
    let text = p.to_string();
    for bad in [
        "profileDigest",
        "alice",
        "Users",
        "secret-project",
        "tool.exe",
        "--resume-token-xyz",
        "--x",
        "\\\\",
    ] {
        assert!(!text.contains(bad), "leaked {bad}");
    }
}

/// The digest goes to a device that may answer approvals, for approved profiles only, and it
/// is the one an `ai.approve` challenge carries.
#[tokio::test]
async fn exec_profile_list_gives_the_digest_to_an_approving_device_only() {
    let (r, home, stale, _) = rig_with_profiles().await;
    let approver = device(
        A,
        &[
            perm::ROOM_READ,
            perm::ROOM_WRITE,
            perm::ROOM_CREATE,
            perm::ROOM_APPROVE,
        ],
    );
    let ev = list(&r.live, &approver, json!({}), None).unwrap();
    let items = ev.payload["items"].as_array().unwrap();
    let digest = |id: &str| {
        items
            .iter()
            .find(|i| i["profileId"] == id)
            .unwrap()
            .get("profileDigest")
            .cloned()
    };
    let current = r
        .live
        .rooms
        .lock()
        .unwrap()
        .exec
        .registry()
        .current_digest(&home)
        .unwrap();
    assert_eq!(
        digest(&home),
        Some(json!(bridge_rooms::challenge::text_digest_hex(&current)))
    );
    assert_eq!(digest(&stale), None, "needs the PC: no digest");
}

/// Strict: no field, no room, no repeated key; and with AI rooms off there is no answer (the
/// service says `proto.not_implemented`).
#[tokio::test]
async fn exec_profile_list_is_strict_and_needs_ai_rooms() {
    let r = rig().await;
    let ev = list(&r.live, &owner(A), json!({}), Some("room-1")).unwrap();
    assert_eq!(code(&ev), "proto.invalid", "no room may be named");
    let raw = br#"{"protocolVersion":1,"eventId":"e-1","type":"exec.profile.list","clientRequestId":"c","clientRequestId":"c","payload":{}}"#;
    let ev = r
        .live
        .ai_exec_profile_list(&owner(A), raw, None, "c")
        .unwrap();
    assert_eq!(code(&ev), "proto.invalid", "a repeated key");

    let off = Live::start(
        Arc::new(Rooms::new(RoomsState::load(
            Default::default(),
            &[],
            "00000000-0000-4000-8000-000000000001",
        ))),
        Arc::new(FakeBackend {
            fake: Arc::new(Fake::default()),
            rooms: Arc::new(Rooms::new(RoomsState::load(
                Default::default(),
                &[],
                "00000000-0000-4000-8000-000000000001",
            ))),
        }),
        Arc::new(NoKeys),
    );
    assert!(list(&off, &owner(A), json!({}), None).is_none());
    assert!(!off.capabilities().contains(&"ai.v1"));
}
