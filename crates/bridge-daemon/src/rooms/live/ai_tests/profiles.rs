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

/// The order of the checks, fixed as it is: the frame rate limit first, then the form (a named
/// room, a repeated key), then the permission. A device without `room.create` that repeats a
/// key gets `proto.invalid`, not `perm.denied`.
#[tokio::test]
async fn exec_profile_list_checks_the_form_before_the_permission() {
    let (r, ..) = rig_with_profiles().await;
    let raw = br#"{"protocolVersion":1,"eventId":"e-1","type":"exec.profile.list","clientRequestId":"c","clientRequestId":"c","payload":{}}"#;
    let nobody = device(B, &[perm::ROOM_READ]);
    let ev = r
        .live
        .ai_exec_profile_list(&nobody, raw, None, "c")
        .unwrap();
    assert_eq!(code(&ev), "proto.invalid", "the form first");
    let ev = list(&r.live, &nobody, json!({}), Some("room-1")).unwrap();
    assert_eq!(
        code(&ev),
        "proto.invalid",
        "a named room, also without the permission"
    );
    let ev = list(&r.live, &nobody, json!({}), None).unwrap();
    assert_eq!(code(&ev), "perm.denied");
}

/// `exec.profile.list` counts against the device's frame limit (100 in 10 s), refused ones
/// too, and over it the answer is `rate.limited` before any other check; another device has
/// its own window.
#[tokio::test]
async fn exec_profile_list_is_rate_limited_per_device() {
    let (r, ..) = rig_with_profiles().await;
    let limited = bridge_rooms::RoomError::RateLimited.code();
    let nobody = device(B, &[perm::ROOM_READ]);
    let mut answered = 0;
    loop {
        let ev = list(&r.live, &nobody, json!({}), None).unwrap();
        if code(&ev) == limited {
            break;
        }
        assert_eq!(code(&ev), "perm.denied");
        answered += 1;
        assert!(answered <= 100, "never limited");
    }
    assert_eq!(answered, 100);
    // Over the limit: before the form check too.
    let ev = list(&r.live, &nobody, json!({}), Some("room-1")).unwrap();
    assert_eq!(code(&ev), limited);
    let ev = list(&r.live, &owner(A), json!({}), None).unwrap();
    assert_eq!(ev.kind, "exec.profile.list.result");
}

/// M1 at the bridge (`run_exec` under `Rooms::changes`): a label change and an update that
/// swaps the two folders, both planned on the same profile and then run at the same time. In
/// either order no label ends up on the other folder: the labels go first (and then move with
/// their folders), or the update goes first and the labels, planned for the old order, are
/// refused (`NotFound`). Labels sent later with the old digest are refused before admission.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn folder_labels_and_an_update_of_the_folders_never_mix_them_up() {
    use crate::rooms::ChangeError;
    use crate::rooms::exec::{ExecConfirm, ExecDone, ExecInput, ExecOutcome, ExecRequest};
    use crate::{Bridge, BridgeConfig};
    use bridge_rooms::exec_profile::PtySize;
    use bridge_storage::test_support::TestRoot;

    let root = TestRoot::new();
    for d in ["bin", "a", "b"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let fixture = std::env::current_exe()
        .unwrap()
        .ancestors()
        .skip(1)
        .map(|d| d.join("agettalk-pty-fixture.exe"))
        .find(|f| f.is_file())
        .expect("build the fixture first: cargo build -p bridge-pty --bin agettalk-pty-fixture");
    let exe = root.join("bin").join("agettalk-pty-fixture.exe");
    std::fs::copy(fixture, &exe).unwrap();
    let config = BridgeConfig {
        data_dir: Some(root.data()),
        record_root: Some(root.record_root()),
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        ..BridgeConfig::default()
    };
    let h = tokio::time::timeout(T * 6, Bridge::start(config))
        .await
        .unwrap()
        .unwrap();
    let folder = |d: &str| root.join(d).to_string_lossy().into_owned();
    let input = |cwd: Vec<String>| ExecInput {
        name: "Fixture".into(),
        path: exe.to_string_lossy().into_owned(),
        shell: false,
        entry_files: vec![],
        args: vec![],
        resume_args: None,
        cwd_choices: cwd,
        env_set: vec![],
        env_pass: vec![],
        approval: Default::default(),
        readiness: bridge_rooms::exec_profile::Readiness::UserConfirm,
        pty_default: PtySize::default(),
    };
    let change = h
        .exec_measure(ExecRequest::Create {
            input: input(vec![folder("a"), folder("b")]),
            confirm: None,
        })
        .await
        .unwrap();
    let Ok(ExecDone::Changed {
        outcome: ExecOutcome::Created(id),
        ..
    }) = h.exec_change(change).await
    else {
        panic!("not created")
    };
    let live = h.state().live.get().unwrap().clone();
    let profile = || {
        let g = live.rooms.lock().unwrap();
        let p = g.exec.registry().get(&id).unwrap();
        (
            p.spec().cwd_choices.clone(),
            p.cwd_labels().to_vec(),
            p.digest(),
        )
    };
    let (folders, _, read) = profile();

    // The swap needs the owner's word: get the review, then the confirmed change.
    let swap = |confirm| ExecRequest::Update {
        id: id.clone(),
        input: input(vec![folder("b"), folder("a")]),
        confirm,
    };
    let first = h.exec_measure(swap(None)).await.unwrap();
    let Ok(ExecDone::Review(r)) = h.exec_change(first).await else {
        panic!("a swap is reviewed")
    };
    let update = h
        .exec_measure(swap(Some(ExecConfirm {
            word: r.word.into(),
            review: r.review,
        })))
        .await
        .unwrap();
    // "A" for folder a, "B" for folder b, as the owner read the list.
    let labels = h
        .exec_measure(ExecRequest::CwdLabels {
            id: id.clone(),
            labels: vec!["A".into(), "B".into()],
            expected_digest: read,
        })
        .await
        .unwrap();
    // Both are planned (and admitted) now, before either runs.
    let (u, l) = tokio::join!(h.exec_change(update), h.exec_change(labels));
    assert!(
        matches!(
            u,
            Ok(ExecDone::Changed {
                outcome: ExecOutcome::Updated(_),
                ..
            })
        ),
        "{u:?}"
    );
    let (now, shown, _) = profile();
    assert_eq!(now, vec![folders[1].clone(), folders[0].clone()]);
    match l {
        Ok(ExecDone::Changed {
            outcome: ExecOutcome::CwdLabelsSet(_),
            ..
        }) => assert_eq!(shown, vec!["B".to_owned(), "A".to_owned()], "moved along"),
        Err(ChangeError::NotFound) => assert!(shown.is_empty(), "{shown:?}"),
        other => panic!("{other:?}"),
    }

    // Later, with the digest read before the update: refused at once, nothing changes.
    let stale = h
        .exec_measure(ExecRequest::CwdLabels {
            id: id.clone(),
            labels: vec!["X".into()],
            expected_digest: read,
        })
        .await
        .unwrap();
    assert_eq!(
        h.exec_change(stale).await.err(),
        Some(ChangeError::NotFound)
    );
    assert_eq!(profile().1, shown);
    drop(live);
    tokio::time::timeout(T * 6, h.shutdown()).await.unwrap();
}
