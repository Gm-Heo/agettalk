//! 휴대폰 첨부 (phone attachments, design `attachments.md`) over the real `Live`, sequencer
//! and fake lanes, with real staging and room folders on disk (the fake store writes plainly;
//! the link and identity checks are `bridge_os::chat_root`'s own tests): upload, checks, send,
//! the «N 첨부» block, read back, and the SEC-ATT-05/06/07 refusals.

use base64::Engine as _;
use bridge_protocol::attach::sha256_text;
use bridge_storage::test_support::TestRoot;

use super::*;
use crate::rooms::talk::image::tests::TINY_PNG;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn digest(b: &[u8]) -> String {
    sha256_text(&bridge_security::rng::sha256(b))
}

/// Staging and a room folder on disk for `g`.
fn disk(g: &G, root: &TestRoot) -> (std::path::PathBuf, std::path::PathBuf) {
    let staging = root.join("staging");
    let room = root.join("room");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&room).unwrap();
    g.r.ai().set_attach_staging_for_test(Some(staging.clone()));
    *g.talk.attach_room.lock().unwrap() = Some(room.clone());
    (staging, room)
}

fn begin_p(gid: &str, cu: &str, kind: &str, name: &str, bytes: &[u8]) -> Value {
    json!({"roomId": gid, "clientUploadId": cu, "kind": kind, "name": name,
        "bytes": bytes.len(), "sha256": digest(bytes)})
}

/// `attach.begin` that must be taken: its `uploadId`.
async fn begin(g: &G, gid: &str, cu: &str, kind: &str, name: &str, bytes: &[u8]) -> String {
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(gid, cu, kind, name, bytes), cu).await;
    assert_eq!(ev.kind, "attach.ready", "{:?}", ev.payload);
    assert_eq!(ev.payload["partBytes"], 131_072);
    assert_eq!(ev.payload["received"], 0);
    ev.payload["uploadId"].as_str().unwrap().to_owned()
}

/// `attach.part`: `Ok(())` when handed on (the answer comes on `rx`), else the error.
fn part(g: &G, gid: &str, id: &str, offset: usize, data: &[u8], crid: &str) -> Result<(), String> {
    let env = json!({"protocolVersion": 1, "eventId": "e-1", "type": "attach.part",
        "clientRequestId": crid,
        "payload": {"roomId": gid, "uploadId": id, "offset": offset, "data": b64(data)}});
    let raw = serde_json::to_vec(&env).unwrap();
    let p = parse_client_frame(&raw).unwrap();
    let bridge_protocol::ClientCommand::Group(frame) = p.command else {
        panic!("not a group command");
    };
    match g
        .r
        .live
        .ai_group_command(&owner(A), &raw, frame, None, crid)
        .expect("wired")
    {
        Ok(mut s) => match s.events.try_recv() {
            Ok(ev) if ev.kind == "attach.ack" => Ok(()),
            Ok(ev) => Err(code(&ev)),
            Err(_) => Ok(()),
        },
        Err(ev) => Err(code(&ev)),
    }
}

/// The whole file in one part; its `attach.done`.
async fn upload(
    g: &G,
    rx: &mut mpsc::Receiver<ServerEvent>,
    gid: &str,
    cu: &str,
    kind: &str,
    name: &str,
    bytes: &[u8],
) -> (String, ServerEvent) {
    let id = begin(g, gid, cu, kind, name, bytes).await;
    part(g, gid, &id, 0, bytes, &format!("{cu}-p0")).unwrap();
    let i2 = id.clone();
    let ack = next(rx, move |e| e.kind == "attach.ack" && e.payload["uploadId"] == i2.as_str()).await;
    assert_eq!(ack.payload["received"].as_u64(), Some(bytes.len() as u64));
    let i2 = id.clone();
    let done = next(rx, move |e| {
        (e.kind == "attach.done" || e.kind == "attach.failed") && e.payload["uploadId"] == i2.as_str()
    })
    .await;
    (id, done)
}

/// `message.send{attachments}` as the service routes it: the answer.
async fn asend(g: &G, rec: &DeviceRecord, room: &str, p: Value, crid: &str) -> ServerEvent {
    let mut p = p;
    p["roomId"] = json!(room);
    let env = json!({"protocolVersion": 1, "eventId": "e-1", "type": "message.send",
        "clientRequestId": crid, "payload": p});
    let raw = serde_json::to_vec(&env).unwrap();
    let parsed = parse_client_frame(&raw).unwrap();
    let bridge_protocol::ClientCommand::MessageSend(m) = parsed.command else {
        panic!("not message.send");
    };
    match g
        .r
        .live
        .ai_attach_send(rec, &raw, m, parsed.room_id.as_deref(), crid)
        .expect("AI rooms are on")
    {
        Ok(mut s) => tokio::time::timeout(T, s.events.recv())
            .await
            .expect("in time")
            .expect("an answer"),
        Err(ev) => *ev,
    }
}

fn files_in(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_end_to_end_places_and_posts() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (_l1, t1) = start(&g, &mut rx, &gid, &g.a1).await;

    let (id, done) = upload(&g, &mut rx, &gid, "cu-1", "image", "IMG 1.png", TINY_PNG).await;
    assert_eq!(done.kind, "attach.done", "{:?}", done.payload);
    assert_eq!(done.payload["mime"], "image/png");
    assert_eq!((done.payload["width"].as_u64(), done.payload["height"].as_u64()), (Some(1), Some(1)));
    assert_eq!(files_in(&staging), [id.clone()]);
    // A part sent again: acknowledged, not written; one past the end: refused.
    assert_eq!(part(&g, &gid, &id, 0, TINY_PNG, "cu-1-again"), Ok(()));
    assert_eq!(
        part(&g, &gid, &id, 5, TINY_PNG, "cu-1-past"),
        Err("attach.offset".to_owned())
    );
    // A resume of the same upload: where it is, and its `attach.done` again.
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-1", "image", "IMG 1.png", TINY_PNG), "cu-1-r").await;
    assert_eq!(ev.kind, "attach.ready");
    assert_eq!(ev.payload["uploadId"], id.as_str());
    assert_eq!(ev.payload["received"].as_u64(), Some(TINY_PNG.len() as u64));

    let ev = asend(&g, &owner(A), &gid, json!({"text": "@claude 이 사진 봐 줘", "attachments": [id]}), "c-s1").await;
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    let a = &user.payload["attachments"][0];
    assert_eq!(a["id"], id.as_str());
    assert_eq!(a["kind"], "image");
    assert_eq!(a["name"], "IMG 1.png");
    assert_eq!(a["thumb"], false);
    let path = a["path"].as_str().unwrap().to_owned();
    let name = path.strip_prefix("uploads/").expect("in uploads/");
    assert!(name.ends_with("-IMG_1.png") && name.len() == "20261214-093012-IMG_1.png".len(), "{name}");
    assert_eq!(std::fs::read(room.join(&path)).unwrap(), TINY_PNG);
    // Staging went with the send.
    until(|| files_in(&staging).is_empty()).await;
    // The lane got the framed message with the block, never a raw text.
    let all = || -> String {
        let b: Vec<u8> = t1.written().concat();
        String::from_utf8_lossy(&b).into_owned()
    };
    until(|| all().contains("«") && all().contains(&path)).await;
    let text = all();
    assert!(text.contains("첨부 · 사용자가 이 메시지에 붙인 파일"), "{text}");
    assert!(text.contains(&format!("{path} · 이미지 PNG")), "{text}");
    assert!(!text.contains(&format!("@{path}")));
    assert!(g.r.log.state.lock().unwrap().attachments.contains_key(&id));

    // Read back: no thumbnail was sent; the original by its indexed path.
    let ev = gcmd(&g.r, &owner(A), "attach.thumb", json!({"roomId": gid, "attachmentId": id}), "c-t").await;
    assert_eq!(code(&ev), "attach.unknown");
    let ev = gcmd(&g.r, &owner(A), "attach.get", json!({"roomId": gid, "attachmentId": id, "part": 0}), "c-g1").await;
    assert_eq!(ev.kind, "attach.get.result", "{:?}", ev.payload);
    assert_eq!((ev.payload["part"].as_u64(), ev.payload["parts"].as_u64()), (Some(0), Some(1)));
    let data = base64::engine::general_purpose::STANDARD
        .decode(ev.payload["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(data, TINY_PNG);
    // SEC-ATT-08: the file changed on the PC: refused.
    std::fs::write(room.join(&path), b"changed by an agent").unwrap();
    let ev = gcmd(&g.r, &owner(A), "attach.get", json!({"roomId": gid, "attachmentId": id, "part": 0}), "c-g2").await;
    assert_eq!(code(&ev), "attach.changed");

    // A retry refers to the same file (placed: never written again); a placed one can't be
    // cancelled.
    let ev = asend(&g, &owner(A), &gid, json!({"text": "again", "attachments": [id]}), "c-s2").await;
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    assert_eq!(files_in(&room.join("uploads")).len(), 1);
    let ev = gcmd(&g.r, &owner(A), "attach.cancel", json!({"roomId": gid, "uploadId": id}), "c-x").await;
    assert_eq!(code(&ev), "attach.unknown");
}

/// SEC-ATT-05: a digest that does not match discards the upload; offsets must follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_att_05_hash_mismatch_discards_and_offset_must_follow() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;

    let mut p = begin_p(&gid, "cu-h", "text", "a.md", b"hello");
    p["sha256"] = json!(digest(b"other"));
    let ev = gcmd(&g.r, &owner(A), "attach.begin", p, "cu-h").await;
    let id = ev.payload["uploadId"].as_str().unwrap().to_owned();
    // Not at 0: refused with where it is.
    assert_eq!(part(&g, &gid, &id, 2, b"llo", "p-x"), Err("attach.offset".to_owned()));
    part(&g, &gid, &id, 0, b"hello", "p-0").unwrap();
    let i2 = id.clone();
    let failed = next(&mut rx, move |e| e.kind == "attach.failed" && e.payload["uploadId"] == i2.as_str()).await;
    assert_eq!(failed.payload["code"], "attach.hash");
    until(|| files_in(&staging).is_empty()).await;
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
    // The type by the bytes: an executable named as text.
    let (_, done) = upload(&g, &mut rx, &gid, "cu-mz", "text", "a.txt", b"MZ\x90\0\x03\0").await;
    assert_eq!(done.kind, "attach.failed");
    assert_eq!(done.payload["code"], "attach.type");
    // Over the declared size.
    let id = begin(&g, &gid, "cu-big", "text", "b.txt", b"abc").await;
    assert_eq!(part(&g, &gid, &id, 0, b"abcd", "p-big"), Err("attach.too_large".to_owned()));
    // Declared over the kind's limit (owner decision: video 50 MB).
    let mut p = begin_p(&gid, "cu-v", "video", "v.mp4", b"x");
    p["bytes"] = json!(50_000_001u64);
    let ev = gcmd(&g.r, &owner(A), "attach.begin", p, "cu-v").await;
    assert_eq!(code(&ev), "attach.too_large");
}

/// SEC-ATT-05: parts never spend the room frame budget (100 per 10 s): a message still goes
/// after more parts than that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_att_05_parts_do_not_spend_room_frames() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let body = vec![b'a'; 120];
    let id = begin(&g, &gid, "cu-n", "text", "n.txt", &body).await;
    for i in 0..120 {
        part(&g, &gid, &id, i, &body[i..=i], &format!("p-{i}")).unwrap();
        let (i2, want) = (id.clone(), i as u64 + 1);
        next(&mut rx, move |e| {
            e.kind == "attach.ack" && e.payload["uploadId"] == i2.as_str() && e.payload["received"] == want
        })
        .await;
    }
    let ev = send(&g.r, &gid, "still here", "c-after");
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
}

/// SEC-ATT-06: rights, the owner's switch, a room's own uploads, the locks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_att_06_permissions_switch_and_locks() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;

    // A device without `room.write`; a lane's id.
    let ev = gcmd(&g.r, &device(A, &[perm::ROOM_READ]), "attach.begin", begin_p(&gid, "cu-r", "text", "a.md", b"x"), "c-r").await;
    assert_eq!(code(&ev), RoomError::PermDenied.code());
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&lane, "cu-l", "text", "a.md", b"x"), "c-l").await;
    assert_eq!(code(&ev), RoomError::PermDenied.code());
    let ev = asend(&g, &owner(A), &lane, json!({"text": "x", "attachments": ["att-x"]}), "c-ls").await;
    assert_eq!(code(&ev), "attach.denied");

    // An upload of another room is unknown here.
    let other = room_named(&g, "other").await;
    let (id, done) = upload(&g, &mut rx, &other, "cu-o", "text", "o.md", b"# o").await;
    assert_eq!(done.kind, "attach.done");
    let ev = asend(&g, &owner(A), &gid, json!({"text": "x", "attachments": [id]}), "c-o").await;
    assert_eq!(code(&ev), "attach.unknown");

    // SEC-ATT-07: never with a secret or a CLI command.
    let ev = asend(&g, &owner(A), &other, json!({"text": "pw", "secret": true, "attachments": [id]}), "c-sec").await;
    assert_eq!(code(&ev), "attach.with_secret");
    let ev = asend(&g, &owner(A), &other, json!({"text": "/help", "attachments": [id]}), "c-cmd").await;
    assert_eq!(code(&ev), "attach.with_command");

    // The owner's switch off: uploads and sends refused, what was not sent deleted.
    g.r.live.ai_set_phone_attach(false);
    assert!(files_in(&staging).is_empty());
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-off", "text", "a.md", b"x"), "c-off").await;
    assert_eq!(code(&ev), "attach.disabled");
    let ev = asend(&g, &owner(A), &other, json!({"text": "x", "attachments": [id]}), "c-off2").await;
    assert_eq!(code(&ev), "attach.disabled");
    // Reads still answer (nothing indexed here: unknown, not disabled).
    let ev = gcmd(&g.r, &owner(A), "attach.thumb", json!({"roomId": gid, "attachmentId": "att-none"}), "c-th").await;
    assert_eq!(code(&ev), "attach.unknown");
    g.r.live.ai_set_phone_attach(true);

    // The emergency lock: everything refused, uploads not sent deleted.
    let (_id2, done) = upload(&g, &mut rx, &gid, "cu-e", "text", "e.md", b"# e").await;
    assert_eq!(done.kind, "attach.done");
    assert_eq!(files_in(&staging).len(), 1);
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-e2", "text", "a.md", b"x"), "c-e").await;
    assert_eq!(code(&ev), "emergency.locked");
    let ev = gcmd(&g.r, &owner(A), "attach.thumb", json!({"roomId": gid, "attachmentId": "att-none"}), "c-e3").await;
    assert_eq!(code(&ev), "emergency.locked");
    until(|| files_in(&staging).is_empty()).await;
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
}

/// A message refused after its files were written (a route error) removes them and keeps the
/// upload for a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_message_removes_what_it_wrote() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (id, done) = upload(&g, &mut rx, &gid, "cu-1", "text", "m.md", b"# m").await;
    assert_eq!(done.kind, "attach.done");
    let ev = asend(&g, &owner(A), &gid, json!({"text": "@nobody hi", "attachments": [id]}), "c-1").await;
    assert_eq!(ev.kind, "message.route_error", "{:?}", ev.payload);
    assert!(files_in(&room.join("uploads")).is_empty());
    assert_eq!(files_in(&staging), [id.clone()]);
    assert!(!g.r.log.state.lock().unwrap().attachments.contains_key(&id));
    // A write that fails: nothing stays, the upload can go again.
    *g.talk.place_fails.lock().unwrap() = Some("attach.quota");
    let ev = asend(&g, &owner(A), &gid, json!({"text": "hi", "attachments": [id]}), "c-2").await;
    assert_eq!(code(&ev), "attach.quota");
    let ev = asend(&g, &owner(A), &gid, json!({"text": "", "attachments": [id]}), "c-3").await;
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    assert_eq!(files_in(&room.join("uploads")).len(), 1);
}

/// SEC-ATT-05: a phone past its window (4 parts not yet written) gets `attach.busy`, never a
/// wait on the read loop; the part refused is not taken, and the upload goes on from there once
/// the writer moves. The writer is held (a slow disk) so the window really fills: at most one
/// part is in the writer's hands, four in the queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_att_05_window_overflow_busy() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let gate = g.r.ai().hold_attach_writes_for_test();
    let body = vec![b'w'; 8];
    let id = begin(&g, &gid, "cu-w", "text", "w.txt", &body).await;
    let mut taken = 0;
    let busy = loop {
        match part(&g, &gid, &id, taken, &body[taken..=taken], &format!("w-{taken}")) {
            Ok(()) => taken += 1,
            Err(e) => break e,
        }
        assert!(taken < 8, "the window never filled");
    };
    assert_eq!(busy, "attach.busy");
    assert!((4..=5).contains(&taken), "{taken}");
    // The writer moves: everything taken is written, then the rest follows.
    gate.add_permits(64);
    let (i2, want) = (id.clone(), taken as u64);
    next(&mut rx, move |e| {
        e.kind == "attach.ack" && e.payload["uploadId"] == i2.as_str() && e.payload["received"] == want
    })
    .await;
    for i in taken..8 {
        part(&g, &gid, &id, i, &body[i..=i], &format!("w2-{i}")).unwrap();
    }
    let i2 = id.clone();
    let done = next(&mut rx, move |e| {
        (e.kind == "attach.done" || e.kind == "attach.failed") && e.payload["uploadId"] == i2.as_str()
    })
    .await;
    assert_eq!(done.kind, "attach.done", "{:?}", done.payload);
}

/// Every event of a group command's answer, in order (the stream closes after the last).
async fn gcmd_all(g: &G, kind: &str, payload: Value, crid: &str) -> Vec<ServerEvent> {
    let env = json!({"protocolVersion": 1, "eventId": "e-1", "type": kind,
        "clientRequestId": crid, "payload": payload});
    let raw = serde_json::to_vec(&env).unwrap();
    let p = parse_client_frame(&raw).unwrap();
    let bridge_protocol::ClientCommand::Group(frame) = p.command else {
        panic!("not a group command: {kind}");
    };
    let mut events = match g
        .r
        .live
        .ai_group_command(&owner(A), &raw, frame, p.room_id.as_deref(), crid)
        .expect("wired")
    {
        Ok(s) => s.events,
        Err(ev) => return vec![*ev],
    };
    let mut out = Vec::new();
    while let Some(e) = tokio::time::timeout(T, events.recv()).await.expect("in time") {
        out.push(e);
    }
    out
}

/// Fix 5: a part past the declared size ends the upload at once: its slot, its staging file
/// and its reservation go, so the next upload of the device starts (one at a time per device).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_att_05_an_overshooting_part_frees_the_upload() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let id = begin(&g, &gid, "cu-big", "text", "b.txt", b"abcdef").await;
    part(&g, &gid, &id, 0, b"abc", "p-0").unwrap();
    assert_eq!(part(&g, &gid, &id, 3, b"defg", "p-1"), Err("attach.too_large".to_owned()));
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
    until(|| files_in(&staging).is_empty()).await;
    // Gone: a later part is unknown; a new upload of the device is taken.
    assert_eq!(part(&g, &gid, &id, 3, b"def", "p-2"), Err("attach.unknown".to_owned()));
    let (_, done) = upload(&g, &mut rx, &gid, "cu-next", "text", "n.md", b"# n").await;
    assert_eq!(done.kind, "attach.done", "{:?}", done.payload);
}

/// Fix 1: placed uploads never lock a phone out: 10 messages of 7 photos one after another all
/// go (the oldest placed ones are forgotten at the cap of 64).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_messages_of_seven_photos_keep_working() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    for m in 0..10 {
        g.r.ai().reset_attach_budgets_for_test();
        let mut ids = Vec::new();
        for k in 0..7 {
            let cu = format!("cu-{m}-{k}");
            let (id, done) =
                upload(&g, &mut rx, &gid, &cu, "image", &format!("p{m}{k}.png"), TINY_PNG).await;
            assert_eq!(done.kind, "attach.done", "{m}/{k}: {:?}", done.payload);
            ids.push(id);
        }
        let ev = asend(&g, &owner(A), &gid, json!({"text": "", "attachments": ids}), &format!("c-{m}")).await;
        assert_eq!(ev.kind, "message.accepted", "{m}: {:?}", ev.payload);
        assert!(g.r.ai().attach_uploads_for_test() <= 64);
    }
    assert_eq!(files_in(&room.join("uploads")).len(), 70);
    until(|| files_in(&staging).is_empty()).await;
}

/// The cap of 64 uploads not sent per device: the 65th is `attach.busy`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixty_four_unsent_uploads_are_the_cap() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    for i in 0..64 {
        if i % 20 == 0 {
            g.r.ai().reset_attach_budgets_for_test();
        }
        let body = format!("# {i}");
        let (_, done) = upload(&g, &mut rx, &gid, &format!("cu-{i}"), "text", "a.md", body.as_bytes()).await;
        assert_eq!(done.kind, "attach.done", "{i}");
    }
    g.r.ai().reset_attach_budgets_for_test();
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-65", "text", "a.md", b"x"), "c-65").await;
    assert_eq!(code(&ev), "attach.busy");
}

/// `attach.*` only in a chat room: a lane's id or an old 1:1 room is `perm.denied`, for every
/// command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_from_a_lane_or_an_old_room_is_denied() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (lane, _t) = start(&g, &mut rx, &gid, &g.a1).await;
    let old = active(&g.r, &mut rx).await;
    for room in [lane.as_str(), old.as_str()] {
        for (kind, p) in [
            ("attach.begin", begin_p(room, "cu-x", "text", "a.md", b"x")),
            ("attach.part", json!({"roomId": room, "uploadId": "att-x", "offset": 0, "data": b64(b"x")})),
            ("attach.cancel", json!({"roomId": room, "uploadId": "att-x"})),
            ("attach.thumb", json!({"roomId": room, "attachmentId": "att-x"})),
            ("attach.get", json!({"roomId": room, "attachmentId": "att-x", "part": 0})),
        ] {
            let ev = gcmd(&g.r, &owner(A), kind, p, "c-d").await;
            assert_eq!(code(&ev), RoomError::PermDenied.code(), "{kind} {room}");
        }
        let ev = asend(&g, &owner(A), room, json!({"text": "x", "attachments": ["att-x"]}), "c-s").await;
        assert_eq!(code(&ev), "attach.denied", "{room}");
    }
}

/// The text of a message with attachments keeps room for the block: over 12 KiB is
/// `proto.too_large` (as a long `message.send`); a locked history refuses the send and the reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_long_text_and_a_locked_history_are_refused() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (id, done) = upload(&g, &mut rx, &gid, "cu-1", "text", "m.md", b"# m").await;
    assert_eq!(done.kind, "attach.done");
    let long = "a".repeat(12 * 1024 + 1);
    let ev = asend(&g, &owner(A), &gid, json!({"text": long, "attachments": [id]}), "c-long").await;
    assert_eq!(code(&ev), "proto.too_large");
    let ok = "a".repeat(12 * 1024);
    let ev = asend(&g, &owner(A), &gid, json!({"text": ok, "attachments": [id]}), "c-ok").await;
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);

    g.r.ai().block_history_for_test(&gid);
    let ev = asend(&g, &owner(A), &gid, json!({"text": "x", "attachments": [id]}), "c-h").await;
    assert_eq!(code(&ev), "history.unavailable");
    let ev = gcmd(&g.r, &owner(A), "attach.thumb", json!({"roomId": gid, "attachmentId": id}), "c-ht").await;
    assert_eq!(code(&ev), "history.unavailable");
    let ev = gcmd(&g.r, &owner(A), "attach.get", json!({"roomId": gid, "attachmentId": id, "part": 0}), "c-hg").await;
    assert_eq!(code(&ev), "history.unavailable");
}

/// Fix 4: too little free space on the staging volume is `attach.disk`, counting what the other
/// uploads still hold; a message over 100 MiB is `attach.too_many`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_disk_and_too_many() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let floor = crate::rooms::talk::attach::MIN_FREE_BYTES;
    g.r.ai().set_attach_disk_free_for_test(Some(floor + 10));
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-d", "text", "a.md", &[b'a'; 100]), "c-d").await;
    assert_eq!(code(&ev), "attach.disk");
    assert!(files_in(&staging).is_empty());
    // Room for one of 100 bytes, not for two: the first one's reservation counts.
    g.r.ai().set_attach_disk_free_for_test(Some(floor + 150));
    let _first = begin(&g, &gid, "cu-1", "text", "a.md", &[b'a'; 100]).await;
    let ev = gcmd(&g.r, &owner(A), "attach.begin", begin_p(&gid, "cu-2", "text", "b.md", &[b'b'; 100]), "c-2").await;
    assert_eq!(code(&ev), "attach.disk");
    g.r.ai().set_attach_disk_free_for_test(None);
    let ev = gcmd(&g.r, &owner(A), "attach.cancel", json!({"roomId": gid, "uploadId": _first}), "c-x").await;
    assert_eq!(ev.kind, "attach.cancelled");
    until(|| files_in(&staging).is_empty()).await;

    let (id, done) = upload(&g, &mut rx, &gid, "cu-m", "text", "m.md", b"# m").await;
    assert_eq!(done.kind, "attach.done");
    g.r.ai().set_attach_bytes_for_test(&id, crate::rooms::talk::attach::MAX_MESSAGE_BYTES + 1);
    let ev = asend(&g, &owner(A), &gid, json!({"text": "x", "attachments": [id]}), "c-m").await;
    assert_eq!(code(&ev), "attach.too_many");
}

/// A resume of a checked upload answers where it is and its `attach.done` again; a cancel of a
/// checked one removes its staging file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_of_a_ready_upload_replays_done() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (id, done) = upload(&g, &mut rx, &gid, "cu-r", "text", "r.md", b"# r").await;
    assert_eq!(done.kind, "attach.done");
    let evs = gcmd_all(&g, "attach.begin", begin_p(&gid, "cu-r", "text", "r.md", b"# r"), "c-r").await;
    let kinds: Vec<&str> = evs.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["attach.ready", "attach.done"]);
    assert_eq!(evs[0].payload["uploadId"], id.as_str());
    assert_eq!(evs[0].payload["received"].as_u64(), Some(3));
    assert_eq!(evs[1].payload["sha256"], done.payload["sha256"]);
    assert_eq!(files_in(&staging), [id.clone()]);
    let ev = gcmd(&g.r, &owner(A), "attach.cancel", json!({"roomId": gid, "uploadId": id}), "c-x").await;
    assert_eq!(ev.kind, "attach.cancelled");
    assert!(files_in(&staging).is_empty());
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
}

/// A cancel while the upload is being checked: no `attach.done`, the staging file goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_while_checking_removes_the_file() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, _room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let gate = g.r.ai().hold_attach_writes_for_test();
    let id = begin(&g, &gid, "cu-c", "text", "c.md", b"# c").await;
    part(&g, &gid, &id, 0, b"# c", "p-0").unwrap();
    // The write goes; the check waits.
    gate.add_permits(1);
    let i2 = id.clone();
    next(&mut rx, move |e| e.kind == "attach.ack" && e.payload["uploadId"] == i2.as_str() && e.payload["received"] == 3).await;
    let ev = gcmd(&g.r, &owner(A), "attach.cancel", json!({"roomId": gid, "uploadId": id}), "c-x").await;
    assert_eq!(ev.kind, "attach.cancelled");
    gate.add_permits(1);
    until(|| files_in(&staging).is_empty()).await;
    let i2 = id.clone();
    none_of(&mut rx, move |e| e.kind == "attach.done" && e.payload["uploadId"] == i2.as_str()).await;
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
}

/// The owner's switch off while a message's files are being written: nothing is sent, what was
/// written to the room folder and indexed goes, and so does staging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_while_sending_leaves_nothing() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let (staging, room) = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (id, done) = upload(&g, &mut rx, &gid, "cu-s", "text", "s.md", b"# s").await;
    assert_eq!(done.kind, "attach.done");
    let (go, hold) = std::sync::mpsc::channel();
    *g.talk.place_hold.lock().unwrap() = Some(hold);
    let me = owner(A);
    let send = asend(&g, &me, &gid, json!({"text": "x", "attachments": [id]}), "c-s");
    let drive = async {
        until(|| g.talk.placing.load(Ordering::SeqCst)).await;
        // Purged meanwhile: a `Sending` upload is left to its send.
        g.r.live.ai_set_phone_attach(false);
        assert_eq!(g.r.ai().attach_uploads_for_test(), 1);
        go.send(()).unwrap();
    };
    let (ev, ()) = tokio::join!(send, drive);
    assert_eq!(code(&ev), "attach.disabled");
    assert!(files_in(&room.join("uploads")).is_empty());
    assert!(!g.r.log.state.lock().unwrap().attachments.contains_key(&id));
    until(|| files_in(&staging).is_empty()).await;
    assert_eq!(g.r.ai().attach_uploads_for_test(), 0);
    none_of(&mut rx, |e| e.kind == "message.user").await;
}

/// A secret message never carries attachments: refused, nothing indexed, so `attach.thumb`,
/// `attach.get` and `get_messages` show none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_message_leaks_no_attachment() {
    let root = TestRoot::new();
    let g = group_rig().await;
    let _ = disk(&g, &root);
    let (_ga, mut rx) = g.r.live.register(A);
    let gid = group(&g).await;
    let (l1, _t1) = start(&g, &mut rx, &gid, &g.a1).await;
    let (id, done) = upload(&g, &mut rx, &gid, "cu-p", "text", "pw.md", b"# pw").await;
    assert_eq!(done.kind, "attach.done");
    let ev = asend(&g, &owner(A), &gid, json!({"text": "@claude pw", "secret": true, "attachments": [id]}), "c-sec").await;
    assert_eq!(code(&ev), "attach.with_secret");
    assert!(!g.r.log.state.lock().unwrap().attachments.contains_key(&id));
    let ev = gcmd(&g.r, &owner(A), "attach.thumb", json!({"roomId": gid, "attachmentId": id}), "c-t").await;
    assert_eq!(code(&ev), "attach.unknown");
    let ev = gcmd(&g.r, &owner(A), "attach.get", json!({"roomId": gid, "attachmentId": id, "part": 0}), "c-g").await;
    assert_eq!(code(&ev), "attach.unknown");
    // A secret message (stored redacted) next to one with an attachment.
    let ev = cmd(&g.r, &owner(A), "message.send", json!({"roomId": gid, "text": "@claude hidden", "secret": true}), None, "c-s2");
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    let generation = u64::from(g.r.ai().rooms.get(&l1).unwrap().generation());
    let caller = super::run_binding(&l1, &g.a1, generation);
    let page = g.r.live.group_messages_for_test(&caller, 0, 50).await.unwrap();
    for m in &page.messages {
        assert!(m.attachments.is_empty(), "{m:?}");
        assert!(!m.text.as_deref().unwrap_or("").contains("pw"), "{m:?}");
    }
}
