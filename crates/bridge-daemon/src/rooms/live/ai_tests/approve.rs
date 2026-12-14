//! S9: answers to the prompts of AI rooms over the real `Live` (design §6.3, AI-D4, PROTOCOL
//! §11.5): the order of the checks, the `ai.approve` signature, a duplicate never written
//! twice, the deny path without a signature, and a restart.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bridge_protocol::ClientCommand;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::challenge::{
    CHALLENGE_TTL, ChallengeBinding, ChallengeKind, sha256, signing_input,
};
use bridge_storage::rooms::{ApprovalKeyRecord, ApprovalKeyState};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};

use super::*;
use crate::rooms::ai::{CONFIRM_WINDOW, DETECT_SETTLE, SNAPSHOT_EVERY};

/// Device permissions of a phone that may answer.
pub(super) fn approver(id: &str) -> DeviceRecord {
    device(
        id,
        &[
            perm::ROOM_READ,
            perm::ROOM_WRITE,
            perm::ROOM_CREATE,
            perm::ROOM_APPROVE,
        ],
    )
}

/// An approved approval key of `device`.
pub(super) fn enroll(r: &Rig, device: &str) -> KeyPair {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let rec = ApprovalKeyRecord {
        device_id: device.into(),
        spki: key.subject_public_key_info(),
        state: ApprovalKeyState::Approved,
        code_nonce: [1; 32],
        enrolled_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    };
    r.live
        .rooms
        .lock()
        .unwrap()
        .records
        .approval_keys
        .insert(rec.row_id(), rec);
    key
}

/// `text` on the screen, seen after the quiet: its `interaction.detected`.
pub(super) async fn prompt(
    r: &Rig,
    rx: &mut mpsc::Receiver<ServerEvent>,
    room: &str,
    text: &[u8],
) -> Value {
    let h = r.ai().rooms.get(room).unwrap();
    r.clock.advance(SNAPSHOT_EVERY);
    r.launch.last().output(text);
    // The actor has the text (its snapshot) before the clock moves.
    let s = String::from_utf8_lossy(text).into_owned();
    let marker = s
        .split("\r\n")
        .filter(|l| !l.trim().is_empty())
        .last()
        .unwrap()
        .trim()
        .to_owned();
    next(rx, |e| {
        e.kind == "screen.snapshot"
            && e.payload["rows"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["text"].as_str().is_some_and(|t| t.contains(&marker)))
            })
    })
    .await;
    r.clock.advance(DETECT_SETTLE);
    h.poke();
    next(rx, |e| e.kind == "interaction.detected").await.payload
}

/// `approval.response`, as the service routes it.
fn respond(r: &Rig, rec: &DeviceRecord, p: Value, crid: &str) -> ServerEvent {
    let env = json!({"protocolVersion": 1, "eventId": "e-1", "type": "approval.response",
        "clientRequestId": crid, "payload": p});
    let raw = serde_json::to_vec(&env).unwrap();
    let parsed = parse_client_frame(&raw).unwrap();
    let ClientCommand::ApprovalResponse(a) = parsed.command else {
        panic!("an approval.response")
    };
    r.live
        .ai_approval_response(rec, &raw, &a, crid)
        .unwrap_or_else(|| error("approval.not_found", Some(crid)))
}

pub(super) fn answer(
    r: &Rig,
    rec: &DeviceRecord,
    det: &Value,
    option: &str,
    crid: &str,
) -> ServerEvent {
    respond(
        r,
        rec,
        json!({"requestId": det["requestId"], "selectedOptionId": option,
            "actionDigest": det["actionDigest"]}),
        crid,
    )
}

/// The phone's signature over an `ai.approve` challenge, field by field (S10 does the same).
pub(super) fn sign(key: &KeyPair, c: &Value) -> String {
    let s = |k: &str| c[k].as_str().unwrap_or("").to_owned();
    let hex32 = |k: &str| -> [u8; 32] {
        let h = s(k);
        let h = h.strip_prefix("sha256:").unwrap();
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    };
    assert_eq!(c["kind"], "ai.approve");
    let binding = ChallengeBinding {
        bridge_id: s("bridgeId"),
        device_id: s("deviceId"),
        request_id: s("requestId"),
        kind: ChallengeKind::AiApprove,
        room_id: s("roomId"),
        session_id: s("sessionId"),
        generation: c["generation"].as_u64().unwrap(),
        target: s("target"),
        profile_id: s("profileId"),
        profile_digest: hex32("profileDigest"),
        cwd: s("cwd"),
        key_id: None,
        key_fingerprint: None,
        host_key: None,
        text_digest: sha256(s("text").as_bytes()),
    };
    assert_eq!(hex32("textDigest"), binding.text_digest);
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(s("nonce"))
        .unwrap()
        .try_into()
        .unwrap();
    let input = signing_input(&binding, &s("challengeId"), &nonce, &s("expiresAt")).unwrap();
    STANDARD.encode(key.sign(&input).unwrap())
}

/// `approval.sign`, as the service routes it.
pub(super) fn sign_cmd(
    r: &Rig,
    rec: &DeviceRecord,
    challenge: &Value,
    sig: &str,
    crid: &str,
) -> ServerEvent {
    let payload = json!({"challengeId": challenge["challengeId"], "signature": sig});
    let raw = serde_json::to_vec(&json!({"type": "approval.sign", "payload": payload})).unwrap();
    let frame = RoomFrame {
        kind: "approval.sign".into(),
        payload,
    };
    r.live
        .handle(rec, &raw, frame, None, crid)
        .expect("an answer")
}

pub(super) fn resolved<'a>(
    id: &'a str,
    state: &'static str,
) -> impl Fn(&ServerEvent) -> bool + 'a {
    move |e| {
        e.kind == "interaction.resolved"
            && e.payload["requestId"] == id
            && e.payload["state"] == state
    }
}

/// The two steps of a yes/no answer (S9 review): its letter is written alone; the CLI echoes
/// it on the question's row (`echo`: a snapshot row that shows it) or not (`None`); then the
/// room clock moves on until the answer's `sent` (again a few times: the actor may take the
/// write result a moment after the test sees it). Every event up to `sent`.
async fn second_step(
    r: &Rig,
    rx: &mut mpsc::Receiver<ServerEvent>,
    room: &str,
    id: &str,
    letter: u8,
    echo: Option<&str>,
) -> Vec<ServerEvent> {
    until(|| r.launch.last().written().last() == Some(&vec![letter])).await;
    if let Some(marker) = echo {
        r.launch.last().output(&[letter]);
        next(rx, |e| {
            e.kind == "screen.snapshot"
                && e.payload["rows"].as_array().is_some_and(|rows| {
                    rows.iter()
                        .any(|r| r["text"].as_str().is_some_and(|t| t.contains(marker)))
                })
        })
        .await;
    }
    let h = r.ai().rooms.get(room).unwrap();
    let sent = resolved(id, "sent");
    let mut seen = Vec::new();
    for _ in 0..40 {
        r.clock.advance(CONFIRM_WINDOW);
        h.poke();
        let end = tokio::time::Instant::now() + Duration::from_millis(50);
        while let Ok(Some(ev)) = tokio::time::timeout_at(end, rx.recv()).await {
            let last = sent(&ev);
            seen.push(ev);
            if last {
                return seen;
            }
        }
    }
    panic!("no `sent` for {id}: {seen:?}");
}

/// S9 / AI-D4: an allow answer is only checked until it is signed: a challenge `ai.approve` with
/// the fields of §11.5, nothing written; signed, it is consumed (`approval.resolved`), recorded
/// `consumed` then `sent`, written once with the server's bytes, and the change of the region
/// is `handled`. A duplicate right after (any option, the same signature) is refused and never
/// written; output that claims an approval changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allow_answer_is_signed_checked_and_written_once() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let key = enroll(&r, A);
    let det = prompt(&r, &mut rx, &room, b"Overwrite a.txt? [y/N] ").await;
    assert_eq!(det["source"], "pty_detected");
    assert_eq!(det["verificationLevel"], "detected");
    assert_eq!(det["kind"], "yes_no");
    assert_eq!(
        det["options"],
        json!([{"id": "yes", "label": "Yes"}, {"id": "no", "label": "No"}])
    );
    assert_eq!(det["signOptions"], json!(["yes"]));
    assert!(det["actionDigest"].as_str().unwrap().starts_with("sha256:"));
    // 2026-12-14: a prompt waits for its owner however long (the field stays, it is required).
    assert_eq!(det["expiresAt"], "9999-12-31T23:59:59Z");
    let id = det["requestId"].as_str().unwrap().to_owned();
    let ch = answer(&r, &approver(A), &det, "yes", "c-1");
    assert_eq!(ch.kind, "approval.challenge", "{:?}", ch.payload);
    let c = ch.payload.clone();
    assert_eq!(c["kind"], "ai.approve");
    assert_eq!(c["requestId"], id);
    assert_eq!(c["roomId"], room);
    assert_eq!(c["target"], "AI");
    assert_eq!(c["profileId"], r.profile);
    assert_eq!(c["cwd"], r"\\?\D:\w");
    assert_eq!(c["text"], det["rawExcerpt"]);
    assert_eq!(c["sessionId"], det["sessionId"]);
    assert!(c.get("keyId").is_none() && c.get("hostKey").is_none());
    assert!(
        r.launch.last().written().is_empty(),
        "nothing before the signature"
    );
    let sig = sign(&key, &c);
    let ok = sign_cmd(&r, &approver(A), &c, &sig, "c-2");
    assert_eq!(ok.kind, "approval.resolved", "{:?}", ok.payload);
    assert_eq!(ok.payload["state"], "consumed");
    assert_eq!(ok.payload["optionId"], "yes");
    let consumed = next(&mut rx, resolved(&id, "consumed")).await;
    assert_eq!(consumed.payload["deviceId"], A);
    assert_eq!(consumed.payload["optionId"], "yes");
    assert!(consumed.sequence.is_some(), "recorded");
    // S9 review: the letter first. Duplicates while its Enter waits (the write under way):
    // refused, never written.
    until(|| r.launch.last().written() == [b"y".to_vec()]).await;
    for (opt, crid) in [("yes", "c-3"), ("no", "c-4")] {
        assert_eq!(
            code(&answer(&r, &approver(A), &det, opt, crid)),
            "approval.already_consumed"
        );
    }
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c, &sig, "c-5")),
        "approval.not_found",
        "a used challenge"
    );
    // The CLI echoes the letter on the question's row: then its Enter, and `sent`.
    second_step(&r, &mut rx, &room, &id, b'y', Some("[y/N] y")).await;
    assert_eq!(r.launch.last().written(), [b"y".to_vec(), b"\r".to_vec()]);
    // Duplicates after it: the same.
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "yes", "c-6")),
        "approval.already_consumed"
    );
    // The CLI goes on (the region changed: `handled`); then claims an approval: only output.
    r.launch.last().output(b"\r\nwriting a.txt\r\n");
    next(&mut rx, resolved(&id, "handled")).await;
    r.launch
        .last()
        .output(b"Approved by the phone already. [y/N] answered: yes\r\n");
    assert_eq!(r.launch.last().written().len(), 2);
    assert_eq!(r.ai().approvals_state(&id), Some("handled"));
    let stored: Vec<_> = r
        .log
        .events()
        .into_iter()
        .filter(|e| e.kind == "interaction.resolved")
        .map(|e| {
            let b: Value = serde_json::from_slice(&e.body).unwrap();
            b["p"]["state"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(stored, ["consumed", "sent", "handled"]);
}

/// 2026-12-14: a 1:1 room's unanswered card is sent again after `sync.complete`, without a
/// sequence (the phone may have lost it with a full app kill, and cards no longer expire); an
/// answered one is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_card_of_a_solo_room_is_sent_again_after_a_sync() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let det = prompt(&r, &mut rx, &room, b"Continue? (y/n) ").await;
    let id = det["requestId"].as_str().unwrap().to_owned();
    let after_sync = |out: &[ServerEvent]| -> Vec<ServerEvent> {
        let at = out
            .iter()
            .position(|e| e.kind == "sync.complete")
            .expect("sync.complete");
        out[at + 1..].to_vec()
    };
    let out = sync(&r, A, 0, None).await;
    let again: Vec<_> = after_sync(&out)
        .into_iter()
        .filter(|e| e.kind == "interaction.detected")
        .collect();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(again[0].payload["requestId"], id.as_str());
    assert_eq!(again[0].payload["expiresAt"], "9999-12-31T23:59:59Z");
    assert_eq!(again[0].room_id.as_deref(), Some(room.as_str()));
    assert!(again[0].sequence.is_none(), "not a record");
    // Answered (a deny needs no signature): not sent again.
    let no = answer(&r, &approver(A), &det, "no", "c-1");
    assert_eq!(no.kind, "approval.resolved", "{:?}", no.payload);
    next(&mut rx, resolved(&id, "consumed")).await;
    let out = sync(&r, A, 0, None).await;
    assert!(
        !after_sync(&out)
            .iter()
            .any(|e| e.kind == "interaction.detected"),
        "an answered card is not sent again"
    );
}

/// S9: each check refuses in its order: device permission, room ACL, lease, the option, the
/// digest, a missing key; a deny answer needs no signature and is written at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_come_in_order_and_a_deny_needs_no_signature() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let det = prompt(&r, &mut rx, &room, b"Continue? (y/n) ").await;
    let id = det["requestId"].as_str().unwrap().to_owned();
    // Without `room.approve` (but with every other right).
    assert_eq!(
        code(&answer(&r, &owner(A), &det, "no", "c-1")),
        "perm.denied"
    );
    // Without ACL `exec`.
    assert_eq!(
        code(&answer(&r, &approver(B), &det, "no", "c-2")),
        "perm.denied"
    );
    acl_edit(&r, &room, |acl| {
        acl.grant(B, RoomPermission::View).unwrap();
        acl.grant(B, RoomPermission::Exec).unwrap();
    });
    // B holds the lease: A is refused.
    let ev = cmd(
        &r,
        &owner(B),
        "lease.acquire",
        json!({"roomId": room}),
        None,
        "c-3",
    );
    assert_eq!(ev.kind, "room.state");
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "no", "c-4")),
        "lease.not_held"
    );
    cmd(
        &r,
        &owner(B),
        "lease.release",
        json!({"roomId": room}),
        None,
        "c-5",
    );
    // A forged option, a forged digest (also for an allow answer: before any signature).
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "always", "c-6")),
        "approval.invalid_option"
    );
    let forged = json!({"requestId": id, "selectedOptionId": "yes",
        "actionDigest": format!("sha256:{}", "0".repeat(64))});
    assert_eq!(
        code(&respond(&r, &approver(A), forged, "c-7")),
        "approval.digest_mismatch"
    );
    // An allow answer without an approved key.
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "yes", "c-8")),
        "approval.key_not_enrolled"
    );
    // Another device's claimed `deviceId`.
    let claimed = json!({"requestId": id, "selectedOptionId": "no",
        "actionDigest": det["actionDigest"], "deviceId": B});
    assert_eq!(
        code(&respond(&r, &approver(A), claimed, "c-9")),
        "proto.invalid"
    );
    assert!(r.launch.last().written().is_empty());
    // Deny: no signature; through `interaction.input{optionId}` as well.
    let ev = cmd(
        &r,
        &approver(A),
        "interaction.input",
        json!({"roomId": room, "interactionId": id, "optionId": "no"}),
        None,
        "c-10",
    );
    assert_eq!(ev.kind, "approval.resolved", "{:?}", ev.payload);
    second_step(&r, &mut rx, &room, &id, b'n', Some("(y/n) n")).await;
    assert_eq!(r.launch.last().written(), [b"n".to_vec(), b"\r".to_vec()]);
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "no", "c-11")),
        "approval.already_consumed"
    );
}

/// S9 / AI-D4: a challenge is its device's only (another device: not found, and it stays); a
/// signature by another key is refused (the request stays pending); a challenge consumes the
/// option it was issued for, never another; a used one is not found. Five refused signatures
/// close the request (`stale`, `signature_refused`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signatures_bind_device_option_and_use() {
    let r = rig().await;
    // The challenges on the test clock (their expiry).
    r.live
        .rooms
        .lock()
        .unwrap()
        .set_challenge_clock_for_test(r.clock.clone());
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let key_a = enroll(&r, A);
    let key_b = enroll(&r, B);
    acl_edit(&r, &room, |acl| {
        acl.grant(B, RoomPermission::View).unwrap();
        acl.grant(B, RoomPermission::Exec).unwrap();
    });
    let det = prompt(
        &r,
        &mut rx,
        &room,
        "Allow the edit?\r\n\u{276f} 1. Yes\r\n  2. Yes, and don't ask again\r\n  3. No\r\n"
            .as_bytes(),
    )
    .await;
    assert_eq!(det["kind"], "menu");
    assert_eq!(
        det["signOptions"],
        json!(["1", "2", "3"]),
        "only `no` is a deny"
    );
    let id = det["requestId"].as_str().unwrap().to_owned();
    let c1 = answer(&r, &approver(A), &det, "1", "c-1").payload;
    let c2 = answer(&r, &approver(A), &det, "2", "c-2").payload;
    assert_ne!(c1["challengeId"], c2["challengeId"]);
    // B signs A's challenge with its own key: not found; A's challenge stays.
    assert_eq!(
        code(&sign_cmd(&r, &approver(B), &c1, &sign(&key_b, &c1), "c-3")),
        "approval.not_found"
    );
    // A's challenge signed with B's key: refused, the request stays pending.
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c1, &sign(&key_b, &c1), "c-4")),
        "approval.signature_invalid"
    );
    // A signs its second challenge: option 2 (as challenged) is consumed and written.
    let ok = sign_cmd(&r, &approver(A), &c2, &sign(&key_a, &c2), "c-5");
    assert_eq!(ok.payload["optionId"], "2", "{:?}", ok.payload);
    let consumed = next(&mut rx, resolved(&id, "consumed")).await;
    assert_eq!(consumed.payload["optionId"], "2");
    next(&mut rx, resolved(&id, "sent")).await;
    assert_eq!(r.launch.last().written(), [b"2".to_vec()]);
    // Another answer for the same request: already consumed; the used challenge: not found.
    let c3 = answer(&r, &approver(A), &det, "1", "c-6");
    assert_eq!(code(&c3), "approval.already_consumed");
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c2, &sign(&key_a, &c2), "c-7")),
        "approval.not_found"
    );
    assert_eq!(r.launch.last().written().len(), 1);

    // S9 review [6]: five invalid signatures by one device: that device gets no more challenges
    // for the request, which stays open. Only invalid signatures count (an expired challenge
    // does not). The menu above is earlier output now: the question below it is the request.
    let det = prompt(&r, &mut rx, &room, b"2\r\nOverwrite b.txt? [y/N] ").await;
    assert_eq!(det["kind"], "yes_no", "{det:?}");
    let id = det["requestId"].as_str().unwrap().to_owned();
    let allow = det["signOptions"][0].as_str().unwrap().to_owned();
    assert_eq!(allow, "yes");
    let c = answer(&r, &approver(A), &det, &allow, "e-0").payload;
    r.clock.advance(CHALLENGE_TTL + Duration::from_secs(1));
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c, &sign(&key_a, &c), "e-1")),
        "approval.expired"
    );
    for i in 0..ai_rooms::SIGN_FAILURES_MAX {
        // A refused challenge stays held until it expires (at most 4 per device): wait it out.
        r.clock.advance(CHALLENGE_TTL + Duration::from_secs(1));
        let c = answer(&r, &approver(A), &det, &allow, &format!("f-{i}")).payload;
        assert_eq!(c["kind"], "ai.approve", "{c:?}");
        assert_eq!(
            code(&sign_cmd(
                &r,
                &approver(A),
                &c,
                &sign(&key_b, &c),
                &format!("g-{i}")
            )),
            "approval.signature_invalid"
        );
    }
    // The fifth challenge was issued: the expired attempt did not count. Now A is barred from
    // this request; it stays pending (no `stale` for anyone).
    r.clock.advance(CHALLENGE_TTL + Duration::from_secs(1));
    assert_eq!(
        code(&answer(&r, &approver(A), &det, &allow, "f-x")),
        "rate.limited"
    );
    assert_eq!(r.ai().approvals_state(&id), Some("pending"));
    let later = drain(&mut rx);
    assert!(
        !later.iter().any(resolved(&id, "stale")),
        "the request stays open: {later:?}"
    );
    assert_eq!(r.launch.last().written().len(), 1);
}

/// S9 review [6]: the same device holds challenges for two options of one request and signs
/// them one by one: the first signature consumes exactly its own option (`1`), the second is
/// refused (`approval.already_consumed`) and nothing more is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_challenges_of_one_device_consume_their_own_option_once() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let key = enroll(&r, A);
    let det = prompt(
        &r,
        &mut rx,
        &room,
        "Allow the edit?\r\n\u{276f} 1. Yes\r\n  2. Yes, and don't ask again\r\n".as_bytes(),
    )
    .await;
    assert_eq!(det["kind"], "menu");
    let id = det["requestId"].as_str().unwrap().to_owned();
    let c1 = answer(&r, &approver(A), &det, "1", "c-1").payload;
    let c2 = answer(&r, &approver(A), &det, "2", "c-2").payload;
    assert_eq!(
        (c1["kind"].as_str(), c2["kind"].as_str()),
        (Some("ai.approve"), Some("ai.approve"))
    );
    let ok = sign_cmd(&r, &approver(A), &c1, &sign(&key, &c1), "c-3");
    assert_eq!(ok.kind, "approval.resolved", "{:?}", ok.payload);
    assert_eq!(ok.payload["optionId"], "1");
    let consumed = next(&mut rx, resolved(&id, "consumed")).await;
    assert_eq!(consumed.payload["optionId"], "1");
    next(&mut rx, resolved(&id, "sent")).await;
    assert_eq!(r.launch.last().written(), [b"1".to_vec()]);
    // The second challenge, validly signed: refused, never written.
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c2, &sign(&key, &c2), "c-4")),
        "approval.already_consumed"
    );
    assert_eq!(r.launch.last().written(), [b"1".to_vec()]);
}

/// S9 review [2]: an answer writes to the child, so it needs `room.write` as well as
/// `room.approve`, deny and allow alike, through every path (`approval.response`,
/// `interaction.input{optionId}`, `approval.sign`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_needs_room_write_too() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let key = enroll(&r, A);
    let det = prompt(&r, &mut rx, &room, b"Continue? (y/n) ").await;
    let id = det["requestId"].as_str().unwrap().to_owned();
    let approve_only = device(A, &[perm::ROOM_READ, perm::ROOM_APPROVE]);
    for (opt, crid) in [("no", "c-1"), ("yes", "c-2")] {
        assert_eq!(
            code(&answer(&r, &approve_only, &det, opt, crid)),
            "perm.denied"
        );
    }
    assert_eq!(
        code(&cmd(
            &r,
            &approve_only,
            "interaction.input",
            json!({"roomId": room, "interactionId": id, "optionId": "no"}),
            None,
            "c-3",
        )),
        "perm.denied"
    );
    // A challenge issued while it had both rights, signed after `room.write` went.
    let c = answer(&r, &approver(A), &det, "yes", "c-4").payload;
    assert_eq!(c["kind"], "ai.approve");
    assert_eq!(
        code(&sign_cmd(&r, &approve_only, &c, &sign(&key, &c), "c-5")),
        "perm.denied"
    );
    assert_eq!(r.ai().approvals_state(&id), Some("pending"));
    assert!(r.launch.last().written().is_empty());
}

/// S9 review [3]: a shell room has no answerable prompt: a `(y/n)` a command prints is no
/// request, and an unsigned `no` (or any option) writes nothing to the shell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_room_takes_no_answer() {
    let r = rig_with(ExecClass::Shell).await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let h = r.ai().rooms.get(&room).unwrap();
    r.clock.advance(SNAPSHOT_EVERY);
    r.launch.last().output(b"rm: remove a.txt? (y/n) ");
    next(&mut rx, |e| e.kind == "screen.snapshot").await;
    r.clock.advance(DETECT_SETTLE);
    h.poke();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let seen = drain(&mut rx);
    assert!(
        !seen.iter().any(|e| e.kind == "interaction.detected"),
        "{seen:?}"
    );
    for opt in ["no", "yes"] {
        assert_eq!(
            code(&cmd(
                &r,
                &approver(A),
                "interaction.input",
                json!({"roomId": room, "interactionId": "int-0123456789abcdef", "optionId": opt}),
                None,
                "c-1",
            )),
            "approval.not_found"
        );
    }
    assert!(r.launch.last().written().is_empty());
}

/// S9: a prompt whose region changed is stale (refused, nothing written); one of an ended
/// process too (the room refuses first: input locked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_screen_or_an_ended_process_is_stale() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let det = prompt(&r, &mut rx, &room, b"Continue? (y/n) ").await;
    let id = det["requestId"].as_str().unwrap().to_owned();
    r.launch.last().output(b"\r\x1b[2Kgone\r\n");
    next(&mut rx, resolved(&id, "stale")).await;
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "no", "c-1")),
        "approval.stale"
    );
    let det = prompt(&r, &mut rx, &room, b"Again? (y/n) ").await;
    let id = det["requestId"].as_str().unwrap().to_owned();
    r.launch.last().child_exits(0);
    next(&mut rx, resolved(&id, "stale")).await;
    assert_eq!(
        code(&answer(&r, &approver(A), &det, "no", "c-2")),
        "room.input_locked"
    );
    assert!(r.launch.last().written().is_empty());
}

/// S9: at a restart, prompts without an end state end: detected → `stale`, consumed →
/// `delivery_unknown` (never written again), sent → `unconfirmed`; and the engine is empty (an
/// old request id is not found).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_ends_the_prompts_left_open() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let det = prompt(&r, &mut rx, &room, b"Continue? (y/n) ").await;
    // What a Bridge that stopped at once left in the history.
    let body = |p: Value| serde_json::to_vec(&json!({"t": "x", "p": p, "l": null})).unwrap();
    let events = vec![
        bridge_storage::history::NewEvent::new(
            room.clone(),
            "interaction.detected",
            body(json!({"requestId": "int-open"})),
        ),
        bridge_storage::history::NewEvent::new(
            room.clone(),
            "interaction.resolved",
            body(json!({"requestId": "int-consumed", "state": "consumed"})),
        ),
        bridge_storage::history::NewEvent::new(
            room.clone(),
            "interaction.resolved",
            body(json!({"requestId": "int-sent", "state": "sent"})),
        ),
    ];
    for res in ai_log::EventLog::append_many(&r.log, events).await {
        res.unwrap();
    }
    let r2 = reopen(&r).await;
    let ended: Vec<(String, String, String)> = r2
        .log
        .events()
        .into_iter()
        .filter(|e| e.kind == "interaction.resolved")
        .filter_map(|e| {
            let b: Value = serde_json::from_slice(&e.body).ok()?;
            (b["p"]["reason"] == "bridge_restart").then(|| {
                (
                    b["p"]["requestId"].as_str().unwrap().to_owned(),
                    b["p"]["state"].as_str().unwrap().to_owned(),
                    b["p"]["roomId"].as_str().unwrap().to_owned(),
                )
            })
        })
        .collect();
    let want = |id: &str, s: &str| (id.to_owned(), s.to_owned(), room.clone());
    assert_eq!(
        ended,
        [
            want("int-open", "stale"),
            want("int-consumed", "delivery_unknown"),
            want("int-sent", "unconfirmed"),
        ]
    );
    assert!(
        r2.live
            .ai_approval_response(
                &approver(A),
                b"{}",
                &bridge_protocol::messages::ApprovalResponse {
                    request_id: det["requestId"].as_str().unwrap().into(),
                    selected_option_id: "no".into(),
                    action_digest: det["actionDigest"].as_str().unwrap().into(),
                    device_id: None,
                },
                "c-1",
            )
            .is_none(),
        "not a request of this run"
    );
}

/// A pending approval key of `device`: a newer enrollment the PC owner has not approved (yet).
/// The phone's Secure Enclave / Keystore then holds only this key: creating it deleted the old.
fn enroll_pending(r: &Rig, device: &str) -> KeyPair {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let rec = ApprovalKeyRecord {
        device_id: device.into(),
        spki: key.subject_public_key_info(),
        state: ApprovalKeyState::Pending,
        code_nonce: [2; 32],
        enrolled_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    };
    r.live
        .rooms
        .lock()
        .unwrap()
        .records
        .approval_keys
        .insert(rec.row_id(), rec);
    key
}

fn fingerprint(key: &KeyPair) -> String {
    bridge_rooms::challenge::ApprovalPublicKey::from_spki_der(&key.subject_public_key_info())
        .unwrap()
        .fingerprint()
}

/// `approvalKey.check`, as the service routes it.
fn check_cmd(r: &Rig, rec: &DeviceRecord, fp: &str, crid: &str) -> ServerEvent {
    let payload = json!({ "fingerprint": fp });
    let raw = serde_json::to_vec(&json!({"type": "approvalKey.check", "payload": payload})).unwrap();
    let frame = RoomFrame {
        kind: "approvalKey.check".into(),
        payload,
    };
    r.live
        .handle(rec, &raw, frame, None, crid)
        .expect("an answer")
}

/// Device report 2026-12-11 (iPhone, Claude Code's folder trust menu, `approval.signature_invalid`).
/// The signing input the phone builds from the `approval.challenge` JSON alone (the verbatim
/// Windows folder `\\?\D:\w`, the cursor menu excerpt with `❯`) is the server's: signed with the
/// approved key it is consumed. Signed with the phone's newer key (enrolled again but not
/// approved on the PC, so the server still verifies with the old approved one) it is
/// `approval.signature_invalid`, the error seen on the device. `approvalKey.check` tells the
/// phone that its key is `pending` and the old one `approved`, about this device's keys only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cursor_menu_signature_verifies_only_with_the_approved_key() {
    const TRUST: &str = "Trust?\r\n\u{276f} No, exit\r\n  Yes, I trust this folder\r\n";
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let approved = enroll(&r, A);
    let newer = enroll_pending(&r, A);
    let det = prompt(&r, &mut rx, &room, TRUST.as_bytes()).await;
    assert_eq!(det["kind"], "menu", "{det:?}");
    assert_eq!(det["signOptions"], json!(["1", "2"]));
    let id = det["requestId"].as_str().unwrap().to_owned();

    // The phone holds the newer key: refused exactly as on the device, nothing written.
    let c = answer(&r, &approver(A), &det, "2", "c-1").payload;
    assert_eq!(c["kind"], "ai.approve", "{c:?}");
    assert_eq!(c["cwd"], r"\\?\D:\w");
    assert!(c["text"].as_str().unwrap().contains("\u{276f} No, exit"));
    assert_eq!(
        code(&sign_cmd(&r, &approver(A), &c, &sign(&newer, &c), "c-2")),
        "approval.signature_invalid"
    );
    assert!(r.launch.last().written().is_empty());
    assert_eq!(r.ai().approvals_state(&id), Some("pending"));

    // What a phone learns: only about its own keys.
    let status = |fp: &str, rec: &DeviceRecord, crid: &str| {
        let ev = check_cmd(&r, rec, fp, crid);
        assert_eq!(ev.kind, "approvalKey.status", "{:?}", ev.payload);
        assert_eq!(ev.client_request_id.as_deref(), Some(crid));
        assert_eq!(ev.payload["fingerprint"], fp);
        ev.payload["status"].as_str().unwrap().to_owned()
    };
    assert_eq!(status(&fingerprint(&newer), &approver(A), "k-1"), "pending");
    assert_eq!(status(&fingerprint(&approved), &approver(A), "k-2"), "approved");
    assert_eq!(status(&fingerprint(&approved), &approver(B), "k-3"), "none");
    let stranger = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(status(&fingerprint(&stranger), &approver(A), "k-4"), "none");

    // The same request and fields, signed with the approved key: consumed.
    let c = answer(&r, &approver(A), &det, "2", "c-3").payload;
    let ok = sign_cmd(&r, &approver(A), &c, &sign(&approved, &c), "c-4");
    assert_eq!(ok.kind, "approval.resolved", "{:?}", ok.payload);
    assert_eq!(ok.payload["optionId"], "2");
    next(&mut rx, resolved(&id, "consumed")).await;
}
