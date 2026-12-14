//! The agents' confirm cards over the real `Live` (MCP `request_approval` → `confirm.card` →
//! `confirm.answer` → `agent.confirm` challenge → `approval.sign` → `confirm.card.update`;
//! PROTOCOL §13.7, SEC-CONFIRM-01..05).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bridge_rooms::challenge::{ChallengeBinding, ChallengeKind, sha256, signing_input};
use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_storage::rooms::{ApprovalKeyRecord, ApprovalKeyState};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};

use super::*;
use crate::mcp::Binding;
use crate::mcp::tools::RequestApprovalArgs;

/// [`A`] with `room.approve` (it created the group, so it manages it).
fn approver_a() -> DeviceRecord {
    device(
        A,
        &[
            perm::ROOM_READ,
            perm::ROOM_WRITE,
            perm::ROOM_CREATE,
            perm::ROOM_APPROVE,
        ],
    )
}

fn enroll(r: &Rig, device: &str) -> KeyPair {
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

/// The phone's signature over an `agent.confirm` challenge, field by field.
fn sign(key: &KeyPair, c: &Value) -> String {
    let s = |k: &str| c[k].as_str().unwrap_or("").to_owned();
    let hex32 = |k: &str| -> [u8; 32] {
        let h = s(k);
        let h = h.strip_prefix("sha256:").unwrap();
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    };
    assert_eq!(c["kind"], "agent.confirm");
    let binding = ChallengeBinding {
        bridge_id: s("bridgeId"),
        device_id: s("deviceId"),
        request_id: s("requestId"),
        kind: ChallengeKind::AgentConfirm,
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

fn sign_cmd(r: &Rig, rec: &DeviceRecord, challenge: &Value, sig: &str, crid: &str) -> ServerEvent {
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

/// The group with the confirm feature in effect and an active lane of `a1` (its project: the
/// room's folder), and the run's binding (its token registered, as a lane start would).
async fn confirm_rig(g: &G, rx: &mut mpsc::Receiver<ServerEvent>) -> (String, String, Binding) {
    let gid = group(g).await;
    let mut toggles = OwnerToggles::new();
    toggles.set(Feature::McpServer, true);
    toggles.set(Feature::McpApprovalRequest, true);
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                ..Default::default()
            })
            .await
    );
    let (lane, _t) = start_in(g, rx, A, &gid, &g.a1).await;
    let me = Binding {
        lane_room_id: lane.clone(),
        session_id: "ses-confirm".into(),
        generation: 1,
        agent_id: g.a1.clone(),
        project_id: FIRST_FOLDER.into(),
        allowed_tools: BTreeSet::new(),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
    };
    let w = g.r.live.orch_wire().unwrap();
    drop(w.registry.issue(me.clone()).unwrap());
    (gid, lane, me)
}

fn ask(detail: &str) -> RequestApprovalArgs {
    RequestApprovalArgs {
        title: "Deploy?".into(),
        detail: detail.into(),
        options: None,
    }
}

/// The whole path: the card is stored and shown with 예 / 아니요; only the asking run reads it;
/// only the managing device answers, with one of its options; the answer is an `agent.confirm`
/// challenge whose signed text binds the card and the answer; once signed the card is answered
/// for every device and for the run; it can't be answered twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_confirm_card_answer_signed_and_read_by_its_run_only() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, _lane, me) = confirm_rig(&g, &mut rx).await;
    let ack =
        g.r.live
            .confirm_card_for_test(&me, &ask("v2 to staging"))
            .await
            .unwrap();
    let card = next(&mut rx, |e| e.kind == "confirm.card").await.payload;
    assert_eq!(card["cardId"], ack.card_id.as_str());
    assert_eq!(card["roomId"], gid.as_str());
    assert_eq!(card["handle"], "claude");
    assert_eq!(card["options"], json!(["예", "아니요"]));
    assert_eq!(card["state"], "pending");
    assert_eq!(card["expiresAtMs"], ack.expires_at_ms);
    // 2026-12-14: no expiry; after a sync the pending card comes again, without a sequence.
    assert_eq!(ack.expires_at_ms, 253_402_300_799_000);
    let out = sync(&g.r, A, 0, None).await;
    let at = out.iter().position(|e| e.kind == "sync.complete").unwrap();
    let again: Vec<_> = out[at + 1..]
        .iter()
        .filter(|e| e.kind == "confirm.card")
        .collect();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(again[0].payload["cardId"], card["cardId"]);
    assert_eq!(again[0].payload["state"], "pending");
    assert_eq!(again[0].room_id.as_deref(), Some(gid.as_str()));
    assert!(again[0].sequence.is_none());
    // SEC-CONFIRM-02: the run reads its card; any other caller can't tell it exists.
    let st = g.r.live.confirm_result_for_test(&me, &ack.card_id).unwrap();
    assert_eq!((st.state, st.answer.as_deref()), ("pending", None));
    let mut other = me.clone();
    other.session_id = "ses-other".into();
    assert_eq!(
        g.r.live
            .confirm_result_for_test(&other, &ack.card_id)
            .unwrap_err(),
        "confirm.unknown"
    );
    let answer = |a: &str| json!({"roomId": gid, "cardId": ack.card_id, "answer": a});
    // Not the managing device: refused. Not an option: refused. No approval key: refused.
    let ev = gcmd(&g.r, &owner(B), "confirm.answer", answer("예"), "c-b").await;
    assert_eq!(code(&ev), RoomError::PermDenied.code());
    let ev = gcmd(
        &g.r,
        &approver_a(),
        "confirm.answer",
        answer("maybe"),
        "c-m",
    )
    .await;
    assert_eq!(code(&ev), RoomError::Invalid.code());
    let ev = gcmd(&g.r, &approver_a(), "confirm.answer", answer("예"), "c-k").await;
    assert_eq!(code(&ev), RoomError::ApprovalKeyNotEnrolled.code());
    let key = enroll(&g.r, A);
    // SEC-CONFIRM-03: the challenge is bound to the card, the run and the chosen answer.
    let ch = gcmd(
        &g.r,
        &approver_a(),
        "confirm.answer",
        answer("아니요"),
        "c-a",
    )
    .await;
    assert_eq!(ch.kind, "approval.challenge", "{:?}", ch.payload);
    let c = ch.payload.clone();
    assert_eq!(c["kind"], "agent.confirm");
    assert_eq!(c["requestId"], ack.card_id.as_str());
    assert_eq!(c["roomId"], gid.as_str());
    assert_eq!(c["sessionId"], "ses-confirm");
    assert_eq!(c["cwd"], format!("project:{FIRST_FOLDER}"));
    assert_eq!(
        c["text"],
        "[@claude asks]\nDeploy?\nv2 to staging\n[answers: 예 | 아니요]\n[answer: 아니요]"
    );
    let sig = sign(&key, &c);
    let res = sign_cmd(&g.r, &approver_a(), &c, &sig, "c-s");
    assert_eq!(res.kind, "approval.resolved", "{:?}", res.payload);
    assert_eq!(res.payload["requestId"], ack.card_id.as_str());
    assert_eq!(res.payload["state"], "consumed");
    let up = next(&mut rx, |e| e.kind == "confirm.card.update")
        .await
        .payload;
    assert_eq!(up["cardId"], ack.card_id.as_str());
    assert_eq!(up["state"], "answered");
    assert_eq!(up["answer"], "아니요");
    let st = g.r.live.confirm_result_for_test(&me, &ack.card_id).unwrap();
    assert_eq!(
        (st.state, st.answer.as_deref()),
        ("answered", Some("아니요"))
    );
    // Answered once: another answer is stale.
    let ev = gcmd(&g.r, &approver_a(), "confirm.answer", answer("예"), "c-2").await;
    assert_eq!(code(&ev), "approval.stale");
}

/// SEC-CONFIRM-05: a pending card is cancelled when its run can no longer read it (here the
/// emergency lock, which revokes every token) and can't be answered then; a card whose run's
/// token is gone is cancelled the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_confirm_cards_end_with_their_run_and_the_lock() {
    let g = group_rig().await;
    let (_ga, mut rx) = g.r.live.register(A);
    let (gid, lane, me) = confirm_rig(&g, &mut rx).await;
    let _key = enroll(&g.r, A);
    let a =
        g.r.live
            .confirm_card_for_test(&me, &ask("one"))
            .await
            .unwrap();
    next(&mut rx, |e| e.kind == "confirm.card").await;
    // The run's token is gone (its session ended): the card is cancelled when next looked at.
    let w = g.r.live.orch_wire().unwrap();
    w.registry.revoke_session(&lane, &me.session_id);
    let ev = gcmd(
        &g.r,
        &approver_a(),
        "confirm.answer",
        json!({"roomId": gid, "cardId": a.card_id, "answer": "예"}),
        "c-1",
    )
    .await;
    assert_eq!(code(&ev), "approval.stale");
    let up = next(&mut rx, |e| e.kind == "confirm.card.update")
        .await
        .payload;
    assert_eq!(
        (up["cardId"].as_str(), up["state"].as_str()),
        (Some(a.card_id.as_str()), Some("cancelled"))
    );
    // A new run's card, then the emergency lock.
    drop(w.registry.issue(me.clone()).unwrap());
    let b =
        g.r.live
            .confirm_card_for_test(&me, &ask("two"))
            .await
            .unwrap();
    next(&mut rx, |e| e.kind == "confirm.card").await;
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    let ev = gcmd(
        &g.r,
        &approver_a(),
        "confirm.answer",
        json!({"roomId": gid, "cardId": b.card_id, "answer": "예"}),
        "c-2",
    )
    .await;
    assert_eq!(code(&ev), "emergency.locked");
    let up = next(&mut rx, |e| e.kind == "confirm.card.update")
        .await
        .payload;
    assert_eq!(up["state"], "cancelled");
    assert_eq!(
        g.r.live
            .confirm_result_for_test(&me, &b.card_id)
            .unwrap()
            .state,
        "cancelled"
    );
    // While locked no card is made.
    assert_eq!(
        g.r.live
            .confirm_card_for_test(&me, &ask("three"))
            .await
            .unwrap_err(),
        "emergency.locked"
    );
}
