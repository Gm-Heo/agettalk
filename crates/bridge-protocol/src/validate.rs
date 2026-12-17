//! Validation of untrusted client frames.

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ErrorCode, ProtocolError};
use crate::limits::{
    MAX_FRAME_BYTES, MAX_ID_BYTES, MAX_JSON_DEPTH, MAX_TEXT_BYTES, PROTOCOL_VERSION,
};
use crate::messages::{
    ApprovalResponse, ClientCommand, ClientEnvelope, ControlChallengeRequest, ControlSigned, Empty,
    HistoryClear, HistoryPage, InteractionInput, LeaseAcquire, LeaseRelease, MAX_HISTORY_PAGE,
    MAX_KEY_NAME_BYTES, MessageKey, MessageSend, ParsedCommand, ROOM_COMMAND_TYPES, RoomFrame,
    RoomReady, RoomResize, RoomStart, RoomStop, SyncRequest,
};

const fn invalid(detail: &'static str) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtoInvalid, detail)
}

/// Byte-level scan of JSON nesting depth. Runs before any allocation-heavy parsing so that
/// deeply nested documents are rejected in O(n) without recursion. It does not validate JSON;
/// it only needs to be correct about string boundaries so brackets inside strings are ignored.
pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> Result<(), ProtocolError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(invalid("json nesting too deep"));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Identifier fields: non-empty, bounded, restricted charset (prevents log/terminal injection).
pub fn check_id(s: &str) -> Result<(), ProtocolError> {
    if s.is_empty() || s.len() > MAX_ID_BYTES {
        return Err(invalid("identifier length"));
    }
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+' | b'/' | b'=')
    }) {
        return Err(invalid("identifier charset"));
    }
    Ok(())
}

fn check_opt_id(s: &Option<String>) -> Result<(), ProtocolError> {
    match s {
        Some(v) => check_id(v),
        None => Ok(()),
    }
}

fn check_text(s: &str) -> Result<(), ProtocolError> {
    if s.len() > MAX_TEXT_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtoTooLarge,
            "text too long",
        ));
    }
    Ok(())
}

fn payload<T: DeserializeOwned>(v: Value) -> Result<T, ProtocolError> {
    serde_json::from_value(v).map_err(|_| invalid("payload schema"))
}

/// Parse and fully validate one client frame. Never trusts client `sequence`/`timestamp`.
pub fn parse_client_frame(bytes: &[u8]) -> Result<ParsedCommand, ProtocolError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtoTooLarge,
            "frame too large",
        ));
    }
    check_json_depth(bytes, MAX_JSON_DEPTH)?;
    let mut env: ClientEnvelope =
        serde_json::from_slice(bytes).map_err(|_| invalid("envelope schema"))?;
    // A room payload goes into its frame before any check: a `secret.submit` value is then
    // wiped on every return below, and on every later one in the daemon (`RoomFrame`'s `Drop`).
    let mut room = ROOM_COMMAND_TYPES
        .contains(&env.kind.as_str())
        .then(|| RoomFrame {
            kind: env.kind.clone(),
            payload: std::mem::take(&mut env.payload),
        });
    if env.protocol_version != PROTOCOL_VERSION {
        return Err(invalid("unsupported protocolVersion"));
    }
    check_id(&env.event_id)?;
    if env.kind.len() > MAX_ID_BYTES {
        return Err(invalid("type too long"));
    }
    check_opt_id(&env.room_id)?;
    check_opt_id(&env.session_id)?;
    check_opt_id(&env.client_request_id)?;
    check_opt_id(&env.device_id)?;
    if let Some(ts) = &env.timestamp
        && ts.len() > 64
    {
        return Err(invalid("timestamp too long"));
    }
    let is_object = room
        .as_ref()
        .map_or(&env.payload, |r| &r.payload)
        .is_object();
    if !is_object {
        return Err(invalid("payload must be an object"));
    }

    let command = match env.kind.as_str() {
        "sync.request" => {
            let p: SyncRequest = payload(env.payload)?;
            check_opt_id(&p.history_epoch)?;
            ClientCommand::SyncRequest(p)
        }
        "room.list" => {
            payload::<Empty>(env.payload)?;
            ClientCommand::RoomList
        }
        // Decoded by `bridge_rooms::wire::parse_room_command`, which needs the raw frame.
        k if ROOM_COMMAND_TYPES.contains(&k) => match room.take() {
            Some(frame) => ClientCommand::Room(frame),
            None => return Err(invalid("room frame")),
        },
        "message.send" => {
            let p: MessageSend = payload(env.payload)?;
            check_opt_id(&p.room_id)?;
            check_text(&p.text)?;
            if let Some(a) = &p.attachments {
                if a.is_empty() || a.len() > crate::attach::MAX_ATTACHMENTS_PER_MESSAGE {
                    return Err(invalid("attachments"));
                }
                for id in a {
                    check_id(id)?;
                }
            }
            ClientCommand::MessageSend(p)
        }
        "lease.acquire" => {
            let p: LeaseAcquire = payload(env.payload)?;
            check_opt_id(&p.room_id)?;
            ClientCommand::LeaseAcquire(p)
        }
        "lease.release" => {
            let p: LeaseRelease = payload(env.payload)?;
            check_opt_id(&p.room_id)?;
            ClientCommand::LeaseRelease(p)
        }
        "room.ready" => {
            let p: RoomReady = payload(env.payload)?;
            check_id(&p.room_id)?;
            check_id(&p.session_id)?;
            ClientCommand::RoomReady(p)
        }
        "room.start" => {
            let p: RoomStart = payload(env.payload)?;
            check_id(&p.room_id)?;
            ClientCommand::RoomStart(p)
        }
        "room.stop" => {
            let p: RoomStop = payload(env.payload)?;
            check_id(&p.room_id)?;
            ClientCommand::RoomStop(p)
        }
        "message.key" => {
            let p: MessageKey = payload(env.payload)?;
            check_id(&p.room_id)?;
            if let Some(a) = &p.agent_id {
                check_id(a)?;
            }
            if p.project
                .as_ref()
                .is_some_and(|x| x.is_empty() || x.len() > 128)
            {
                return Err(invalid("project"));
            }
            if p.key.is_empty()
                || p.key.len() > MAX_KEY_NAME_BYTES
                || !p.key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                return Err(invalid("key name"));
            }
            ClientCommand::MessageKey(p)
        }
        "room.resize" => {
            let p: RoomResize = payload(env.payload)?;
            check_id(&p.room_id)?;
            ClientCommand::RoomResize(p)
        }
        "history.page" => {
            let p: HistoryPage = payload(env.payload)?;
            check_id(&p.room_id)?;
            if !(1..=MAX_HISTORY_PAGE).contains(&p.limit) {
                return Err(invalid("page limit"));
            }
            ClientCommand::HistoryPage(p)
        }
        "history.clear" => {
            let p: HistoryClear = payload(env.payload)?;
            check_id(&p.room_id)?;
            ClientCommand::HistoryClear(p)
        }
        "exec.profile.list" => {
            payload::<Empty>(env.payload)?;
            ClientCommand::ExecProfileList
        }
        // AI talk group (PROTOCOL §12.2): decoded strictly by the daemon. A `roomId` in the
        // payload must be a valid id when present.
        k if crate::messages::GROUP_COMMAND_TYPES.contains(&k)
            || crate::messages::TASK_COMMAND_TYPES.contains(&k)
            || crate::messages::CONFIRM_COMMAND_TYPES.contains(&k)
            || crate::messages::BROWSER_CREDENTIAL_COMMAND_TYPES.contains(&k)
            || crate::messages::BROWSER_VIEW_COMMAND_TYPES.contains(&k)
            || crate::messages::BROWSER_CONTROL_COMMAND_TYPES.contains(&k)
            || crate::attach::ATTACH_COMMAND_TYPES.contains(&k)
            || crate::schedule_frames::SCHEDULE_COMMAND_TYPES.contains(&k) =>
        {
            if let Some(r) = env.payload.get("roomId") {
                match r.as_str() {
                    Some(r) => check_id(r)?,
                    None => return Err(invalid("roomId")),
                }
            }
            ClientCommand::Group(crate::messages::GroupFrame {
                kind: env.kind.clone(),
                payload: env.payload,
            })
        }
        "cert.renew" => {
            let p: crate::messages::CertRenew = payload(env.payload)?;
            if p.csr_der.is_empty() || p.csr_der.len() > crate::messages::MAX_CERT_RENEW_CSR_TEXT {
                return Err(invalid("csrDer length"));
            }
            ClientCommand::CertRenew(p)
        }
        "server.keyAck" => {
            let p: crate::messages::ServerKeyAck = payload(env.payload)?;
            let ok = p.fingerprint.len() == 50
                && p.fingerprint.starts_with("sha256:")
                && p.fingerprint[7..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !ok {
                return Err(invalid("fingerprint"));
            }
            ClientCommand::ServerKeyAck(p)
        }
        "approval.response" => {
            let p: ApprovalResponse = payload(env.payload)?;
            check_id(&p.request_id)?;
            check_id(&p.selected_option_id)?;
            check_id(&p.action_digest)?;
            check_opt_id(&p.device_id)?;
            ClientCommand::ApprovalResponse(p)
        }
        "interaction.input" => {
            let p: InteractionInput = payload(env.payload)?;
            check_opt_id(&p.room_id)?;
            check_id(&p.interaction_id)?;
            match (&p.option_id, &p.text) {
                (Some(o), None) => check_id(o)?,
                (None, Some(t)) => check_text(t)?,
                _ => return Err(invalid("exactly one of optionId/text")),
            }
            ClientCommand::InteractionInput(p)
        }
        "control.challenge.request" => {
            let p: ControlChallengeRequest = payload(env.payload)?;
            check_id(&p.op)?;
            check_id(&p.target)?;
            ClientCommand::ControlChallengeRequest(p)
        }
        "control.signed" => {
            let p: ControlSigned = payload(env.payload)?;
            check_id(&p.challenge_id)?;
            if p.signature.len() > 512 {
                return Err(invalid("signature too long"));
            }
            ClientCommand::ControlSigned(p)
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::ProtoUnknownType,
                "unknown type",
            ));
        }
    };

    Ok(ParsedCommand {
        event_id: env.event_id,
        kind: env.kind,
        room_id: env.room_id,
        session_id: env.session_id,
        client_request_id: env.client_request_id,
        device_claim: env.device_id,
        command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn frame(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    fn base(kind: &str, payload: Value) -> Value {
        json!({"protocolVersion":1,"eventId":"e-1","type":kind,"clientRequestId":"c-1",
               "sequence":null,"timestamp":"2026-12-01T00:00:00Z","payload":payload})
    }

    #[test]
    fn accepts_valid_room_list() {
        let p = parse_client_frame(&frame(base("room.list", json!({})))).unwrap();
        assert_eq!(p.command, ClientCommand::RoomList);
        assert_eq!(p.client_request_id.as_deref(), Some("c-1"));
    }

    /// SEC-PROTO-01: frames above MAX_FRAME_BYTES are rejected before parsing.
    #[test]
    fn sec_proto_01_oversized_frame_rejected() {
        let big = "a".repeat(MAX_FRAME_BYTES);
        let f = frame(base("message.send", json!({"text": big})));
        assert!(f.len() > MAX_FRAME_BYTES);
        let e = parse_client_frame(&f).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtoTooLarge);
    }

    /// SEC-PROTO-01: text field above MAX_TEXT_BYTES inside a frame that fits.
    #[test]
    fn sec_proto_01_oversized_text_field_rejected() {
        let f = frame(base(
            "message.send",
            json!({"text": "가".repeat(MAX_TEXT_BYTES / 3 + 1)}),
        ));
        assert!(f.len() < MAX_FRAME_BYTES);
        assert_eq!(
            parse_client_frame(&f).unwrap_err().code,
            ErrorCode::ProtoTooLarge
        );
    }

    /// SEC-PROTO-02: deep nesting rejected by the pre-scan (no recursion into serde).
    #[test]
    fn sec_proto_02_deep_json_rejected() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let doc = format!(
            r#"{{"protocolVersion":1,"eventId":"e","type":"room.list","payload":{{"x":{deep}}}}}"#
        );
        let e = parse_client_frame(doc.as_bytes()).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtoInvalid);
        assert_eq!(e.detail, "json nesting too deep");
    }

    #[test]
    fn depth_scan_ignores_brackets_in_strings() {
        let s = format!(r#"{{"a":"{}"}}"#, "[{".repeat(1000));
        check_json_depth(s.as_bytes(), 2).unwrap();
        let esc = r#"{"a":"\"[[[[[["}"#;
        check_json_depth(esc.as_bytes(), 1).unwrap();
        assert!(check_json_depth(b"[[[]]]", 2).is_err());
        check_json_depth(b"[[[]]]", 3).unwrap();
    }

    /// SEC-PROTO-03: unknown type rejected.
    #[test]
    fn sec_proto_03_unknown_type_rejected() {
        let e = parse_client_frame(&frame(base("system.exec", json!({})))).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtoUnknownType);
    }

    /// SEC-PROTO-03: unknown envelope field rejected.
    #[test]
    fn sec_proto_03_unknown_envelope_field_rejected() {
        let mut v = base("room.list", json!({}));
        v["role"] = json!("admin");
        assert_eq!(
            parse_client_frame(&frame(v)).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
    }

    /// SEC-PROTO-03: unknown payload field rejected (e.g. smuggled executable path).
    #[test]
    fn sec_proto_03_unknown_payload_field_rejected() {
        let v = base(
            "approval.response",
            json!({"requestId":"r","selectedOptionId":"o","actionDigest":"d",
                   "executable":"C:\\Windows\\System32\\cmd.exe"}),
        );
        assert_eq!(
            parse_client_frame(&frame(v)).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
    }

    /// Room types are passed on undecoded, for `bridge_rooms::wire::parse_room_command`
    /// (which checks names with the shared vectors, duplicate keys and unknown fields).
    #[test]
    fn room_types_are_passed_on_with_their_payload() {
        for kind in ROOM_COMMAND_TYPES {
            let p = parse_client_frame(&frame(base(kind, json!({"x": 1})))).unwrap();
            assert_eq!(
                p.command,
                ClientCommand::Room(RoomFrame {
                    kind: kind.into(),
                    payload: json!({"x": 1})
                })
            );
        }
        let v = base("room.create", json!([1]));
        assert!(parse_client_frame(&frame(v)).is_err());
    }

    /// A `secret.submit` frame wipes its strings when dropped (every early return of the
    /// daemon drops it), and a taken payload leaves nothing behind. Other types keep theirs.
    #[test]
    fn secret_submit_frames_wipe_their_value_on_drop() {
        let p = parse_client_frame(&frame(base(
            "secret.submit",
            json!({"attemptId":"a","field":"f","value":"hunter2","x":["y"]}),
        )))
        .unwrap();
        let ClientCommand::Room(mut f) = p.command else {
            panic!()
        };
        // What `Drop` does, observed on a clone of the payload.
        let mut copy = f.payload.clone();
        crate::scrub_strings(&mut copy);
        assert_eq!(copy, json!({"attemptId":"","field":"","value":"","x":[""]}));
        let taken = f.take_payload();
        assert_eq!(taken["value"], "hunter2");
        assert_eq!(f.payload, Value::Null);
        // Refused after the payload went into the frame: the error path drops the frame.
        let mut v = base("secret.submit", json!({"value":"s"}));
        v["protocolVersion"] = json!(2);
        assert!(parse_client_frame(&frame(v)).is_err());
    }

    #[test]
    fn wrong_protocol_version_rejected() {
        let mut v = base("room.list", json!({}));
        v["protocolVersion"] = json!(2);
        assert!(parse_client_frame(&frame(v)).is_err());
    }

    #[test]
    fn id_charset_enforced() {
        let mut v = base("room.list", json!({}));
        v["eventId"] = json!("e\u{1b}[31m");
        assert!(parse_client_frame(&frame(v)).is_err());
        let mut v = base("room.list", json!({}));
        v["roomId"] = json!("x".repeat(MAX_ID_BYTES + 1));
        assert!(parse_client_frame(&frame(v)).is_err());
    }

    #[test]
    fn non_object_payload_rejected() {
        let v = base("room.list", json!([1, 2]));
        assert!(parse_client_frame(&frame(v)).is_err());
    }

    #[test]
    fn invalid_utf8_and_garbage_rejected() {
        assert!(parse_client_frame(&[0xff, 0xfe, b'{']).is_err());
        assert!(parse_client_frame(b"").is_err());
        assert!(parse_client_frame(b"null").is_err());
    }

    #[test]
    fn interaction_input_requires_exactly_one() {
        let both = base(
            "interaction.input",
            json!({"interactionId":"i","optionId":"y","text":"y"}),
        );
        assert!(parse_client_frame(&frame(both)).is_err());
        let none = base("interaction.input", json!({"interactionId":"i"}));
        assert!(parse_client_frame(&frame(none)).is_err());
    }

    /// Phone attachments (design `attachments.md` §3.1): `message.send.attachments` is 1..=10
    /// ids, and the `attach.*` commands come in as group frames.
    #[test]
    fn message_send_attachments_and_attach_frames() {
        let ok = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap();
        let bad = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap_err();
        let p = ok(
            "message.send",
            json!({"roomId":"r-1","text":"","attachments":["att-1","att-2"]}),
        );
        let ClientCommand::MessageSend(m) = &p.command else {
            panic!()
        };
        assert_eq!(m.attachments.as_deref().map(<[String]>::len), Some(2));
        let eleven: Vec<String> = (0..11).map(|i| format!("att-{i}")).collect();
        for a in [json!([]), json!(eleven), json!(["a b"]), json!([""])] {
            assert_eq!(
                bad("message.send", json!({"text":"x","attachments": a})).code,
                ErrorCode::ProtoInvalid,
                "{a}"
            );
        }
        for kind in crate::attach::ATTACH_COMMAND_TYPES {
            let p = ok(kind, json!({"roomId":"r-1"}));
            assert!(matches!(p.command, ClientCommand::Group(_)), "{kind}");
        }
    }

    /// AI room commands (PROTOCOL §11.3): strict payloads, the payload `roomId` is surfaced for
    /// the daemon's envelope check, and unknown fields (a smuggled path) are refused.
    #[test]
    fn ai_room_commands_are_strict() {
        let ok = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap();
        let bad = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap_err();

        let p = ok(
            "message.send",
            json!({"roomId":"r-1","text":"hi","secret":true}),
        );
        let ClientCommand::MessageSend(m) = &p.command else {
            panic!()
        };
        assert!(m.secret);
        assert_eq!(p.command.payload_room_id(), Some("r-1"));
        // The text never shows in `Debug`.
        assert!(!format!("{:?}", p.command).contains("hi\""));
        let p = ok("message.send", json!({"text":"hi"}));
        assert_eq!(p.command.payload_room_id(), None);
        assert_eq!(
            bad("message.send", json!({"text":"hi","cwd":"C:\\"})).code,
            ErrorCode::ProtoInvalid
        );
        assert_eq!(
            bad("message.send", json!({"text":"hi","roomId":"r\u{1b}"})).code,
            ErrorCode::ProtoInvalid
        );

        let p = ok("lease.acquire", json!({"roomId":"r-1","takeover":true}));
        assert!(matches!(
            p.command,
            ClientCommand::LeaseAcquire(LeaseAcquire { takeover: true, .. })
        ));
        ok("lease.acquire", json!({}));
        ok("lease.release", json!({"roomId":"r-1"}));
        assert!(
            parse_client_frame(&frame(base("lease.release", json!({"takeover":true})))).is_err()
        );

        let p = ok(
            "room.ready",
            json!({"roomId":"r-1","generation":3,"sessionId":"ses-1"}),
        );
        assert_eq!(p.command.payload_room_id(), Some("r-1"));
        bad("room.ready", json!({"roomId":"r-1"}));
        // S7: the session of the start is required.
        bad("room.ready", json!({"roomId":"r-1","generation":3}));
        bad(
            "room.ready",
            json!({"roomId":"r-1","generation":3,"sessionId":"s\u{1b}"}),
        );
        ok("room.start", json!({"roomId":"r-1","resume":false}));
        bad("room.start", json!({"roomId":"r-1"}));
        bad(
            "room.start",
            json!({"roomId":"r-1","resume":false,"args":["--x"]}),
        );
        ok("room.stop", json!({"roomId":"r-1"}));
        bad("room.stop", json!({}));
        ok("message.key", json!({"roomId":"r-1","key":"ctrl_c"}));
        for key in ["", "ESC", "\u{1b}", "a-b", "abcdefghijklmnopq"] {
            bad("message.key", json!({"roomId":"r-1","key":key}));
        }
        ok("room.resize", json!({"roomId":"r-1","rows":40,"cols":100}));
        bad("room.resize", json!({"roomId":"r-1","rows":-1,"cols":100}));
        bad(
            "room.resize",
            json!({"roomId":"r-1","rows":70000,"cols":100}),
        );
        let p = ok(
            "interaction.input",
            json!({"roomId":"r-1","interactionId":"i","text":"y"}),
        );
        assert_eq!(p.command.payload_room_id(), Some("r-1"));
    }

    /// S7: `sync.request` takes the client's epoch; `history.page` a bounded page of one room.
    #[test]
    fn sync_and_history_page_are_strict() {
        let ok = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap();
        let bad = |kind: &str, p: Value| parse_client_frame(&frame(base(kind, p))).unwrap_err();
        let p = ok(
            "sync.request",
            json!({"afterSequence":5,"historyEpoch":"ab12"}),
        );
        assert_eq!(
            p.command,
            ClientCommand::SyncRequest(SyncRequest {
                after_sequence: 5,
                history_epoch: Some("ab12".into())
            })
        );
        ok("sync.request", json!({"afterSequence":0}));
        bad(
            "sync.request",
            json!({"afterSequence":0,"historyEpoch":"a b"}),
        );
        bad("sync.request", json!({"afterSequence":-1}));
        let p = ok(
            "history.page",
            json!({"roomId":"r-1","beforeSeq":10,"limit":100}),
        );
        assert_eq!(p.command.payload_room_id(), Some("r-1"));
        ok("history.page", json!({"roomId":"r-1","limit":1}));
        for limit in [0, 101] {
            bad("history.page", json!({"roomId":"r-1","limit":limit}));
        }
        bad("history.page", json!({"limit":5}));
        bad(
            "history.page",
            json!({"roomId":"r-1","limit":5,"rooms":["x"]}),
        );
        // H3: `history.clear` names one room and nothing else.
        let p = ok("history.clear", json!({"roomId":"r-1"}));
        assert_eq!(
            p.command,
            ClientCommand::HistoryClear(HistoryClear {
                room_id: "r-1".into()
            })
        );
        assert_eq!(p.command.payload_room_id(), Some("r-1"));
        bad("history.clear", json!({}));
        bad("history.clear", json!({"roomId":"r-1","all":true}));
        bad("history.clear", json!({"roomId":"a b"}));
    }

    /// `exec.profile.list {}`: no field at all (no profile, path or folder can be named).
    #[test]
    fn exec_profile_list_takes_an_empty_payload_only() {
        let p = parse_client_frame(&frame(base("exec.profile.list", json!({})))).unwrap();
        assert_eq!(p.command, ClientCommand::ExecProfileList);
        assert_eq!(p.command.payload_room_id(), None);
        for extra in [
            json!({"profileId":"p-1"}),
            json!({"all":true}),
            json!({"cwd":"D:\\w"}),
        ] {
            assert_eq!(
                parse_client_frame(&frame(base("exec.profile.list", extra)))
                    .unwrap_err()
                    .code,
                ErrorCode::ProtoInvalid
            );
        }
        assert!(parse_client_frame(&frame(base("exec.profile.list", json!([])))).is_err());
    }

    #[test]
    fn device_claims_are_surfaced_for_principal_check() {
        let mut v = base(
            "approval.response",
            json!({"requestId":"r","selectedOptionId":"once","actionDigest":"sha256:ab","deviceId":"dev-b"}),
        );
        v["deviceId"] = json!("dev-a");
        let p = parse_client_frame(&frame(v)).unwrap();
        assert_eq!(p.device_claim.as_deref(), Some("dev-a"));
        assert_eq!(p.command.payload_device_claim(), Some("dev-b"));
    }

    /// PROTOCOL §13.6: the schedule commands are group frames too (decoded by the daemon with
    /// `schedule_frames::parse`); a bad `roomId` is refused here.
    #[test]
    fn schedule_commands_are_group_frames() {
        for k in crate::schedule_frames::SCHEDULE_COMMAND_TYPES {
            let f = frame(base(k, json!({"roomId": "grp-1", "scheduleId": "sch-1"})));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        assert!(parse_client_frame(&frame(base("schedule.list", json!({"roomId": 7})))).is_err());
        assert!(
            parse_client_frame(&frame(base("schedule.list", json!({"roomId": "a b"})))).is_err()
        );
    }

    /// PROTOCOL §13.1: the task commands are group frames (decoded by the daemon); a bad
    /// `roomId` is refused here; the typed payloads refuse unknown fields.
    #[test]
    fn task_commands_are_group_frames() {
        for k in crate::messages::TASK_COMMAND_TYPES {
            let f = frame(base(k, json!({"roomId": "grp-1", "taskId": "t-1"})));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        assert!(parse_client_frame(&frame(base("task.get", json!({"roomId": 7})))).is_err());
        // The confirm card's answer (PROTOCOL §13.7) takes the same path.
        for k in crate::messages::CONFIRM_COMMAND_TYPES {
            let f = frame(base(
                k,
                json!({"roomId": "grp-1", "cardId": "cfm-1", "answer": "예"}),
            ));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        assert!(
            parse_client_frame(&frame(base("confirm.answer", json!({"roomId": "a b"})))).is_err()
        );
        // The saved-login answers (PROTOCOL §13.9) take the same path; no value field exists.
        for k in crate::messages::BROWSER_CREDENTIAL_COMMAND_TYPES {
            let f = frame(base(k, json!({"roomId": "grp-1", "requestId": "bcr-1"})));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        // The live view's commands (PROTOCOL §13.10) take the same path; closed payloads.
        for k in crate::messages::BROWSER_VIEW_COMMAND_TYPES {
            let f = frame(base(k, json!({"roomId": "grp-1", "agentId": "p-1"})));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        // The remote control's commands (PROTOCOL §13.10) too; the input payload is closed.
        for k in crate::messages::BROWSER_CONTROL_COMMAND_TYPES {
            let f = frame(base(k, json!({"roomId": "grp-1", "agentId": "p-1"})));
            match parse_client_frame(&f).unwrap().command {
                ClientCommand::Group(g) => assert_eq!(g.kind, k),
                other => panic!("{other:?}"),
            }
        }
        let i: crate::messages::BrowserControlInput = serde_json::from_value(
            json!({"roomId": "grp-1", "agentId": "p-1", "kind": "text", "text": "비밀"}),
        )
        .unwrap();
        assert!(!format!("{i:?}").contains("비밀"));
        assert!(
            serde_json::from_value::<crate::messages::BrowserControlInput>(
                json!({"roomId": "grp-1", "agentId": "p-1", "kind": "tap", "x": 0.5, "y": 0.5, "z": 1})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<crate::messages::BrowserViewRef>(
                json!({"roomId": "grp-1", "agentId": "p-1", "laneId": "lane-1"})
            )
            .is_err()
        );
        let a: crate::messages::BrowserViewAck = serde_json::from_value(
            json!({"roomId": "grp-1", "agentId": "p-1", "frameId": 7}),
        )
        .unwrap();
        assert_eq!(a.frame_id, 7);
        assert!(
            serde_json::from_value::<crate::messages::BrowserViewAck>(
                json!({"roomId": "grp-1", "agentId": "p-1"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<crate::messages::BrowserCredentialApprove>(json!({
                "roomId": "grp-1", "requestId": "bcr-1", "scope": "7d", "password": "x"
            }))
            .is_err()
        );
        let a: crate::messages::ConfirmAnswer = serde_json::from_value(
            json!({"roomId": "grp-1", "cardId": "cfm-1", "answer": "아니요"}),
        )
        .unwrap();
        assert_eq!(a.answer, "아니요");
        assert!(
            serde_json::from_value::<crate::messages::ConfirmAnswer>(
                json!({"roomId": "grp-1", "cardId": "cfm-1", "answer": "예", "agentId": "x"})
            )
            .is_err()
        );
        let held: crate::messages::TaskResumeHeld = serde_json::from_value(
            json!({"roomId": "grp-1", "taskId": "t-1", "decision": "mark_failed"}),
        )
        .unwrap();
        assert_eq!(held.decision, crate::messages::HeldChoice::MarkFailed);
        assert!(
            serde_json::from_value::<crate::messages::TaskRef>(
                json!({"roomId": "grp-1", "taskId": "t-1", "agentId": "x"})
            )
            .is_err()
        );
    }
}
