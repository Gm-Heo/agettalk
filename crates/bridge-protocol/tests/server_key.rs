//! `server.keyAck {fingerprint}` framing (PROTOCOL.md §1.4, SEC-KEY-04). Whether it is the
//! announced key is checked by the daemon.

use bridge_protocol::messages::ServerKeyAck;
use bridge_protocol::{ClientCommand, parse_client_frame};
use serde_json::{Value, json};

fn frame(payload: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"protocolVersion":1,"eventId":"e-1","type":"server.keyAck",
        "clientRequestId":"c-1","payload":payload}),
    )
    .unwrap()
}

#[test]
fn server_key_ack_takes_exactly_one_fingerprint() {
    let fp = format!("sha256:{}", "A".repeat(43));
    let p = parse_client_frame(&frame(json!({ "fingerprint": fp }))).unwrap();
    assert_eq!(
        p.command,
        ClientCommand::ServerKeyAck(ServerKeyAck {
            fingerprint: fp.clone()
        })
    );
    for bad in [
        json!({}),
        json!({"fingerprint": ""}),
        json!({"fingerprint": format!("sha256:{}", "A".repeat(42))}),
        json!({"fingerprint": format!("sha1:{}", "A".repeat(44))}),
        json!({"fingerprint": format!("sha256:{}+", "A".repeat(42))}),
        json!({"fingerprint": 5}),
        json!({"fingerprint": fp, "pin": "x"}),
    ] {
        assert!(parse_client_frame(&frame(bad.clone())).is_err(), "{bad}");
    }
}
