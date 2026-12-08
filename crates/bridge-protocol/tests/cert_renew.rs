//! `cert.renew {csrDer}` framing (PROTOCOL.md §1.3). The CSR itself is checked by the daemon.

use bridge_protocol::messages::{CertRenew, MAX_CERT_RENEW_CSR_TEXT};
use bridge_protocol::{ClientCommand, ErrorCode, parse_client_frame};
use serde_json::{Value, json};

fn frame(payload: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"protocolVersion":1,"eventId":"e-1","type":"cert.renew",
        "clientRequestId":"c-1","payload":payload}),
    )
    .unwrap()
}

#[test]
fn cert_renew_takes_exactly_a_bounded_csr() {
    let p = parse_client_frame(&frame(json!({"csrDer": "MIIB"}))).unwrap();
    assert_eq!(
        p.command,
        ClientCommand::CertRenew(CertRenew {
            csr_der: "MIIB".into()
        })
    );
    let too_long = "A".repeat(MAX_CERT_RENEW_CSR_TEXT + 1);
    for bad in [
        json!({}),
        json!({"csrDer": ""}),
        json!({"csrDer": too_long}),
        json!({"csrDer": 5}),
        // No other field: the device can't choose anything about its certificate.
        json!({"csrDer": "MIIB", "deviceId": "x"}),
        json!({"csrDer": "MIIB", "lifetime": 999}),
    ] {
        let e = parse_client_frame(&frame(bad.clone())).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtoInvalid, "{bad}");
    }
}

#[test]
fn cert_error_codes_are_stable() {
    assert_eq!(ErrorCode::CertNotDue.as_str(), "cert.not_due");
    assert_eq!(ErrorCode::CertKeyMismatch.as_str(), "cert.key_mismatch");
    assert_eq!(ErrorCode::CertRenewFailed.as_str(), "cert.renew_failed");
}
