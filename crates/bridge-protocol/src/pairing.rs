//! Pairing listener DTOs (PROTOCOL.md §2).
use serde::{Deserialize, Serialize};

use crate::limits::{B64URL_32_LEN, MAX_CSR_B64_BYTES, MAX_ID_BYTES, MAX_NAME_BYTES};
use crate::text::is_valid_name;
use crate::{ErrorCode, ProtocolError};

/// QR payload shown on the PC. Contains a one-time token; never persisted or logged.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QrPayload {
    pub v: u32,
    pub bridge_id: String,
    pub server_name: String,
    pub endpoint: String,
    pub pairing_endpoint: String,
    pub server_key_fingerprint: String,
    pub pairing_token: String,
    pub expires_at: String,
}

impl std::fmt::Debug for QrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrPayload")
            .field("bridge_id", &self.bridge_id)
            .field("endpoint", &self.endpoint)
            .field("pairing_endpoint", &self.pairing_endpoint)
            .field("server_key_fingerprint", &self.server_key_fingerprint)
            .field("pairing_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /pair/v1/csr` body. It carries a commitment to the client nonce, never the nonce itself.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CsrRequest {
    pub pairing_token: String,
    /// Standard base64 of the PKCS#10 DER.
    pub csr_der: String,
    pub device_name: String,
    pub platform: String,
    /// base64url (no pad) of the 32-byte commitment.
    pub client_commitment: String,
}

impl std::fmt::Debug for CsrRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrRequest")
            .field("pairing_token", &"<redacted>")
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

impl CsrRequest {
    pub fn check_limits(&self) -> Result<(), ProtocolError> {
        let bad = |d| Err(ProtocolError::new(ErrorCode::ProtoInvalid, d));
        if self.pairing_token.len() > MAX_ID_BYTES {
            return bad("pairingToken too long");
        }
        if self.csr_der.len() > MAX_CSR_B64_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::ProtoTooLarge,
                "csrDer too long",
            ));
        }
        if self.device_name.len() > MAX_NAME_BYTES || !is_valid_name(&self.device_name) {
            return bad("deviceName invalid");
        }
        if !matches!(self.platform.as_str(), "ios" | "android") {
            return bad("platform invalid");
        }
        // Only the size is checked here; `bridge-security` does the strict decoding.
        if self.client_commitment.len() != B64URL_32_LEN {
            return bad("clientCommitment length");
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CsrResponse {
    pub pairing_id: String,
    /// base64url (no pad) of 32 random bytes, chosen after the commitment was stored.
    pub server_nonce: String,
}

impl std::fmt::Debug for CsrResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrResponse")
            .field("pairing_id", &self.pairing_id)
            .finish_non_exhaustive()
    }
}

/// `POST /pair/v1/reveal` body. The token goes in the header.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevealRequest {
    pub pairing_id: String,
    /// base64url (no pad) of the 32 committed bytes.
    pub client_nonce: String,
}

impl std::fmt::Debug for RevealRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealRequest")
            .field("pairing_id", &self.pairing_id)
            .finish_non_exhaustive()
    }
}

impl RevealRequest {
    pub fn check_limits(&self) -> Result<(), ProtocolError> {
        if self.pairing_id.len() > MAX_ID_BYTES || self.client_nonce.len() != B64URL_32_LEN {
            return Err(ProtocolError::new(
                ErrorCode::ProtoInvalid,
                "reveal field length",
            ));
        }
        Ok(())
    }
}

/// Confirms that the reveal was accepted. Always `{"status":"pending_approval"}`, also when an
/// accepted reveal is repeated later. Only [`StatusResponse`] reports progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealResponse {
    pub status: RevealStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevealStatus {
    PendingApproval,
}

/// `GET /pair/v1/status/{pairingId}` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatusResponse {
    /// `awaiting_reveal` | `pending_approval` | `approved` | `rejected`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Standard base64 DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_der: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_der: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingErrorBody {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(device_name: &str) -> CsrRequest {
        CsrRequest {
            pairing_token: "tok".into(),
            csr_der: "AAAA".into(),
            device_name: device_name.into(),
            platform: "ios".into(),
            client_commitment: "A".repeat(B64URL_32_LEN),
        }
    }

    /// A v1 request (`clientNonce`) is refused, also next to the new field.
    #[test]
    fn v1_csr_request_rejected() {
        let good = serde_json::to_value(req("phone")).unwrap();
        assert!(good.get("clientCommitment").is_some() && good.get("clientNonce").is_none());
        let parse = |v: &serde_json::Value| serde_json::from_value::<CsrRequest>(v.clone());
        assert!(parse(&good).is_ok());
        let mut v1 = good.clone();
        v1["clientNonce"] = good["clientCommitment"].clone();
        assert!(parse(&v1).is_err(), "both fields");
        v1.as_object_mut().unwrap().remove("clientCommitment");
        assert!(parse(&v1).is_err(), "only the old field");

        for len in [0, 42, 44] {
            let mut r = req("phone");
            r.client_commitment = "A".repeat(len);
            assert!(r.check_limits().is_err(), "length {len}");
        }
    }

    #[test]
    fn reveal_types_are_strict() {
        let n = "A".repeat(B64URL_32_LEN);
        let parse = |s: &str| serde_json::from_str::<RevealRequest>(s);
        let good = parse(&format!(r#"{{"pairingId":"p","clientNonce":"{n}"}}"#)).unwrap();
        assert!(good.check_limits().is_ok());
        for bad in [
            "{}".to_string(),
            "null".to_string(),
            r#"{"pairingId":"p"}"#.to_string(),
            format!(r#"{{"clientNonce":"{n}"}}"#),
            format!(r#"{{"pairingId":1,"clientNonce":"{n}"}}"#),
            format!(r#"{{"pairingId":"p","clientNonce":"{n}","pairingToken":"t"}}"#),
            format!(r#"{{"pairingId":"p","clientNonce":"{n}","clientNonce":"{n}"}}"#),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let long_id = RevealRequest {
            pairing_id: "p".repeat(MAX_ID_BYTES + 1),
            ..good.clone()
        };
        let short_nonce = RevealRequest {
            client_nonce: "A".repeat(B64URL_32_LEN - 1),
            ..good
        };
        assert!(long_id.check_limits().is_err() && short_nonce.check_limits().is_err());

        let ok = RevealResponse {
            status: RevealStatus::PendingApproval,
        };
        let json = r#"{"status":"pending_approval"}"#;
        assert_eq!(serde_json::to_string(&ok).unwrap(), json);
        assert_eq!(serde_json::from_str::<RevealResponse>(json).unwrap(), ok);
        for bad in [
            r#"{"status":"approved"}"#,
            r#"{"status":"pending_approval","sas":"1"}"#,
        ] {
            assert!(serde_json::from_str::<RevealResponse>(bad).is_err());
        }
    }

    #[test]
    fn debug_output_hides_tokens_and_nonces() {
        let secret = || "SECRET".to_string();
        let mut csr = req("phone");
        csr.pairing_token = secret();
        csr.client_commitment = secret();
        let response = CsrResponse {
            pairing_id: "p".into(),
            server_nonce: secret(),
        };
        let reveal = RevealRequest {
            pairing_id: "p".into(),
            client_nonce: secret(),
        };
        let out = format!("{csr:?} {response:?} {reveal:?}");
        assert!(!out.contains("SECRET"), "{out}");
    }

    #[test]
    fn device_name_plain_accepted() {
        assert!(req("Pixel 9").check_limits().is_ok());
        assert!(req("철수의 iPhone").check_limits().is_ok());
    }

    #[test]
    fn device_name_bidi_and_invisible_rejected() {
        for name in [
            "Alice\u{202E}enohPi",
            "a\u{2066}b\u{2069}",
            "zero\u{200B}width",
            "\u{FEFF}bom",
            "ctl\u{7}",
        ] {
            assert!(req(name).check_limits().is_err(), "{name:?}");
        }
    }

    #[test]
    fn device_name_shared_vectors() {
        for name in crate::text::tests::REJECTED {
            assert!(req(name).check_limits().is_err(), "{name:?}");
        }
        for name in crate::text::tests::ACCEPTED {
            assert!(req(name).check_limits().is_ok(), "{name:?}");
        }
    }
}
