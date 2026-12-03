//! Signed update manifest verification (anti-tamper, anti-rollback, anti-replay).
//!
//! Wire format (JSON): `{"keyId": "...", "manifest": base64(manifest JSON bytes),
//! "signature": base64(Ed25519 signature)}`. The signature covers
//! `"agettalk-update-manifest-v1\0" || manifest_bytes` (domain separated) and is verified with
//! `verify_strict` over the *raw bytes* before the manifest is parsed ("verify, then parse").
//!
//! Only public keys are embedded. The production key list is EMPTY until a release signing key
//! exists, which means every update is rejected (fail closed). The private key must never be in
//! this repository or in installers.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::rng::{b64std_decode, sha256};

pub const SIGNING_DOMAIN: &[u8] = b"agettalk-update-manifest-v1\0";
pub const PRODUCT: &str = "agettalk-bridge";
pub const MAX_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SIGNED_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct TrustedKey {
    pub key_id: &'static str,
    pub public_key: [u8; 32],
}

/// Embedded release verification keys. Intentionally empty: no release key has been created.
pub const PRODUCTION_UPDATE_KEYS: &[TrustedKey] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let mut part = || -> Option<u64> {
            let p = it.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if p.len() > 1 && p.starts_with('0') {
                return None;
            }
            p.parse().ok()
        };
        let v = Version(part()?, part()?, part()?);
        if it.next().is_some() {
            return None;
        }
        Some(v)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SignedManifestWire {
    key_id: String,
    manifest: String,
    signature: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub schema: u32,
    pub product: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub artifact_url: String,
    pub artifact_sha256: String,
    pub artifact_size: u64,
    pub counter: u64,
    pub min_version: String,
    pub expires_at: String,
    #[serde(default)]
    pub release_notes: Option<String>,
}

/// Local anti-rollback state. Persisted by `bridge-storage`, which refuses to lower any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateState {
    pub installed_version: Version,
    pub highest_counter: u64,
    pub floor_version: Version,
}

#[derive(Debug, Clone, Copy)]
pub struct Platform<'a> {
    pub os: &'a str,
    pub arch: &'a str,
}

impl Platform<'static> {
    pub fn current() -> Self {
        Platform {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    pub manifest: Manifest,
    pub version: Version,
    pub min_version: Version,
    sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("malformed signed manifest")]
    Malformed,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("bad signature")]
    BadSignature,
    #[error("manifest schema/product invalid")]
    InvalidManifest,
    #[error("manifest is for another platform")]
    WrongPlatform,
    #[error("manifest expired")]
    Expired,
    #[error("downgrade or same version")]
    Downgrade,
    #[error("version below rollback floor")]
    BelowFloor,
    #[error("counter not increasing (replay)")]
    Replay,
    #[error("artifact size mismatch")]
    SizeMismatch,
    #[error("artifact hash mismatch")]
    HashMismatch,
}

pub fn verify_manifest(
    signed_json: &[u8],
    trusted: &[TrustedKey],
    state: &UpdateState,
    platform: Platform<'_>,
    now: OffsetDateTime,
) -> Result<VerifiedManifest, UpdateError> {
    if signed_json.len() > MAX_SIGNED_MANIFEST_BYTES {
        return Err(UpdateError::Malformed);
    }
    let wire: SignedManifestWire =
        serde_json::from_slice(signed_json).map_err(|_| UpdateError::Malformed)?;
    let key = trusted
        .iter()
        .find(|k| k.key_id == wire.key_id)
        .ok_or(UpdateError::UnknownKey)?;
    let vk = VerifyingKey::from_bytes(&key.public_key).map_err(|_| UpdateError::UnknownKey)?;
    let manifest_bytes = b64std_decode(&wire.manifest).ok_or(UpdateError::Malformed)?;
    let sig_bytes = b64std_decode(&wire.signature).ok_or(UpdateError::Malformed)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| UpdateError::BadSignature)?;
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + manifest_bytes.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(&manifest_bytes);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| UpdateError::BadSignature)?;

    // Only now parse the signed content.
    let m: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| UpdateError::InvalidManifest)?;
    if m.schema != 1 || m.product != PRODUCT || !m.artifact_url.starts_with("https://") {
        return Err(UpdateError::InvalidManifest);
    }
    if m.os != platform.os || m.arch != platform.arch {
        return Err(UpdateError::WrongPlatform);
    }
    let expires =
        OffsetDateTime::parse(&m.expires_at, &Rfc3339).map_err(|_| UpdateError::InvalidManifest)?;
    if now >= expires {
        return Err(UpdateError::Expired);
    }
    let version = Version::parse(&m.version).ok_or(UpdateError::InvalidManifest)?;
    let min_version = Version::parse(&m.min_version).ok_or(UpdateError::InvalidManifest)?;
    if min_version > version {
        return Err(UpdateError::InvalidManifest);
    }
    if version <= state.installed_version {
        return Err(UpdateError::Downgrade);
    }
    if version < state.floor_version {
        return Err(UpdateError::BelowFloor);
    }
    if m.counter <= state.highest_counter {
        return Err(UpdateError::Replay);
    }
    if m.artifact_size == 0 || m.artifact_size > MAX_ARTIFACT_BYTES {
        return Err(UpdateError::InvalidManifest);
    }
    let sha: [u8; 32] = hex::decode(&m.artifact_sha256)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(UpdateError::InvalidManifest)?;
    Ok(VerifiedManifest {
        manifest: m,
        version,
        min_version,
        sha256: sha,
    })
}

/// Verify downloaded artifact bytes against the verified manifest. Must succeed before the
/// artifact is executed or installed.
pub fn verify_artifact(m: &VerifiedManifest, artifact: &[u8]) -> Result<(), UpdateError> {
    if artifact.len() as u64 != m.manifest.artifact_size {
        return Err(UpdateError::SizeMismatch);
    }
    if !bool::from(sha256(artifact).ct_eq(&m.sha256)) {
        return Err(UpdateError::HashMismatch);
    }
    Ok(())
}

/// New anti-rollback state after a successful install of `m`.
pub fn state_after_install(state: &UpdateState, m: &VerifiedManifest) -> UpdateState {
    UpdateState {
        installed_version: m.version,
        highest_counter: m.manifest.counter,
        floor_version: state.floor_version.max(m.min_version),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::b64std;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    // Test-only key derived from a fixed seed. NOT a release key.
    fn test_key(seed: u8) -> (SigningKey, TrustedKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let tk = TrustedKey {
            key_id: if seed == 1 { "test-1" } else { "test-2" },
            public_key: sk.verifying_key().to_bytes(),
        };
        (sk, tk)
    }

    const ARTIFACT: &[u8] = b"fake installer bytes";

    fn manifest(version: &str, counter: u64) -> serde_json::Value {
        json!({
            "schema": 1, "product": PRODUCT, "version": version, "os": "windows", "arch": "x86_64",
            "artifactUrl": "https://example.invalid/agettalk.msi",
            "artifactSha256": hex::encode(sha256(ARTIFACT)), "artifactSize": ARTIFACT.len(),
            "counter": counter, "minVersion": "0.1.0", "expiresAt": "2099-01-01T00:00:00Z"
        })
    }

    fn sign(sk: &SigningKey, key_id: &str, m: &serde_json::Value) -> Vec<u8> {
        let bytes = serde_json::to_vec(m).unwrap();
        let mut msg = SIGNING_DOMAIN.to_vec();
        msg.extend_from_slice(&bytes);
        let sig = sk.sign(&msg);
        serde_json::to_vec(&json!({"keyId": key_id, "manifest": b64std(&bytes), "signature": b64std(&sig.to_bytes())}))
            .unwrap()
    }

    const PLAT: Platform<'static> = Platform {
        os: "windows",
        arch: "x86_64",
    };

    fn state() -> UpdateState {
        UpdateState {
            installed_version: Version(1, 2, 0),
            highest_counter: 10,
            floor_version: Version(0, 1, 0),
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    #[test]
    fn valid_update_accepted_and_artifact_checked() {
        let (sk, tk) = test_key(1);
        let v = verify_manifest(
            &sign(&sk, "test-1", &manifest("1.3.0", 11)),
            &[tk],
            &state(),
            PLAT,
            now(),
        )
        .unwrap();
        verify_artifact(&v, ARTIFACT).unwrap();
        assert_eq!(
            verify_artifact(&v, b"fake installer byteZ").unwrap_err(),
            UpdateError::HashMismatch
        );
        assert_eq!(
            verify_artifact(&v, b"short").unwrap_err(),
            UpdateError::SizeMismatch
        );
    }

    /// SEC-UPD-01: tampered manifest / wrong key / no trusted keys.
    #[test]
    fn sec_upd_01_tamper_and_untrusted_key_rejected() {
        let (sk, tk) = test_key(1);
        let (sk2, _) = test_key(2);
        let signed = sign(&sk, "test-1", &manifest("1.3.0", 11));
        // Tamper: swap the manifest for a different one but keep the signature.
        let mut w: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        let mut evil = manifest("1.3.0", 11);
        evil["artifactUrl"] = json!("https://evil.invalid/x.msi");
        w["manifest"] = json!(b64std(&serde_json::to_vec(&evil).unwrap()));
        assert_eq!(
            verify_manifest(
                &serde_json::to_vec(&w).unwrap(),
                &[tk],
                &state(),
                PLAT,
                now()
            )
            .unwrap_err(),
            UpdateError::BadSignature
        );
        // Signed by an untrusted key but claiming the trusted key id.
        assert_eq!(
            verify_manifest(
                &sign(&sk2, "test-1", &manifest("1.3.0", 11)),
                &[tk],
                &state(),
                PLAT,
                now()
            )
            .unwrap_err(),
            UpdateError::BadSignature
        );
        assert_eq!(
            verify_manifest(
                &sign(&sk, "nope", &manifest("1.3.0", 11)),
                &[tk],
                &state(),
                PLAT,
                now()
            )
            .unwrap_err(),
            UpdateError::UnknownKey
        );
        // Production build: no embedded key => everything rejected.
        assert_eq!(
            verify_manifest(&signed, PRODUCTION_UPDATE_KEYS, &state(), PLAT, now()).unwrap_err(),
            UpdateError::UnknownKey
        );
    }

    /// SEC-UPD-02: validly signed older/same version is a downgrade.
    #[test]
    fn sec_upd_02_downgrade_rejected() {
        let (sk, tk) = test_key(1);
        for v in ["1.1.9", "1.2.0", "0.9.0"] {
            assert_eq!(
                verify_manifest(
                    &sign(&sk, "test-1", &manifest(v, 99)),
                    &[tk],
                    &state(),
                    PLAT,
                    now()
                )
                .unwrap_err(),
                UpdateError::Downgrade,
                "{v}"
            );
        }
        let mut st = state();
        st.floor_version = Version(2, 0, 0);
        assert_eq!(
            verify_manifest(
                &sign(&sk, "test-1", &manifest("1.5.0", 99)),
                &[tk],
                &st,
                PLAT,
                now()
            )
            .unwrap_err(),
            UpdateError::BelowFloor
        );
    }

    /// SEC-UPD-03: replay of an already-applied manifest, non-increasing counter, expiry.
    #[test]
    fn sec_upd_03_replay_counter_and_expiry() {
        let (sk, tk) = test_key(1);
        let signed = sign(&sk, "test-1", &manifest("1.3.0", 11));
        let v = verify_manifest(&signed, &[tk], &state(), PLAT, now()).unwrap();
        let st = state_after_install(&state(), &v);
        assert_eq!(
            verify_manifest(&signed, &[tk], &st, PLAT, now()).unwrap_err(),
            UpdateError::Downgrade
        );
        // Higher version but counter not increased.
        assert_eq!(
            verify_manifest(
                &sign(&sk, "test-1", &manifest("1.4.0", 11)),
                &[tk],
                &st,
                PLAT,
                now()
            )
            .unwrap_err(),
            UpdateError::Replay
        );
        let mut m = manifest("1.4.0", 12);
        m["expiresAt"] = json!("2020-01-01T00:00:00Z");
        assert_eq!(
            verify_manifest(&sign(&sk, "test-1", &m), &[tk], &st, PLAT, now()).unwrap_err(),
            UpdateError::Expired
        );
    }

    #[test]
    fn wrong_platform_and_schema_rejected() {
        let (sk, tk) = test_key(1);
        let signed = sign(&sk, "test-1", &manifest("1.3.0", 11));
        let mac = Platform {
            os: "macos",
            arch: "aarch64",
        };
        assert_eq!(
            verify_manifest(&signed, &[tk], &state(), mac, now()).unwrap_err(),
            UpdateError::WrongPlatform
        );
        let mut m = manifest("1.3.0", 11);
        m["autoRun"] = json!(true);
        assert_eq!(
            verify_manifest(&sign(&sk, "test-1", &m), &[tk], &state(), PLAT, now()).unwrap_err(),
            UpdateError::InvalidManifest
        );
        let mut m = manifest("1.3.0", 11);
        m["artifactUrl"] = json!("http://plain.invalid/x");
        assert_eq!(
            verify_manifest(&sign(&sk, "test-1", &m), &[tk], &state(), PLAT, now()).unwrap_err(),
            UpdateError::InvalidManifest
        );
    }

    #[test]
    fn version_parse_strict() {
        assert_eq!(Version::parse("1.2.3"), Some(Version(1, 2, 3)));
        for bad in [
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.-3",
            "1.2.3-beta",
            "",
            "a.b.c",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }
}
