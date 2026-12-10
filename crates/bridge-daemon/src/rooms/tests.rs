//! Short critical tests of the daemon's SSH/DB room state (S5-1), with real stores below
//! `AGETTALK_TEST_ROOT`: the host-key flow, key import, approval-key enrollment and what a
//! device revocation does to approval keys. Each also restarts the bridge, so what is shown is
//! what is on disk.

use std::time::Duration;

use bridge_remote::hostkey::{HostKey, HostKeyVerdict};
use bridge_security::registry::DeviceRecord;
use bridge_storage::test_support::TestRoot;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};
use time::OffsetDateTime;

use super::test_keys::{
    ENCRYPTED_ED25519, ENCRYPTED_ED25519_2, ENCRYPTED_ED25519_2_FINGERPRINT,
    ENCRYPTED_ED25519_FINGERPRINT, ENCRYPTED_RSA, PLAIN_ED25519,
};
use super::*;
use crate::{Bridge, BridgeConfig, BridgeHandle};
use bridge_rooms::profile::profile_digest_with;

/// A private folder below `AGETTALK_TEST_ROOT`, deleted at the end.
pub(crate) fn scratch_dir() -> TestRoot {
    TestRoot::new()
}

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .expect("timed out")
}

fn config(root: &TestRoot) -> BridgeConfig {
    BridgeConfig {
        data_dir: Some(root.data()),
        record_root: Some(root.record_root()),
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        ..BridgeConfig::default()
    }
}

async fn start(root: &TestRoot) -> BridgeHandle {
    within(Bridge::start(config(root))).await.unwrap()
}

/// A clean shutdown, so that the next start opens the same store.
async fn restart(root: &TestRoot, h: BridgeHandle) -> BridgeHandle {
    within(h.shutdown()).await;
    drop(h);
    start(root).await
}

async fn change(h: &BridgeHandle, request: ChangeRequest) -> Result<ChangeDone, ChangeError> {
    within(h.config_change(request)).await
}

fn device(id: &str) -> DeviceRecord {
    let now = OffsetDateTime::now_utc();
    DeviceRecord {
        device_id: id.into(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "0a".into(),
        not_after: now + time::Duration::days(30),
        registered_at: now,
        revoked_at: None,
        permissions: Default::default(),
        device_spki_fingerprint: None,
    }
}

fn records(h: &BridgeHandle) -> RoomsRecords {
    h.rooms().lock().unwrap().records().clone()
}

/// Host key: unknown → pending (on disk) → a wrong fingerprint changes nothing → the right one
/// trusts it → trusted after a restart; a different key is then a mismatch and never pending.
#[tokio::test]
async fn a_pending_host_key_is_trusted_only_by_its_full_fingerprint() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let key = HostKey {
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
    };
    let store = h.host_key_store();
    assert_eq!(
        store.check("Host.Example", 22, &key),
        HostKeyVerdict::Unknown
    );
    assert!(store.record_pending("Host.Example", 22, &key));
    // Its save runs on its own, and a shutdown waits for it: a restart shows it on disk.
    let h = restart(&root, h).await;
    let pending: Vec<HostKeyRecord> = records(&h).host_keys.into_values().collect();
    assert_eq!(pending.len(), 1);
    assert!(!pending[0].trusted && pending[0].host == "host.example");
    let store = h.host_key_store();
    assert_eq!(
        store.check("host.example", 22, &key),
        HostKeyVerdict::Unknown
    );

    let before = records(&h);
    for wrong in [
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV",
        "SHA256:47DEQpj8",
    ] {
        let refused = change(
            &h,
            ChangeRequest::HostKeyApprove {
                host: "host.example".into(),
                port: 22,
                fingerprint: wrong.into(),
            },
        )
        .await;
        assert_eq!(refused, Err(ChangeError::FingerprintMismatch), "{wrong}");
    }
    let other_port = ChangeRequest::HostKeyApprove {
        host: "host.example".into(),
        port: 2222,
        fingerprint: key.fingerprint.clone(),
    };
    assert_eq!(change(&h, other_port).await, Err(ChangeError::NotPending));
    assert_eq!(records(&h), before, "a refusal changes nothing");
    assert_eq!(
        store.check("host.example", 22, &key),
        HostKeyVerdict::Unknown
    );

    let done = change(
        &h,
        ChangeRequest::HostKeyApprove {
            host: "HOST.example".into(),
            port: 22,
            fingerprint: key.fingerprint.clone(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(done.outcome, ChangeOutcome::HostKeyApproved(ref k) if k.trusted));
    assert_eq!(
        store.check("host.example", 22, &key),
        HostKeyVerdict::Trusted
    );
    let h = restart(&root, h).await;
    let store = h.host_key_store();
    assert_eq!(
        store.check("host.example", 22, &key),
        HostKeyVerdict::Trusted
    );
    assert_eq!(store.trusted("host.example", 22), vec![key.clone()]);
    let changed = HostKey {
        fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        ..key.clone()
    };
    assert_eq!(
        store.check("host.example", 22, &changed),
        HostKeyVerdict::Mismatch
    );
    assert!(store.record_pending("host.example", 22, &changed));
    assert!(
        records(&h).host_keys.values().all(|k| k.trusted),
        "a changed key is never pending"
    );
    // Forget: nothing is trusted any more, also after a restart.
    let forget = || ChangeRequest::HostKeyForget {
        host: "host.example".into(),
        port: 22,
    };
    change(&h, forget()).await.unwrap();
    assert_eq!(
        store.check("host.example", 22, &key),
        HostKeyVerdict::Unknown
    );
    assert_eq!(change(&h, forget()).await, Err(ChangeError::NotFound));
    let h = restart(&root, h).await;
    assert!(records(&h).host_keys.is_empty());
    within(h.shutdown()).await;
}

/// Only an encrypted OpenSSH ed25519/ecdsa key is imported, as the file was; a plaintext key,
/// RSA and anything else are refused and change nothing.
#[tokio::test]
async fn only_encrypted_supported_keys_are_imported() {
    let root = TestRoot::new();
    let files = TestRoot::new();
    let h = start(&root).await;
    let import = |name: &str, text: &str| {
        let path = files.path().join(name);
        std::fs::write(&path, text).unwrap();
        ChangeRequest::SshKeyImport {
            name: name.into(),
            path,
        }
    };
    let before = records(&h);
    for (name, text, refusal) in [
        ("plain", PLAIN_ED25519, ChangeError::KeyNotEncrypted),
        ("rsa", ENCRYPTED_RSA, ChangeError::KeyUnsupported),
        ("garbage", "not a key", ChangeError::KeyUnsupported),
    ] {
        assert_eq!(change(&h, import(name, text)).await, Err(refusal), "{name}");
    }
    let missing = ChangeRequest::SshKeyImport {
        name: "none".into(),
        path: files.path().join("missing"),
    };
    assert_eq!(change(&h, missing).await, Err(ChangeError::FileUnreadable));
    assert_eq!(records(&h), before, "a refusal changes nothing");

    let done = change(&h, import("ops", ENCRYPTED_ED25519)).await.unwrap();
    let ChangeOutcome::SshKeyImported(meta) = done.outcome else {
        panic!("{done:?}");
    };
    assert_eq!(meta.fingerprint, ENCRYPTED_ED25519_FINGERPRINT);
    assert_eq!(meta.algorithm, "ssh-ed25519");
    assert_eq!(
        change(&h, import("again", ENCRYPTED_ED25519)).await,
        Err(ChangeError::AlreadyExists)
    );
    let h = restart(&root, h).await;
    let keys = records(&h).ssh_keys;
    assert_eq!(keys.len(), 1);
    assert_eq!(
        keys[&meta.key_id].blob,
        ENCRYPTED_ED25519.as_bytes(),
        "the file as it was"
    );
    within(h.shutdown()).await;
}

/// The proof of possession of an approval key, as the phone makes it.
fn enroll_request(device_id: &str, key: &KeyPair, bridge_id: &str) -> ChangeRequest {
    let spki = key.subject_public_key_info();
    let input = bridge_rooms::challenge::enrollment_pop_input(bridge_id, device_id, &spki).unwrap();
    ChangeRequest::ApprovalKeyEnroll {
        device_id: device_id.into(),
        spki_der: spki,
        pop_signature: key.sign(&input).unwrap(),
    }
}

async fn enroll(h: &BridgeHandle, device_id: &str, key: &KeyPair) -> (String, String) {
    let request = enroll_request(device_id, key, h.bridge_id());
    match change(h, request).await.unwrap().outcome {
        ChangeOutcome::ApprovalKeyEnrolled {
            key_fingerprint,
            code,
        } => (key_fingerprint, code),
        other => panic!("{other:?}"),
    }
}

fn approve(device_id: &str, key_fingerprint: &str, code: &str) -> ChangeRequest {
    ChangeRequest::ApprovalKeyApprove {
        device_id: device_id.into(),
        key_fingerprint: key_fingerprint.into(),
        code: Sas::new(code).unwrap(),
    }
}

fn state_of(h: &BridgeHandle, device_id: &str) -> Vec<ApprovalKeyState> {
    records(h)
        .approval_keys
        .values()
        .filter(|k| k.device_id == device_id)
        .map(|k| k.state)
        .collect()
}

/// Enrollment is pending until the owner types the code the phone shows: a wrong code changes
/// nothing, the right one approves it, and it stays approved after a restart.
#[tokio::test]
async fn an_approval_key_is_approved_only_with_its_code() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let id = "11111111-1111-4111-8111-111111111111";
    within(h.seed_device(device(id))).await.unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    // Unknown device, or a proof for another device: refused.
    assert_eq!(
        change(
            &h,
            enroll_request("22222222-2222-4222-8222-222222222222", &key, h.bridge_id())
        )
        .await,
        Err(ChangeError::NotFound)
    );
    let mut forged = enroll_request(id, &key, "another-bridge");
    if let ChangeRequest::ApprovalKeyEnroll { device_id, .. } = &mut forged {
        *device_id = id.into();
    }
    assert_eq!(change(&h, forged).await, Err(ChangeError::KeyUnsupported));
    let (fingerprint, code) = enroll(&h, id, &key).await;
    assert_eq!(code.len(), 6);
    assert_eq!(state_of(&h, id), [ApprovalKeyState::Pending]);
    assert!(
        h.rooms().lock().unwrap().approval_key(id).is_none(),
        "pending is not usable"
    );

    let before = records(&h);
    let wrong = if code == "000000" { "000001" } else { "000000" };
    assert_eq!(
        change(&h, approve(id, &fingerprint, wrong)).await,
        Err(ChangeError::CodeMismatch)
    );
    assert_eq!(
        change(&h, approve(id, "sha256:not-this-key", &code)).await,
        Err(ChangeError::NotFound)
    );
    assert_eq!(records(&h), before, "a refusal changes nothing");

    change(&h, approve(id, &fingerprint, &code)).await.unwrap();
    assert_eq!(state_of(&h, id), [ApprovalKeyState::Approved]);
    assert_eq!(
        change(&h, approve(id, &fingerprint, &code)).await,
        Err(ChangeError::NotFound),
        "only a pending key is approved"
    );
    let h = restart(&root, h).await;
    assert_eq!(state_of(&h, id), [ApprovalKeyState::Approved]);
    let usable = h.rooms().lock().unwrap().approval_key(id).unwrap();
    assert_eq!(usable.key.fingerprint(), fingerprint);
    // Revoking the key on the PC removes it.
    let revoke = ChangeRequest::ApprovalKeyRevoke {
        device_id: id.into(),
        key_fingerprint: fingerprint.clone(),
    };
    change(&h, revoke).await.unwrap();
    assert!(state_of(&h, id).is_empty());
    within(h.shutdown()).await;
}

/// Revoking a device makes its approval keys unusable at once and removes them from disk; other
/// devices keep theirs.
#[tokio::test]
async fn revoking_a_device_invalidates_its_approval_keys() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let (a, b) = (
        "33333333-3333-4333-8333-333333333333",
        "44444444-4444-4444-8444-444444444444",
    );
    for id in [a, b] {
        within(h.seed_device(device(id))).await.unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let (fingerprint, code) = enroll(&h, id, &key).await;
        change(&h, approve(id, &fingerprint, &code)).await.unwrap();
    }
    assert!(h.rooms().lock().unwrap().approval_key(a).is_some());
    let applied = h.begin_revoke(a).unwrap();
    // At once, before the save.
    assert!(h.rooms().lock().unwrap().approval_key(a).is_none());
    assert!(h.rooms().lock().unwrap().approval_key(b).is_some());
    within(applied.saved()).await.unwrap();
    // A revoked device can't enroll again.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        change(&h, enroll_request(a, &key, h.bridge_id())).await,
        Err(ChangeError::NotFound)
    );
    let h = restart(&root, h).await;
    assert!(state_of(&h, a).is_empty(), "gone from disk too");
    assert_eq!(state_of(&h, b), [ApprovalKeyState::Approved]);
    within(h.shutdown()).await;
}

/// Never saves: a pending host key that stays in memory only (the save was busy or failed).
struct NoSave;

impl PendingSaver for NoSave {
    fn save_pending(&self, _record: HostKeyRecord) {}
}

fn key_n(n: u8) -> HostKey {
    HostKey {
        algorithm: "ssh-ed25519".into(),
        fingerprint: format!("SHA256:{n:0>43}"),
    }
}

/// S5-1 review #1: approving or forgetting a pending key that never reached the disk works
/// (the store would refuse to remove a row it doesn't have), and the approval is on disk.
#[tokio::test]
async fn an_unsaved_pending_host_key_can_be_approved_and_forgotten() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let store = DaemonHostKeys::new(h.rooms().clone(), Arc::new(NoSave));
    assert!(store.record_pending("a.example", 22, &key_n(1)));
    assert!(store.record_pending("b.example", 22, &key_n(2)));
    change(
        &h,
        ChangeRequest::HostKeyApprove {
            host: "a.example".into(),
            port: 22,
            fingerprint: key_n(1).fingerprint,
        },
    )
    .await
    .unwrap();
    change(
        &h,
        ChangeRequest::HostKeyForget {
            host: "b.example".into(),
            port: 22,
        },
    )
    .await
    .unwrap();
    let h = restart(&root, h).await;
    let keys: Vec<HostKeyRecord> = records(&h).host_keys.into_values().collect();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].trusted && keys[0].host == "a.example");
    within(h.shutdown()).await;
}

/// S5-1 review #2: a server that shows a new key on every connection replaces its pending key
/// at most once per hold time, and the pending saves (coalesced, a slot class of their own)
/// never take the slots of the PC's changes or of pairing approvals.
#[tokio::test]
async fn a_rotating_host_key_cannot_crowd_out_other_saves() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let store = h.host_key_store();
    assert!(store.record_pending("rot.example", 22, &key_n(1)));
    for n in 2..40 {
        assert!(
            !store.record_pending("rot.example", 22, &key_n(n)),
            "rotation is throttled"
        );
    }
    // Many endpoints at once: at most one save runs, and a PC change is still admitted.
    for port in 1000..1060u16 {
        let _ = store.record_pending("many.example", port, &key_n(1));
    }
    for _ in 0..4 {
        let spec = bridge_rooms::profile::ProfileSpec {
            kind: RoomKind::Ssh,
            env_label: EnvLabel::Development,
            target: RoomTarget::Ssh(Endpoint::new("u", "pc.example", 22).unwrap()),
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: false,
            registered_logs: Vec::new(),
            db_channel_binding: Default::default(),
            db_tls: None,
        };
        let input = ProfileInput {
            spec,
            dialect: None,
            tls: TlsInput::None,
            tls_server_name: None,
        };
        change(&h, ChangeRequest::ProfileCreate(input))
            .await
            .unwrap();
    }
    let pending = records(&h)
        .host_keys
        .into_values()
        .filter(|k| k.host == "rot.example")
        .collect::<Vec<_>>();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].fingerprint, key_n(1).fingerprint);
    within(h.shutdown()).await;
}

/// Wrong six-digit codes: after five, even the right code is refused until the phone enrolls
/// again (a new nonce and code).
#[tokio::test]
async fn wrong_approval_codes_are_limited() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let id = "33333333-3333-4333-8333-333333333333";
    within(h.seed_device(device(id))).await.unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let (fingerprint, code) = enroll(&h, id, &key).await;
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for _ in 0..MAX_CODE_FAILURES {
        assert_eq!(
            change(&h, approve(id, &fingerprint, wrong)).await,
            Err(ChangeError::CodeMismatch)
        );
    }
    assert_eq!(
        change(&h, approve(id, &fingerprint, &code)).await,
        Err(ChangeError::TooMany)
    );
    let (fingerprint, code) = enroll(&h, id, &key).await;
    change(&h, approve(id, &fingerprint, &code)).await.unwrap();
    within(h.shutdown()).await;
}

// ------------------------------------------------------------------ S5-1 review follow-ups

fn pg_input(binding: DbChannelBinding, read_only: bool) -> ProfileInput {
    ProfileInput {
        spec: ProfileSpec {
            kind: RoomKind::Db,
            env_label: EnvLabel::Development,
            target: RoomTarget::Db {
                endpoint: Endpoint::new("ro", "db.example", 5432).unwrap(),
                database: "shop".into(),
                tunnel: None,
            },
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only,
            registered_logs: Vec::new(),
            db_channel_binding: binding,
            db_tls: None,
        },
        dialect: Some(DbDialect::Postgres),
        tls: TlsInput::None,
        tls_server_name: None,
    }
}

fn ssh_spec(key_id: Option<String>) -> ProfileSpec {
    ProfileSpec {
        kind: RoomKind::Ssh,
        env_label: EnvLabel::Development,
        target: RoomTarget::Ssh(Endpoint::new("u", "pc.example", 22).unwrap()),
        auth_method: if key_id.is_some() {
            AuthMethod::Key
        } else {
            AuthMethod::Password
        },
        key_id,
        read_only: false,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    }
}

fn ssh_input(key_id: Option<String>) -> ProfileInput {
    ProfileInput {
        spec: ssh_spec(key_id),
        dialect: None,
        tls: TlsInput::None,
        tls_server_name: None,
    }
}

fn created(done: ChangeDone) -> String {
    match done.outcome {
        ChangeOutcome::ProfileCreated(id) => id,
        other => panic!("{other:?}"),
    }
}

/// A relaxed PostgreSQL channel binding is stored, survives a restart with its digest, and is
/// absent from the record (and the digest) when it is the default.
#[tokio::test]
async fn channel_binding_round_trips_through_the_store() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let create = |b| ChangeRequest::ProfileCreate(pg_input(b, false));
    let relaxed = created(
        change(&h, create(DbChannelBinding::IfOffered))
            .await
            .unwrap(),
    );
    let strict = created(
        change(&h, create(DbChannelBinding::Required))
            .await
            .unwrap(),
    );
    // Relaxing a MySQL profile is refused.
    let mut mysql = pg_input(DbChannelBinding::IfOffered, false);
    mysql.dialect = Some(DbDialect::MySql);
    assert_eq!(
        change(&h, ChangeRequest::ProfileCreate(mysql)).await,
        Err(ChangeError::InvalidProfile)
    );
    let h = restart(&root, h).await;
    let r = records(&h);
    assert_eq!(
        r.profiles[&relaxed].db_channel_binding.as_deref(),
        Some("ifOffered")
    );
    assert_eq!(
        r.profiles[&strict].db_channel_binding, None,
        "the default is not written"
    );
    {
        let g = h.rooms().lock().unwrap();
        let p = g.profiles().get(&relaxed).unwrap();
        assert_eq!(p.db_channel_binding(), DbChannelBinding::IfOffered);
        assert_eq!(p.digest(), r.profiles[&relaxed].digest);
        let s = g.profiles().get(&strict).unwrap();
        assert_eq!(s.db_channel_binding(), DbChannelBinding::Required);
        let mut relaxed_copy = s.spec().clone();
        relaxed_copy.db_channel_binding = DbChannelBinding::IfOffered;
        assert_ne!(
            profile_digest_with(&strict, &relaxed_copy, Some(DbDialect::Postgres)).unwrap(),
            s.digest(),
            "a relaxed binding is bound into the digest"
        );
    }
    within(h.shutdown()).await;
}

/// A bridge whose store, once armed, reports the next commit as failed after it was committed
/// and then can't reopen to check it: the daemon can't know the outcome of that write. The next
/// request reopens the store normally.
async fn unknown_write_bridge(
    root: &TestRoot,
) -> (BridgeHandle, Arc<std::sync::atomic::AtomicBool>) {
    use bridge_storage::FaultPoint;
    use std::sync::atomic::{AtomicBool, Ordering};
    let armed = Arc::new(AtomicBool::new(false));
    let reopen = Arc::new(AtomicBool::new(false));
    let arm = armed.clone();
    let h = within(Bridge::start_with_store(config(root), |o| {
        o.fault_hook = Some(Arc::new(move |p| {
            let fail = match p {
                FaultPoint::AfterCommit => arm.swap(false, Ordering::SeqCst),
                FaultPoint::Reopen => reopen.swap(false, Ordering::SeqCst),
                _ => false,
            };
            if fail && p == FaultPoint::AfterCommit {
                reopen.store(true, Ordering::SeqCst);
            }
            if fail {
                return Err(std::io::Error::other("injected: outcome unknown"));
            }
            Ok(())
        }));
    }))
    .await
    .unwrap();
    (h, armed)
}

/// An update that only narrows a profile (read-only on, binding back to `required`) stays in
/// effect when its write's outcome is unknown; one that loosens does not.
#[tokio::test]
async fn a_narrowing_update_stays_in_effect_after_an_unknown_write() {
    use std::sync::atomic::Ordering;
    let root = TestRoot::new();
    let (h, armed) = unknown_write_bridge(&root).await;
    let create = ChangeRequest::ProfileCreate(pg_input(DbChannelBinding::IfOffered, false));
    let id = created(change(&h, create).await.unwrap());
    let profile = |h: &BridgeHandle| {
        let g = h.rooms().lock().unwrap();
        let p = g.profiles().get(&id).unwrap();
        (p.read_only(), p.db_channel_binding())
    };

    armed.store(true, Ordering::SeqCst);
    let narrow = pg_input(DbChannelBinding::Required, true);
    let r = change(&h, ChangeRequest::ProfileUpdate(id.clone(), narrow)).await;
    assert!(matches!(r, Err(ChangeError::SaveUnknown(_))), "{r:?}");
    assert_eq!(profile(&h), (true, DbChannelBinding::Required), "narrowed");

    armed.store(true, Ordering::SeqCst);
    let loose = pg_input(DbChannelBinding::IfOffered, false);
    let r = change(&h, ChangeRequest::ProfileUpdate(id.clone(), loose)).await;
    assert!(matches!(r, Err(ChangeError::SaveUnknown(_))), "{r:?}");
    assert_eq!(
        profile(&h),
        (true, DbChannelBinding::Required),
        "a loosening update is not in effect unsaved"
    );
    within(h.shutdown()).await;
}

/// An enabled profile whose SSH key is not loaded is not used. A key that an enabled profile
/// names can't be removed; once the profile is disabled it can (L4), and the disabled profile
/// still loads after a restart without it.
#[tokio::test]
async fn dangling_key_ids_are_refused() {
    // At load.
    let mut reg = ProfileRegistry::new();
    let id = reg.create(ssh_spec(Some("key-x".into()))).unwrap();
    let mut records = RoomsRecords::default();
    records
        .profiles
        .insert(id.clone(), record_of(reg.get(&id).unwrap()));
    let state = RoomsState::load(records.clone(), &[], "bridge");
    assert!(state.profiles().get(&id).is_none(), "dangling key id");
    assert!(state.records().profiles.is_empty());
    records.ssh_keys.insert(
        "key-x".into(),
        bridge_storage::rooms::SshKeyRecord {
            key_id: "key-x".into(),
            name: "ops".into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: ENCRYPTED_ED25519_FINGERPRINT.into(),
            cipher: "aes256-ctr".into(),
            imported_at: "2026-12-03T00:00:00Z".into(),
            blob: ENCRYPTED_ED25519.as_bytes().to_vec(),
        },
    );
    let state = RoomsState::load(records, &[], "bridge");
    assert!(state.profiles().get(&id).is_some(), "with its key");

    // A disabled profile still holds on to its key.
    let root = TestRoot::new();
    let files = TestRoot::new();
    let h = start(&root).await;
    let path = files.path().join("ops");
    std::fs::write(&path, ENCRYPTED_ED25519).unwrap();
    let import = ChangeRequest::SshKeyImport {
        name: "ops".into(),
        path,
    };
    let done = change(&h, import).await.unwrap();
    let ChangeOutcome::SshKeyImported(meta) = done.outcome else {
        panic!("{done:?}");
    };
    let create = ChangeRequest::ProfileCreate(ssh_input(Some(meta.key_id.clone())));
    let id = created(change(&h, create).await.unwrap());
    {
        let keys = h.rooms().lock().unwrap().ssh_keys();
        assert!(keys[0].in_use);
        assert_eq!(keys[0].profiles, vec![id.clone()], "the impact is shown");
        assert_eq!(keys[0].active_sessions, 0);
    }
    assert_eq!(
        change(&h, ChangeRequest::SshKeyRemove(meta.key_id.clone())).await,
        Err(ChangeError::KeyInUse)
    );
    change(&h, ChangeRequest::ProfileDisable(id.clone()))
        .await
        .unwrap();
    change(&h, ChangeRequest::SshKeyRemove(meta.key_id.clone()))
        .await
        .unwrap();
    let h = restart(&root, h).await;
    assert!(h.rooms().lock().unwrap().records().ssh_keys.is_empty());
    let enabled = h
        .rooms()
        .lock()
        .unwrap()
        .profiles()
        .get(&id)
        .expect("the disabled profile still loads")
        .is_enabled();
    assert!(!enabled);
    within(h.shutdown()).await;
}

/// L4: a key is replaced under the same id (new file, new fingerprint): profiles keep naming it,
/// the PC sees the new fingerprint, a key that another id already holds is refused, and a
/// missing id is `NotFound`. After a restart the new file is what is stored.
#[tokio::test]
async fn a_key_is_replaced_under_the_same_id() {
    let root = TestRoot::new();
    let files = TestRoot::new();
    let h = start(&root).await;
    let write = |name: &str, text: &str| {
        let path = files.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let done = change(
        &h,
        ChangeRequest::SshKeyImport {
            name: "ops".into(),
            path: write("ops", ENCRYPTED_ED25519),
        },
    )
    .await
    .unwrap();
    let ChangeOutcome::SshKeyImported(meta) = done.outcome else {
        panic!("{done:?}");
    };
    let create = ChangeRequest::ProfileCreate(ssh_input(Some(meta.key_id.clone())));
    let id = created(change(&h, create).await.unwrap());
    assert_eq!(
        change(
            &h,
            ChangeRequest::SshKeyReplace {
                key_id: "key-none".into(),
                path: write("new", ENCRYPTED_ED25519_2),
            },
        )
        .await,
        Err(ChangeError::NotFound)
    );
    assert_eq!(
        change(
            &h,
            ChangeRequest::SshKeyReplace {
                key_id: meta.key_id.clone(),
                path: write("plain", PLAIN_ED25519),
            },
        )
        .await,
        Err(ChangeError::KeyNotEncrypted)
    );
    let done = change(
        &h,
        ChangeRequest::SshKeyReplace {
            key_id: meta.key_id.clone(),
            path: write("new", ENCRYPTED_ED25519_2),
        },
    )
    .await
    .unwrap();
    let ChangeOutcome::SshKeyImported(new) = done.outcome else {
        panic!("{done:?}");
    };
    assert_eq!(new.key_id, meta.key_id);
    assert_eq!(new.name, "ops");
    assert_eq!(new.fingerprint, ENCRYPTED_ED25519_2_FINGERPRINT);
    assert_eq!(new.profiles, vec![id.clone()]);
    // The first key again, now as a second id: refused (one key, one id).
    let done = change(
        &h,
        ChangeRequest::SshKeyImport {
            name: "old".into(),
            path: write("old", ENCRYPTED_ED25519),
        },
    )
    .await
    .unwrap();
    let ChangeOutcome::SshKeyImported(other) = done.outcome else {
        panic!("{done:?}");
    };
    assert_eq!(
        change(
            &h,
            ChangeRequest::SshKeyReplace {
                key_id: other.key_id.clone(),
                path: write("dup", ENCRYPTED_ED25519_2),
            },
        )
        .await,
        Err(ChangeError::AlreadyExists)
    );
    let h = restart(&root, h).await;
    let keys = records(&h).ssh_keys;
    assert_eq!(
        keys[&meta.key_id].fingerprint,
        ENCRYPTED_ED25519_2_FINGERPRINT
    );
    assert_eq!(keys[&meta.key_id].blob, ENCRYPTED_ED25519_2.as_bytes());
    assert!(
        h.rooms()
            .lock()
            .unwrap()
            .profiles()
            .get(&id)
            .unwrap()
            .is_enabled()
    );
    within(h.shutdown()).await;
}

fn pending_key(device_id: &str, enrolled_at: OffsetDateTime) -> ApprovalKeyRecord {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    ApprovalKeyRecord {
        device_id: device_id.into(),
        spki: key.subject_public_key_info(),
        state: ApprovalKeyState::Pending,
        code_nonce: [1; 32],
        enrolled_at: enrolled_at.format(&Rfc3339).unwrap(),
    }
}

/// Pending approval keys expire after `PENDING_APPROVAL_TTL`: dropped at load and before the
/// next list or change, and their rows (and those of devices that are gone) are removed from
/// disk with the next change, idempotently.
#[test]
fn pending_approval_keys_expire() {
    let id = "55555555-5555-4555-8555-555555555555";
    let gone = "66666666-6666-4666-8666-666666666666";
    let now = OffsetDateTime::now_utc();
    let old = pending_key(id, now - time::Duration::hours(25));
    let fresh = pending_key(id, now);
    let orphan = pending_key(gone, now);
    let mut records = RoomsRecords::default();
    for k in [&old, &fresh, &orphan] {
        records.approval_keys.insert(k.row_id(), k.clone());
    }
    let rooms = Rooms::new(RoomsState::load(records, &[device(id)], "bridge"));
    let kept: Vec<String> = rooms
        .lock()
        .unwrap()
        .records()
        .approval_keys
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        kept,
        [fresh.row_id()],
        "expired and orphaned keys are not used"
    );
    // A day later the fresh one is gone too (as on the PC's list).
    let later = now + PENDING_APPROVAL_TTL + time::Duration::minutes(1);
    rooms.lock().unwrap().purge_expired_pending(later);
    assert!(rooms.lock().unwrap().records().approval_keys.is_empty());
    assert_eq!(rooms.lock().unwrap().stale_approval_rows.len(), 3);
    // The next change removes the three rows from disk, first.
    let create = ChangeRequest::ProfileCreate(ssh_input(None));
    let plan = rooms.plan(create, &FileInput::None, &|_| true).unwrap();
    let purged = plan
        .ops
        .iter()
        .take_while(|op| matches!(op, RoomsOp::Purge(RoomsKind::ApprovalKey, _)))
        .count();
    assert_eq!(purged, 3);
    rooms.apply(plan, &|_| true);
    assert!(rooms.lock().unwrap().stale_approval_rows.is_empty());
}

/// Revocation racing an approval: once the revocation is in effect (in memory, before its save
/// reaches the store), an approval planned earlier doesn't take the key and a new one is
/// refused; nothing brings the key back after a restart.
#[tokio::test]
async fn an_approval_racing_a_revocation_never_brings_the_key_back() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let id = "77777777-7777-4777-8777-777777777777";
    within(h.seed_device(device(id))).await.unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let (fingerprint, code) = enroll(&h, id, &key).await;
    let early = h
        .rooms()
        .plan(approve(id, &fingerprint, &code), &FileInput::None, &|_| {
            true
        })
        .unwrap();
    let pause = h.hooks().pause_next(crate::HookPoint::RevocationSave);
    let revoking = h.begin_revoke(id).unwrap();
    within(pause.reached).await.unwrap();
    h.rooms().apply(early, &|_| false);
    assert!(h.rooms().lock().unwrap().approval_key(id).is_none());
    assert_eq!(
        change(&h, approve(id, &fingerprint, &code)).await,
        Err(ChangeError::NotFound)
    );
    drop(pause.release);
    within(revoking.saved()).await.unwrap();
    let h = restart(&root, h).await;
    assert!(state_of(&h, id).is_empty(), "nothing on disk");
    within(h.shutdown()).await;
}

fn room_create(device: &str, profile: &str, n: usize) -> ChangeRequest {
    ChangeRequest::RoomCreate {
        device_id: device.into(),
        room_id: format!("room-{n:032x}"),
        spec: bridge_rooms::room::RoomSpec {
            profile_id: profile.into(),
            name: format!("room {n}"),
            strict: false,
        },
    }
}

/// S5-2 review #3: one device can make at most [`MAX_ROOMS_PER_DEVICE`] rooms (another device
/// still can). A room is deleted only by its creator (another device's request looks like no
/// room) or on the PC, with a `roomDeleted` entry in the same commit; it stays gone after a
/// restart, and the freed place can be used again.
#[tokio::test]
async fn rooms_are_capped_per_device_and_deleted_only_by_their_creator() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let (a, b) = (
        "88888888-8888-4888-8888-888888888888",
        "99999999-9999-4999-8999-999999999999",
    );
    within(h.seed_device(device(a))).await.unwrap();
    within(h.seed_device(device(b))).await.unwrap();
    let profile = created(
        change(&h, ChangeRequest::ProfileCreate(ssh_input(None)))
            .await
            .unwrap(),
    );
    for n in 0..MAX_ROOMS_PER_DEVICE {
        change(&h, room_create(a, &profile, n)).await.unwrap();
    }
    assert_eq!(
        change(&h, room_create(a, &profile, 100)).await,
        Err(ChangeError::TooMany)
    );
    change(&h, room_create(b, &profile, 200)).await.unwrap();

    let first = format!("room-{:032x}", 0);
    let delete = |device: Option<&str>, room: &str| ChangeRequest::RoomDelete {
        device_id: device.map(str::to_owned),
        room_id: room.into(),
    };
    assert_eq!(
        change(&h, delete(Some(b), &first)).await,
        Err(ChangeError::NotFound),
        "not the creator"
    );
    assert_eq!(
        change(&h, delete(Some(a), &first)).await.unwrap().outcome,
        ChangeOutcome::RoomDeleted(first.clone())
    );
    assert_eq!(
        change(&h, delete(Some(a), &first)).await,
        Err(ChangeError::NotFound),
        "already gone"
    );
    change(&h, room_create(a, &profile, 100)).await.unwrap();
    let second = format!("room-{:032x}", 1);
    change(&h, delete(None, &second)).await.unwrap();
    let log = within(h.audit_log(100)).await.unwrap();
    let mut deleted: Vec<_> = log
        .iter()
        .filter(|e| e.event == bridge_storage::AuditEvent::RoomDeleted)
        .filter_map(|e| e.detail.clone())
        .collect();
    deleted.sort();
    assert_eq!(
        deleted,
        [format!("room={first}"), format!("room={second} by=pc")]
    );
    let h = restart(&root, h).await;
    {
        let g = h.rooms().lock().unwrap();
        assert!(!g.rooms().contains_key(&first) && !g.rooms().contains_key(&second));
        // A: 16 made, 2 deleted, 1 made again = 15; B: 1.
        assert_eq!(g.rooms().len(), MAX_ROOMS_PER_DEVICE);
    }
    within(h.shutdown()).await;
}

/// During the emergency lock the daemon fails closed: nothing that loosens the configuration
/// is written (a new profile, a loosening update, a trusted host key, an approved approval key,
/// an imported key), and each refusal changes nothing. Narrowing and removals still run.
#[tokio::test]
async fn the_lock_refuses_every_loosening_change() {
    let root = TestRoot::new();
    let files = TestRoot::new();
    let h = start(&root).await;
    let device_id = "11111111-1111-4111-8111-111111111111";
    within(h.seed_device(device(device_id))).await.unwrap();
    let approval = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let (fingerprint, code) = enroll(&h, device_id, &approval).await;
    let create = || ChangeRequest::ProfileCreate(pg_input(DbChannelBinding::Required, false));
    let id = created(change(&h, create()).await.unwrap());
    let host_key = HostKey {
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".into(),
    };
    assert!(
        h.host_key_store()
            .record_pending("host.example", 22, &host_key)
    );
    let key_file = files.path().join("ops");
    std::fs::write(&key_file, ENCRYPTED_ED25519).unwrap();

    within(h.emergency_lock()).await.unwrap();
    let before = records(&h);
    let loosening = [
        create(),
        ChangeRequest::ProfileUpdate(id.clone(), pg_input(DbChannelBinding::IfOffered, false)),
        ChangeRequest::HostKeyApprove {
            host: "host.example".into(),
            port: 22,
            fingerprint: host_key.fingerprint.clone(),
        },
        approve(device_id, &fingerprint, &code),
        ChangeRequest::SshKeyImport {
            name: "ops".into(),
            path: key_file.clone(),
        },
    ];
    for request in loosening {
        let what = format!("{request:?}");
        assert_eq!(
            change(&h, request).await,
            Err(ChangeError::Locked),
            "{what}"
        );
    }
    assert_eq!(records(&h), before, "a refusal changes nothing");

    // Narrowing and removals still run.
    let narrow = pg_input(DbChannelBinding::Required, true);
    change(&h, ChangeRequest::ProfileUpdate(id.clone(), narrow))
        .await
        .expect("a narrowing update");
    change(
        &h,
        ChangeRequest::HostKeyForget {
            host: "host.example".into(),
            port: 22,
        },
    )
    .await
    .expect("forget");
    change(
        &h,
        ChangeRequest::ApprovalKeyRevoke {
            device_id: device_id.into(),
            key_fingerprint: fingerprint.clone(),
        },
    )
    .await
    .expect("revoke");
    change(&h, ChangeRequest::ProfileDisable(id.clone()))
        .await
        .expect("disable");
    within(h.shutdown()).await;
}

/// L8: sensitive column patterns are stored with the profile (digest included), survive a
/// restart, survive a profile update, and only DB profiles take them. Adding is a tightening
/// (allowed during the lock); removing is not.
#[tokio::test]
async fn sensitive_columns_are_stored_and_only_adding_them_runs_during_the_lock() {
    let root = TestRoot::new();
    let h = start(&root).await;
    let db = created(
        change(
            &h,
            ChangeRequest::ProfileCreate(pg_input(DbChannelBinding::Required, true)),
        )
        .await
        .unwrap(),
    );
    let ssh = created(
        change(&h, ChangeRequest::ProfileCreate(ssh_input(None)))
            .await
            .unwrap(),
    );
    let set = |id: &str, p: &[&str]| {
        ChangeRequest::ProfileSensitiveSet(id.into(), p.iter().map(|s| (*s).to_owned()).collect())
    };
    assert_eq!(
        change(&h, set(&ssh, &["password"])).await,
        Err(ChangeError::InvalidProfile)
    );
    assert_eq!(
        change(&h, set(&db, &["Password"])).await,
        Err(ChangeError::InvalidProfile),
        "not canonical"
    );
    let digest_before = records(&h).profiles[&db].digest;
    change(&h, set(&db, &["*token*", "password"]))
        .await
        .unwrap();
    let r = records(&h).profiles[&db].clone();
    assert_eq!(
        r.sensitive_columns,
        Some(vec!["*token*".to_owned(), "password".to_owned()])
    );
    assert_ne!(r.digest, digest_before);
    let h = restart(&root, h).await;
    assert_eq!(records(&h).profiles[&db], r, "loaded with the same digest");
    // An update keeps them.
    change(
        &h,
        ChangeRequest::ProfileUpdate(db.clone(), pg_input(DbChannelBinding::Required, true)),
    )
    .await
    .unwrap();
    assert_eq!(
        records(&h).profiles[&db].sensitive_columns,
        r.sensitive_columns
    );
    within(h.emergency_lock()).await.unwrap();
    change(&h, set(&db, &["*token*", "password", "ssn"]))
        .await
        .expect("adding narrows");
    assert_eq!(
        change(&h, set(&db, &["ssn"])).await,
        Err(ChangeError::Locked)
    );
    within(h.shutdown()).await;
}

/// L5: a backup made on one Bridge restores on a new one (a forward commit that survives a
/// restart), only adds, refuses a changed file, other content under the same ID and the
/// emergency lock, and never holds anything in clear.
#[tokio::test]
async fn a_backup_restores_on_a_new_bridge_and_only_adds() {
    use super::backup::{self, BackupFailure};
    use bridge_storage::backup::Zeroizing;
    let pass = || Zeroizing::new("correct horse battery staple".to_owned());
    let files = TestRoot::new();
    let a_root = TestRoot::new();
    let a = start(&a_root).await;
    let key_file = files.path().join("ops");
    std::fs::write(&key_file, ENCRYPTED_ED25519).unwrap();
    let ChangeOutcome::SshKeyImported(meta) = change(
        &a,
        ChangeRequest::SshKeyImport {
            name: "ops".into(),
            path: key_file,
        },
    )
    .await
    .unwrap()
    .outcome
    else {
        panic!()
    };
    let ssh = created(
        change(
            &a,
            ChangeRequest::ProfileCreate(ssh_input(Some(meta.key_id.clone()))),
        )
        .await
        .unwrap(),
    );
    let db = created(
        change(
            &a,
            ChangeRequest::ProfileCreate(pg_input(DbChannelBinding::Required, true)),
        )
        .await
        .unwrap(),
    );
    change(
        &a,
        ChangeRequest::ProfileSensitiveSet(db.clone(), vec!["password".into()]),
    )
    .await
    .unwrap();
    let off = created(
        change(&a, ChangeRequest::ProfileCreate(ssh_input(None)))
            .await
            .unwrap(),
    );
    change(&a, ChangeRequest::ProfileDisable(off.clone()))
        .await
        .unwrap();
    let path = files.path().join("config.agtbak");
    assert_eq!(
        within(backup::create(
            &a,
            path.clone(),
            Zeroizing::new("short".into())
        ))
        .await,
        Err(BackupFailure::File(
            bridge_storage::backup::BackupError::WeakPassphrase
        ))
    );
    let made = within(backup::create(&a, path.clone(), pass()))
        .await
        .unwrap();
    assert_eq!(made.ssh_keys.len(), 1);
    let mut ids: Vec<&str> = made.profiles.iter().map(|p| p.0.as_str()).collect();
    ids.sort_unstable();
    let mut want = vec![ssh.as_str(), db.as_str()];
    want.sort_unstable();
    assert_eq!(ids, want, "enabled profiles only");
    let bytes = std::fs::read(&path).unwrap();
    for marker in [&b"db.example"[..], b"pc.example", b"OPENSSH", b"password"] {
        assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    }
    assert!(
        within(backup::create(&a, path.clone(), pass()))
            .await
            .is_err(),
        "never over an existing file"
    );
    let shown = within(backup::inspect(path.clone(), pass())).await.unwrap();
    assert_eq!(shown, made);
    assert!(matches!(
        within(backup::inspect(
            path.clone(),
            Zeroizing::new("wrong passphrase!!".into())
        ))
        .await,
        Err(BackupFailure::File(
            bridge_storage::backup::BackupError::Decrypt
        ))
    ));
    let a_records = records(&a);
    within(a.shutdown()).await;

    let b_root = TestRoot::new();
    let b = start(&b_root).await;
    assert_eq!(
        within(backup::restore(&b, path.clone(), pass(), [0; 32])).await,
        Err(BackupFailure::DigestMismatch)
    );
    {
        let c_root = TestRoot::new();
        let c = start(&c_root).await;
        within(c.emergency_lock()).await.unwrap();
        assert_eq!(
            within(backup::restore(&c, path.clone(), pass(), shown.file_digest)).await,
            Err(BackupFailure::Change(ChangeError::Locked))
        );
        assert!(records(&c).profiles.is_empty());
        within(c.shutdown()).await;
    }
    let done = within(backup::restore(&b, path.clone(), pass(), shown.file_digest))
        .await
        .unwrap();
    assert_eq!(
        done.outcome,
        ChangeOutcome::BackupRestored {
            profiles: 2,
            ssh_keys: 1,
            skipped: 0
        }
    );
    let b = restart(&b_root, b).await;
    let got = records(&b);
    for id in [&ssh, &db] {
        assert_eq!(got.profiles[id], a_records.profiles[id], "{id}");
    }
    assert!(!got.profiles.contains_key(&off));
    assert_eq!(got.ssh_keys[&meta.key_id], a_records.ssh_keys[&meta.key_id]);
    assert!(got.host_keys.is_empty(), "host keys are approved again");
    // Again: everything is here already.
    let done = within(backup::restore(&b, path.clone(), pass(), shown.file_digest))
        .await
        .unwrap();
    assert_eq!(
        done.outcome,
        ChangeOutcome::BackupRestored {
            profiles: 0,
            ssh_keys: 0,
            skipped: 3
        }
    );
    // Other content under a restored ID refuses the whole restore.
    change(&b, ChangeRequest::ProfileSensitiveSet(db.clone(), vec![]))
        .await
        .unwrap();
    let before = records(&b);
    assert_eq!(
        within(backup::restore(&b, path.clone(), pass(), shown.file_digest)).await,
        Err(BackupFailure::Change(ChangeError::AlreadyExists))
    );
    assert_eq!(records(&b), before);
    within(b.shutdown()).await;
}

// ---- AI chat rooms (owner decision 2026-12-10: several rooms, each with its own folder) ----

fn chat_folder(name: &str, n: u8) -> bridge_storage::rooms::ChatFolderRecord {
    bridge_storage::rooms::ChatFolderRecord {
        name: name.into(),
        file_id: bridge_storage::exec_profiles::FileIdRecord::Windows {
            volume_serial: 1,
            file_id: [n; 16],
        },
    }
}

fn chat_room_create(room_id: &str, folder: &str, n: u8) -> ChangeRequest {
    ChangeRequest::AiGroupCreate {
        device_id: "dev-a".into(),
        room_id: room_id.into(),
        name: "team".into(),
        folder: chat_folder(folder, n),
    }
}

fn chat_room_record(room_id: &str, folder: Option<&str>) -> RoomRecord {
    RoomRecord {
        room_id: room_id.into(),
        profile_id: String::new(),
        kind: bridge_storage::rooms::ROOM_KIND_AI_GROUP.into(),
        creator_device_id: "dev-a".into(),
        name: "team".into(),
        strict: false,
        acl: [("dev-a".to_owned(), vec!["view".to_owned(), "exec".to_owned()])].into(),
        cwd_index: None,
        cwd_canonical: None,
        group_id: None,
        folder: folder.map(|f| chat_folder(f, 9)),
    }
}

fn lane_record(room_id: &str, group: &str) -> RoomRecord {
    RoomRecord {
        room_id: room_id.into(),
        profile_id: "exec-1".into(),
        kind: bridge_storage::rooms::ROOM_KIND_AI.into(),
        creator_device_id: "dev-a".into(),
        name: "lane".into(),
        strict: false,
        acl: Default::default(),
        cwd_index: None,
        cwd_canonical: Some("/root/chat-aaaaaaaaaa".into()),
        group_id: Some(group.into()),
        folder: None,
    }
}

/// Two chat rooms are made side by side, each with its own folder and ACL; a folder already
/// used by a room is refused (`AlreadyExists`), and every chat room counts as a room.
#[test]
fn ai_group_rooms_coexist_each_with_its_own_folder() {
    let mut st = RoomsState::load(RoomsRecords::default(), &[], "bridge");
    let active = |_: &str| true;
    for (id, folder, n) in [
        ("group-1", "chat-aaaaaaaaaa", 1),
        ("group-2", "chat-aaaaaaaaab", 2),
    ] {
        let plan = st
            .plan(chat_room_create(id, folder, n), &FileInput::None, &active)
            .unwrap();
        st.apply(plan, &active);
    }
    assert_eq!(st.ai_groups().count(), 2);
    assert_eq!(
        st.group_of_folder("chat-aaaaaaaaab").unwrap().record.room_id,
        "group-2"
    );
    assert!(st.ai_group("group-1").unwrap().record.folder.is_some());
    assert!(matches!(
        st.plan(
            chat_room_create("group-3", "chat-aaaaaaaaaa", 3),
            &FileInput::None,
            &active
        ),
        Err(ChangeError::AlreadyExists)
    ));
    // One room's ACL is not the other's.
    st.group_acl_for_test("group-1")
        .unwrap()
        .grant("dev-b", RoomPermission::View)
        .unwrap();
    assert!(st.ai_acl("group-1").unwrap().allows("dev-b", RoomPermission::View));
    assert!(!st.ai_acl("group-2").unwrap().allows("dev-b", RoomPermission::View));
    assert_eq!(st.room_counts("dev-a"), (2, 2));
}

/// The lane limit is per chat room: a full room refuses another lane (`TooMany`), another room
/// does not (here it stops later, at the profile it does not know).
#[test]
fn ai_group_lane_limit_is_per_room() {
    let mut recs = RoomsRecords::default();
    for r in [
        chat_room_record("group-1", Some("chat-aaaaaaaaaa")),
        chat_room_record("group-2", Some("chat-aaaaaaaaab")),
    ] {
        recs.rooms.insert(r.row_id(), r);
    }
    for i in 0..MAX_LANES {
        let r = lane_record(&format!("lane-{i}"), "group-1");
        recs.rooms.insert(r.row_id(), r);
    }
    let st = RoomsState::load(recs, &[], "bridge");
    assert_eq!(st.lanes_of("group-1").count(), MAX_LANES);
    let lane = |group: &str| ChangeRequest::AiLaneCreate {
        device_id: "dev-a".into(),
        room_id: "lane-new".into(),
        group_id: group.into(),
        profile_id: "exec-1".into(),
        cwd: "/root/chat-aaaaaaaaab".into(),
    };
    let active = |_: &str| true;
    assert!(matches!(
        st.plan(lane("group-1"), &FileInput::None, &active),
        Err(ChangeError::TooMany)
    ));
    assert!(matches!(
        st.plan(lane("group-2"), &FileInput::None, &active),
        Err(ChangeError::NotFound)
    ));
}

/// A chat room of an older store (no folder) still loads, with its lanes; it has no folder,
/// so it can never start a lane (`ai.folder_missing`), and the owner deletes it.
#[test]
fn ai_group_legacy_room_without_a_folder_loads() {
    let mut recs = RoomsRecords::default();
    for r in [chat_room_record("group-old", None), lane_record("lane-1", "group-old")] {
        recs.rooms.insert(r.row_id(), r);
    }
    let st = RoomsState::load(recs, &[], "bridge");
    let g = st.ai_group("group-old").expect("loaded");
    assert!(g.record.folder.is_none());
    assert!(st.is_lane("lane-1"));
    assert_eq!(st.group_of_lane("lane-1").unwrap().record.room_id, "group-old");
}
