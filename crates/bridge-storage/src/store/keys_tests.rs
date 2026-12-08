//! Server key and Device CA changes in the store (SEC-KEY-04..08). Temporary stores only.

use super::tests::{TestDir, device, now, open, open_err};
use super::*;
use bridge_security::identity::NextServerKey;
use time::Duration as TDuration;

fn events(s: &mut Store, event: AuditEvent) -> Vec<AuditEntry> {
    s.audit_log(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.event == event)
        .collect()
}

fn server_file(d: &TestDir) -> Vec<u8> {
    fs::read(d.store().join(KEYS[1].1)).unwrap()
}

/// SEC-KEY-04: an announced key survives a restart (protected like a key file), acks are noted
/// once and only for active devices and that key, a second announcement is refused, and a
/// cancel drops it, each with its audit entry.
#[test]
fn sec_key_04_announce_ack_and_cancel() {
    let d = TestDir::new();
    let (mut s, loaded) = open(&d.0);
    assert!(loaded.pending_server_key.is_none());
    s.register_device(device("dev-a")).unwrap();
    s.register_device(device("dev-b")).unwrap();
    s.revoke_device("dev-b", now()).unwrap();
    let next = NextServerKey::generate().unwrap();
    let until = now() + TDuration::days(90);
    s.prepare_server_key(&next, now(), until).unwrap();
    let other = NextServerKey::generate().unwrap();
    assert!(matches!(
        s.prepare_server_key(&other, now(), until),
        Err(StoreError::Refused(_))
    ));
    assert!(s.ack_server_key("dev-a", &next.fingerprint()).unwrap());
    assert!(!s.ack_server_key("dev-a", &next.fingerprint()).unwrap());
    assert!(!s.ack_server_key("dev-b", &next.fingerprint()).unwrap());
    assert!(!s.ack_server_key("dev-x", &next.fingerprint()).unwrap());
    assert!(!s.ack_server_key("dev-a", &other.fingerprint()).unwrap());
    let audit = events(&mut s, AuditEvent::ServerKeyPrepared);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].detail.as_deref(),
        Some(
            format!(
                "next={} until={}",
                next.fingerprint(),
                until.unix_timestamp()
            )
            .as_str()
        )
    );
    // The private key is not in the database in the clear.
    let der = next.key_der();
    let raw = fs::read(d.db()).unwrap();
    assert!(!raw.windows(der.len()).any(|w| w == &der[..]));
    drop(s);

    let (mut s, loaded) = open(&d.0);
    let p = loaded.pending_server_key.expect("announced");
    assert_eq!(p.key.fingerprint(), next.fingerprint());
    assert_eq!(p.until.unix_timestamp(), until.unix_timestamp());
    assert_eq!(p.acked, ["dev-a".to_string()].into());
    assert!(s.cancel_server_key(now()).unwrap());
    assert!(!s.cancel_server_key(now()).unwrap());
    assert_eq!(events(&mut s, AuditEvent::ServerKeyCancelled).len(), 1);
    drop(s);
    let (_, loaded) = open(&d.0);
    assert!(loaded.pending_server_key.is_none());
}

/// SEC-KEY-05: the switch makes the announced key the identity's, replaces the key file, and
/// is audited; refusals write nothing.
#[test]
fn sec_key_05_switch_to_the_announced_key() {
    let d = TestDir::new();
    let (mut s, loaded) = open(&d.0);
    let old_pin = loaded.identity.server_fingerprint();
    let ca = loaded.identity.device_ca().cert_der().clone();
    // Nothing announced.
    assert!(matches!(
        s.activate_server_key("sha256:x", now()),
        Err(StoreError::Refused(_))
    ));
    let next = NextServerKey::generate().unwrap();
    s.prepare_server_key(&next, now(), now() + TDuration::days(90))
        .unwrap();
    let other = NextServerKey::generate().unwrap();
    assert!(matches!(
        s.activate_server_key(&other.fingerprint(), now()),
        Err(StoreError::Refused(_))
    ));
    // Too long after the announcement.
    assert!(matches!(
        s.activate_server_key(&next.fingerprint(), now() + TDuration::days(61)),
        Err(StoreError::Refused(_))
    ));
    assert!(events(&mut s, AuditEvent::ServerKeyReplaced).is_empty());
    let before = server_file(&d);
    let done = s.activate_server_key(&next.fingerprint(), now()).unwrap();
    assert!(!done.files_pending && !done.behind && done.revoked.is_empty());
    assert!(!s.key_files_pending());
    assert_ne!(server_file(&d), before);
    let audit = events(&mut s, AuditEvent::ServerKeyReplaced);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].detail.as_deref(),
        Some(format!("previous={old_pin} new={} acked=0", next.fingerprint()).as_str())
    );
    drop(s);
    let (_, loaded) = open(&d.0);
    assert_eq!(loaded.identity.server_fingerprint(), next.fingerprint());
    assert_eq!(loaded.identity.device_ca().cert_der(), &ca);
    assert!(loaded.pending_server_key.is_none());
}

/// SEC-KEY-06: a switch whose key file could not be written is still the switch: the staged key
/// wins at the next start, which then writes the file. A key file that nothing announced is
/// refused (the store never takes an unannounced key).
#[test]
fn sec_key_06_staged_keys_finish_at_the_next_start() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let next = NextServerKey::generate().unwrap();
    s.prepare_server_key(&next, now(), now() + TDuration::days(90))
        .unwrap();
    let before = server_file(&d);
    // The replacement can't write its temporary file.
    let blocker = d.store().join(format!("{}.tmp", KEYS[1].1));
    fs::create_dir(&blocker).unwrap();
    let done = s.activate_server_key(&next.fingerprint(), now()).unwrap();
    assert!(done.files_pending);
    assert!(s.key_files_pending());
    assert_eq!(server_file(&d), before, "the old file is still there");
    drop(s);
    fs::remove_dir(&blocker).unwrap();

    let (s, loaded) = open(&d.0);
    assert_eq!(loaded.identity.server_fingerprint(), next.fingerprint());
    assert!(!s.key_files_pending(), "the start finished the files");
    assert_ne!(server_file(&d), before);
    drop(s);
    let (_, loaded) = open(&d.0);
    assert_eq!(loaded.identity.server_fingerprint(), next.fingerprint());

    // Someone puts the old (or any other) key file back: refused, never a new identity.
    drop(loaded);
    fs::write(d.store().join(KEYS[1].1), &before).unwrap();
    let e = open_err(&d.0);
    assert!(!matches!(e, OpenError::Create), "{e:?}");
}

/// SEC-KEY-07: the CA replacement revokes every active device, drops grace certificates,
/// approval keys and an announced key, and writes the new keys, in one commit with one
/// `device_revoked` entry per device and a `device_ca_replaced` entry.
#[test]
fn sec_key_07_ca_replacement_revokes_everything() {
    let d = TestDir::new();
    let (mut s, loaded) = open(&d.0);
    let (old_pin, old_ca) = (
        loaded.identity.server_fingerprint(),
        loaded.identity.device_ca().cert_der().clone(),
    );
    for id in ["dev-a", "dev-b", "dev-c"] {
        s.register_device(device(id)).unwrap();
    }
    s.revoke_device("dev-c", now()).unwrap();
    s.renew_device_cert(
        "dev-a",
        "0a1b2c",
        "ff01",
        now() + TDuration::days(90),
        now(),
    )
    .unwrap();
    let next = NextServerKey::generate().unwrap();
    s.prepare_server_key(&next, now(), now() + TDuration::days(90))
        .unwrap();
    // Keys of another bridge are refused.
    let foreign = BridgeIdentity::generate(&[], now()).unwrap();
    assert!(matches!(
        s.replace_device_ca(&foreign.generate_replacement(now()).unwrap(), now()),
        Err(StoreError::Refused(_))
    ));
    let parts = loaded.identity.generate_replacement(now()).unwrap();
    let done = s.replace_device_ca(&parts, now()).unwrap();
    assert_eq!(done.revoked, vec!["dev-a".to_string(), "dev-b".to_string()]);
    assert!(!done.files_pending && !done.behind);
    assert!(s.current.state.cert_grace.is_empty());
    assert!(s.current.state.rooms.approval_keys.is_empty());
    assert!(s.current.state.key_change.is_empty());
    let revoked = events(&mut s, AuditEvent::DeviceRevoked);
    // dev-c before, then dev-a and dev-b in the CA commit.
    assert_eq!(revoked.len(), 3);
    let audit = events(&mut s, AuditEvent::DeviceCaReplaced);
    assert_eq!(audit.len(), 1);
    let new_pin = bridge_security::fingerprint::spki_fingerprint(
        &NextServerKey::from_der(&parts.server_key_der)
            .unwrap()
            .spki_der(),
    );
    assert_eq!(
        audit[0].detail.as_deref(),
        Some(format!("revoked=2 server={new_pin}").as_str())
    );
    drop(s);

    let (_, loaded) = open(&d.0);
    assert_eq!(loaded.identity.server_fingerprint(), new_pin);
    assert_ne!(loaded.identity.server_fingerprint(), old_pin);
    assert_ne!(loaded.identity.device_ca().cert_der(), &old_ca);
    assert_eq!(
        loaded.identity.device_ca().cert_der().as_ref(),
        &parts.device_ca_cert_der[..]
    );
    assert!(loaded.devices.iter().all(|d| d.revoked_at.is_some()));
    assert!(loaded.cert_grace.is_empty());
    assert!(loaded.pending_server_key.is_none());
}
