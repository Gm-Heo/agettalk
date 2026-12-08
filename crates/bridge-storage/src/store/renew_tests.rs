//! Device certificate renewal in the store (PROTOCOL.md §1.3, SEC-RENEW-05, SEC-RENEW-07).

use super::tests::{TestDir, device, now, open};
use super::*;
use time::Duration as TDuration;

fn renewals(s: &mut Store) -> Vec<AuditEntry> {
    s.audit_log(100)
        .unwrap()
        .into_iter()
        .filter(|e| e.event == AuditEvent::DeviceCertRenewed)
        .collect()
}

/// A renewal is durable with its audit entry; after a restart both certificates are still
/// accepted until the confirmation, which is durable too.
#[test]
fn sec_renew_05_renewal_and_grace_survive_a_restart() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    let old_after = s.current.state.devices["dev-a"].not_after;
    let new_after = now() + TDuration::days(90);
    s.renew_device_cert("dev-a", "0a1b2c", "ff01", new_after, now())
        .unwrap();
    let audit = renewals(&mut s);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].device_id.as_deref(), Some("dev-a"));
    assert_eq!(
        audit[0].detail.as_deref(),
        Some("serial=ff01 previous=0a1b2c")
    );
    drop(s);

    let (mut s, loaded) = open(&d.0);
    let a = loaded
        .devices
        .iter()
        .find(|d| d.device_id == "dev-a")
        .unwrap();
    assert_eq!(a.cert_serial_hex, "ff01");
    let grace = &loaded.cert_grace["dev-a"];
    assert_eq!(grace.serial_hex, "0a1b2c");
    assert_eq!(grace.not_after.unix_timestamp(), old_after.unix_timestamp());

    // Only the current certificate confirms; once.
    assert!(!s.confirm_device_cert("dev-a", "0a1b2c").unwrap());
    assert!(s.confirm_device_cert("dev-a", "ff01").unwrap());
    assert!(!s.confirm_device_cert("dev-a", "ff01").unwrap());
    drop(s);
    let (_, loaded) = open(&d.0);
    assert!(loaded.cert_grace.is_empty());
}

/// SEC-RENEW-02: an unknown or revoked device, or a serial that is not one of its valid ones,
/// writes nothing (no audit entry either). A revocation drops the grace certificate.
#[test]
fn sec_renew_02_refused_renewals_write_nothing() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    s.register_device(device("dev-b")).unwrap();
    s.revoke_device("dev-b", now()).unwrap();
    let later = now() + TDuration::days(90);
    for (id, serial) in [("dev-x", "0a1b2c"), ("dev-b", "0a1b2c"), ("dev-a", "beef")] {
        assert!(
            matches!(
                s.renew_device_cert(id, serial, "ff01", later, now()),
                Err(StoreError::Refused(_))
            ),
            "{id} {serial}"
        );
    }
    assert!(renewals(&mut s).is_empty());

    s.renew_device_cert("dev-a", "0a1b2c", "ff01", later, now())
        .unwrap();
    s.revoke_device("dev-a", now()).unwrap();
    assert!(s.current.state.cert_grace.is_empty());
    drop(s);
    let (_, loaded) = open(&d.0);
    assert!(loaded.cert_grace.is_empty());
}

/// A renewal from the grace certificate replaces the unconfirmed new one; the grace one stays.
#[test]
fn renewal_from_the_grace_certificate_replaces_the_lost_one() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    let later = now() + TDuration::days(90);
    s.renew_device_cert("dev-a", "0a1b2c", "ff01", later, now())
        .unwrap();
    s.renew_device_cert("dev-a", "0a1b2c", "ff02", later, now())
        .unwrap();
    assert_eq!(s.current.state.devices["dev-a"].cert_serial_hex, "ff02");
    assert_eq!(s.current.state.cert_grace["dev-a"].serial_hex, "0a1b2c");
    // The lost one can't renew any more.
    assert!(matches!(
        s.renew_device_cert("dev-a", "ff01", "ff03", later, now()),
        Err(StoreError::Refused(_))
    ));
}
