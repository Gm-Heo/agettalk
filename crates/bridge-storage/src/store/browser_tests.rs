//! The browser records in the store (schema 6): no value in plain text anywhere on disk (not in
//! the SQLCipher file, not in a decrypted row body), rows bound to their table and site id,
//! approvals removed with their site and by the emergency lock, restarts, and a schema 5 store
//! migrating with its data.

use super::tests::{TestDir, device, note, now, open, open_err, opts, tree};
use super::*;
use crate::browser::tests::{PASSWORD, USERNAME, approval, site};
use crate::browser::{MAX_BROWSER_SITES, SecretText};

fn config(detail: &str) -> AuditNote {
    note(AuditEvent::ConfigChanged, detail)
}

/// The device `approval` names (`dev-a`), registered with `browser.credential`.
fn approver(s: &mut Store) {
    let mut d = device("dev-a");
    d.permissions.insert(crate::browser::APPROVE_PERMISSION.into());
    s.register_device(d).unwrap();
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn sites_and_approvals_survive_a_restart() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    approver(&mut s);
    let a = site('a');
    s.put_browser_site(a.clone(), None, config("browserSite=site-a change=added"))
        .unwrap();
    s.put_browser_approval(approval("bap-1", &a), config("browserApproval=bap-1"))
        .unwrap();
    drop(s);
    let (s, _) = open(&d.0);
    assert_eq!(s.browser_sites()[&a.id], a);
    assert_eq!(s.browser_sites()[&a.id].password.expose(), PASSWORD);
    assert_eq!(s.browser_approvals().len(), 1);
}

/// The marker values are nowhere in the data directory's files, and not in any decrypted row
/// body either (the inner seal), only in the store's memory once opened.
#[test]
fn no_value_is_on_disk_in_plain_text() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.put_browser_site(site('a'), None, config("browserSite=site-a change=added"))
        .unwrap();
    let mut b = site('b');
    b.password = SecretText::new(zeroize::Zeroizing::new(format!("{PASSWORD}-2")));
    s.put_browser_site(b, None, config("browserSite=site-b change=added"))
        .unwrap();
    drop(s);
    for (path, data) in tree(&d.0) {
        for marker in [PASSWORD, USERNAME, "MARKER"] {
            assert!(!contains(&data, marker), "{marker} in {}", path.display());
        }
    }
    let bodies: Vec<Vec<u8>> = d.raw(|c| {
        let mut q = c.prepare("SELECT body FROM browser_site").unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    });
    assert_eq!(bodies.len(), 2);
    for body in bodies {
        assert!(!contains(&body, "MARKER"), "a row body holds a value");
    }
    // The audit detail is what the caller gave (ids only).
    let (mut s, _) = open(&d.0);
    for e in s.audit_log(100).unwrap() {
        assert!(!e.detail.unwrap_or_default().contains("MARKER"));
    }
}

/// A row is sealed under its table and its site id: moved to another id, copied into another
/// table, removed or replayed, the store is refused as damaged.
#[test]
fn rows_are_bound_to_their_table_and_id() {
    let edits: &[(&str, &str)] = &[
        (
            "site renamed",
            "UPDATE browser_site SET id = 'site-cccccccccccccccccccccccccccccccc' \
             WHERE id = 'site-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
        ),
        (
            "site bodies swapped",
            "UPDATE browser_site SET body = (SELECT s.body FROM browser_site s \
             WHERE s.id <> browser_site.id)",
        ),
        (
            "site removed",
            "DELETE FROM browser_site WHERE id LIKE 'site-b%'",
        ),
        (
            "approval from a site row",
            "UPDATE browser_approval SET body = (SELECT body FROM browser_site LIMIT 1)",
        ),
        (
            "site planted from an approval",
            "INSERT INTO browser_site (id, body) SELECT 'site-dddddddddddddddddddddddddddddddd', \
             body FROM browser_approval",
        ),
        ("approval removed", "DELETE FROM browser_approval"),
    ];
    for (what, sql) in edits {
        let d = TestDir::new();
        let (mut s, _) = open(&d.0);
        approver(&mut s);
        let a = site('a');
        s.put_browser_site(a.clone(), None, config("browserSite=a"))
            .unwrap();
        s.put_browser_site(site('b'), None, config("browserSite=b"))
            .unwrap();
        s.put_browser_approval(approval("bap-1", &a), config("browserApproval=1"))
            .unwrap();
        drop(s);
        d.raw(|c| c.execute_batch(sql).unwrap());
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::Corrupt(_)), "{what}: {e}");
    }
    // An older body of the same row put back (replay) is refused by the root.
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let a = site('a');
    s.put_browser_site(a.clone(), None, config("browserSite=a"))
        .unwrap();
    drop(s);
    let old: Vec<u8> = d.raw(|c| {
        c.query_row("SELECT body FROM browser_site", [], |r| r.get(0))
            .unwrap()
    });
    let (mut s, _) = open(&d.0);
    s.put_browser_site(
        BrowserSiteRecordExt::edited(&a),
        Some(1),
        config("browserSite=a change=edited"),
    )
    .unwrap();
    drop(s);
    d.raw(|c| {
        c.execute("UPDATE browser_site SET body = ?1", [old])
            .unwrap()
    });
    assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)));
}

trait BrowserSiteRecordExt {
    fn edited(&self) -> Self;
}

impl BrowserSiteRecordExt for crate::browser::BrowserSiteRecord {
    fn edited(&self) -> Self {
        let mut s = self.clone();
        s.label = "Edited".into();
        s.revision += 1;
        s
    }
}

#[test]
fn approvals_go_with_their_site_any_edit_and_the_lock() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    approver(&mut s);
    let a = site('a');
    s.put_browser_site(a.clone(), None, config("browserSite=a"))
        .unwrap();
    s.put_browser_approval(approval("bap-1", &a), config("browserApproval=1"))
        .unwrap();
    // Compare and set: a stale revision or a second add writes nothing.
    for expected in [None, Some(2)] {
        assert_eq!(
            s.put_browser_site(a.edited(), expected, config("browserSite=a")),
            Err(StoreError::Refused("the browser site changed"))
        );
    }
    // Any edit drops it in the same commit, a label-only one as well as one that widens the
    // site's reach (also-allowed origins, flags, values, agents).
    let a2 = a.edited();
    s.put_browser_site(a2.clone(), Some(1), config("browserSite=a"))
        .unwrap();
    assert!(s.browser_approvals().is_empty(), "label edit");
    s.put_browser_approval(approval("bap-2", &a2), config("browserApproval=2"))
        .unwrap();
    let mut a3 = a2.edited();
    a3.flags.also_allow_origins = vec!["https://cdn.example.com".into()];
    s.put_browser_site(a3.clone(), Some(2), config("browserSite=a"))
        .unwrap();
    assert!(s.browser_approvals().is_empty(), "also-allowed origin added");
    // An approval that does not fit its site (an older revision) is refused.
    assert!(matches!(
        s.put_browser_approval(approval("bap-2", &a2), config("browserApproval=2")),
        Err(StoreError::Refused(_))
    ));
    // Removed with the site.
    s.put_browser_approval(approval("bap-3", &a3), config("browserApproval=3"))
        .unwrap();
    assert!(
        s.remove_browser_site(&a.id, config("browserSite=a"))
            .unwrap()
    );
    assert!(s.browser_approvals().is_empty());
    assert!(
        !s.remove_browser_site(&a.id, config("browserSite=a"))
            .unwrap()
    );
    // The emergency lock revokes every approval; unlocking brings none back.
    s.put_browser_site(a.clone(), None, config("browserSite=a"))
        .unwrap();
    s.put_browser_approval(approval("bap-4", &a), config("browserApproval=4"))
        .unwrap();
    s.set_emergency(true, now()).unwrap();
    assert!(s.browser_approvals().is_empty());
    // While locked, no approval and no site write gets in (decided under the store lock).
    assert_eq!(
        s.put_browser_approval(approval("bap-5", &a), config("browserApproval=5")),
        Err(StoreError::Refused("emergency locked"))
    );
    assert_eq!(
        s.put_browser_site(a.edited(), Some(1), config("browserSite=a")),
        Err(StoreError::Refused("emergency locked"))
    );
    s.set_emergency(false, now()).unwrap();
    drop(s);
    let (s, _) = open(&d.0);
    assert!(s.browser_approvals().is_empty());
    assert_eq!(s.browser_sites().len(), 1, "the site stays");
}

#[test]
fn limits_and_malformed_records_write_nothing() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let mut bad = site('a');
    bad.tos_checked = false;
    assert!(matches!(
        s.put_browser_site(bad, None, config("browserSite=a")),
        Err(StoreError::Refused(_))
    ));
    for i in 0..MAX_BROWSER_SITES {
        let mut x = site('a');
        x.id = format!("site-{i:032x}");
        s.put_browser_site(x, None, config("browserSite=n"))
            .unwrap();
    }
    let mut x = site('a');
    x.id = format!("site-{:032x}", MAX_BROWSER_SITES + 1);
    assert!(matches!(
        s.put_browser_site(x, None, config("browserSite=n")),
        Err(StoreError::Refused(_))
    ));
    assert_eq!(s.browser_sites().len(), MAX_BROWSER_SITES);
}

/// A schema 5 store (with a device) migrates to schema 6 when it is opened, and keeps its data;
/// a schema 5 build refuses a schema 6 store as newer and leaves it untouched; a schema 5 store
/// has no place for a browser site.
#[test]
fn a_schema_5_store_migrates_to_6() {
    let d = TestDir::new();
    let (mut s, _) = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..5]).unwrap();
    s.register_device(device("dev-a")).unwrap();
    assert_eq!(
        s.put_browser_site(site('a'), None, config("browserSite=a")),
        Err(StoreError::Refused("browser records need schema 6"))
    );
    let generation = s.current.index.generation;
    drop(s);
    let (mut s, l) = open(&d.0);
    assert_eq!(s.current.index.generation, generation + 1, "one migration");
    assert_eq!(l.devices.len(), 1);
    s.put_browser_site(site('a'), None, config("browserSite=a"))
        .unwrap();
    drop(s);
    let before = tree(&d.0);
    let e = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..5])
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            OpenError::NewerSchema {
                found: 6,
                supported: 5
            }
        ),
        "{e}"
    );
    assert_eq!(tree(&d.0), before);
}

/// An approval ends with its device: revoked, or `browser.credential` taken from it, in the
/// same commit; one from a device without the permission is refused.
#[test]
fn approvals_go_with_their_device_and_its_permission() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let a = site('a');
    s.put_browser_site(a.clone(), None, config("browserSite=a"))
        .unwrap();
    // No such device yet, then one without the permission.
    assert!(matches!(
        s.put_browser_approval(approval("bap-1", &a), config("browserApproval=1")),
        Err(StoreError::Refused(_))
    ));
    s.register_device(device("dev-a")).unwrap();
    assert!(matches!(
        s.put_browser_approval(approval("bap-1", &a), config("browserApproval=1")),
        Err(StoreError::Refused(_))
    ));
    let perm = crate::browser::APPROVE_PERMISSION;
    s.set_device_permission("dev-a", perm, true, config("perm on"))
        .unwrap();
    s.put_browser_approval(approval("bap-1", &a), config("browserApproval=1"))
        .unwrap();
    s.set_device_permission("dev-a", "room.write", true, config("other perm"))
        .unwrap();
    assert_eq!(s.browser_approvals().len(), 1, "another permission keeps it");
    s.set_device_permission("dev-a", perm, false, config("perm off"))
        .unwrap();
    assert!(s.browser_approvals().is_empty(), "permission taken");
    s.set_device_permission("dev-a", perm, true, config("perm on"))
        .unwrap();
    assert!(s.browser_approvals().is_empty(), "not brought back");
    s.put_browser_approval(approval("bap-2", &a), config("browserApproval=2"))
        .unwrap();
    s.revoke_device("dev-a", now()).unwrap();
    assert!(s.browser_approvals().is_empty(), "device revoked");
    drop(s);
    let (s, _) = open(&d.0);
    assert!(s.browser_approvals().is_empty());
}
