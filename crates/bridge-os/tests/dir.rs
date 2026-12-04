//! Directory walk, entry judgements, creation and renames on a real file system (same account).
//! The second-account cases are in `foreign.rs`.
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use bridge_os::meta::{check_private_dir, check_private_file};
use bridge_os::{Dir, Error, Kind, Locality, Meta, Violation};
use common::{Temp, me, os};

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn walk(p: &Path) -> Result<Dir, bridge_os::WalkError> {
    Dir::open_checked(p, me())
}

#[test]
fn walk_opens_a_private_folder() {
    let t = Temp::new("walk");
    std::fs::create_dir(t.join("data")).unwrap();
    chmod(&t.join("data"), 0o700);
    let d = walk(&t.join("data")).unwrap();
    assert_eq!(d.path(), t.join("data"));
    let m = d.meta().unwrap();
    assert_eq!(check_private_dir(&m, me()), Ok(()));
    // the handle is the folder that the path names
    let by_path = Meta::of(&std::fs::File::open(t.join("data")).unwrap()).unwrap();
    assert!(m.same_object(&by_path));
}

#[test]
fn walk_refuses_bad_paths() {
    for p in ["relative/path", "", "/a/../b"] {
        let e = walk(Path::new(p)).unwrap_err();
        assert!(matches!(e.error, Error::BadPath), "{p}: {e}");
    }
    let t = Temp::new("dotdot");
    std::fs::create_dir(t.join("a")).unwrap();
    let e = walk(&t.join("a/..")).unwrap_err();
    assert!(matches!(e.error, Error::BadPath), "{e}");
}

/// A link anywhere on the path is refused, even one that points to a fine folder of ours.
#[test]
fn walk_refuses_links_at_every_position() {
    let t = Temp::new("links");
    std::fs::create_dir_all(t.join("real/inner")).unwrap();
    symlink(t.join("real"), t.join("link")).unwrap();
    // as the last component
    let e = walk(&t.join("link")).unwrap_err();
    assert!(matches!(e.error, Error::Link), "{e}");
    assert_eq!(e.at, t.join("link"));
    // in the middle
    let e = walk(&t.join("link/inner")).unwrap_err();
    assert!(matches!(e.error, Error::Link), "{e}");
    assert_eq!(e.at, t.join("link"));
    // the real path works
    walk(&t.join("real/inner")).unwrap();
    // a relative link, too
    symlink("real", t.join("rel")).unwrap();
    assert!(matches!(
        walk(&t.join("rel")).unwrap_err().error,
        Error::Link
    ));
    // a link to a file
    std::fs::write(t.join("f"), b"x").unwrap();
    symlink(t.join("f"), t.join("flink")).unwrap();
    assert!(matches!(
        walk(&t.join("flink")).unwrap_err().error,
        Error::Link
    ));
    // a file is not a folder
    let e = walk(&t.join("f")).unwrap_err();
    assert!(
        matches!(
            e.error,
            Error::WrongKind {
                expected: Kind::Dir,
                found: Kind::File
            }
        ),
        "{e}"
    );
}

/// Group- or other-writable folders on the way are refused unless root-owned and sticky.
#[test]
fn walk_refuses_writable_ancestors_of_our_own() {
    let t = Temp::new("loose-anc");
    std::fs::create_dir_all(t.join("mid/data")).unwrap();
    for mode in [0o770, 0o707, 0o777, 0o1777, 0o720, 0o702] {
        chmod(&t.join("mid"), mode);
        let e = walk(&t.join("mid/data")).unwrap_err();
        assert_eq!(e.at, t.join("mid"), "{mode:o}");
        assert!(
            matches!(e.error, Error::Unsafe(Violation::WritableByOthers { .. })),
            "{mode:o}: {e}"
        );
    }
    for mode in [0o755, 0o750, 0o711, 0o700] {
        chmod(&t.join("mid"), mode);
        walk(&t.join("mid/data")).unwrap();
    }
}

/// Folders on the way need only search permission; the last one is opened for reading.
#[test]
fn walk_passes_folders_it_may_not_read() {
    let t = Temp::new("search-anc");
    std::fs::create_dir_all(t.join("mid/inner/data")).unwrap();
    for mode in [0o100, 0o300] {
        chmod(&t.join("mid"), mode);
        chmod(&t.join("mid/inner"), 0o100);
        let d = walk(&t.join("mid/inner/data")).unwrap_or_else(|e| panic!("{mode:o}: {e}"));
        assert_eq!(d.path(), t.join("mid/inner/data"));
        // the end of the walk itself must be readable
        let e = walk(&t.join("mid/inner")).unwrap_err();
        assert_eq!(e.at, t.join("mid/inner"));
        assert!(
            matches!(&e.error, Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{e}"
        );
    }
    chmod(&t.join("mid/inner"), 0o700);
    chmod(&t.join("mid"), 0o700);
}

#[test]
fn private_rules_on_real_entries() {
    let t = Temp::new("entries");
    let d = walk(t.path()).unwrap();
    // created files and folders are 0600/0700 whatever the umask allowed
    let mut f = d.create_file(os("file")).unwrap();
    f.write_all(b"data").unwrap();
    f.sync_all().unwrap();
    let sub = d.create_dir(os("store")).unwrap();
    let fm = d.stat_at(os("file")).unwrap();
    assert_eq!(fm.perm(), 0o600);
    assert_eq!(check_private_file(&fm, me()), Ok(()));
    assert_eq!(Meta::of(&f).unwrap(), fm);
    let sm = sub.meta().unwrap();
    assert_eq!(sm.perm(), 0o700);
    assert_eq!(check_private_dir(&sm, me()), Ok(()));
    assert!(sm.same_object(&d.stat_at(os("store")).unwrap()));

    // loose modes are refused, not repaired
    for mode in [0o640, 0o604, 0o660, 0o644] {
        chmod(&t.join("file"), mode);
        assert_eq!(
            check_private_file(&d.stat_at(os("file")).unwrap(), me()),
            Err(Violation::AccessibleByOthers { mode })
        );
        assert_eq!(d.stat_at(os("file")).unwrap().perm(), mode);
    }
    chmod(&t.join("file"), 0o600);
    for mode in [0o750, 0o705, 0o755] {
        chmod(&t.join("store"), mode);
        assert_eq!(
            check_private_dir(&d.stat_at(os("store")).unwrap(), me()),
            Err(Violation::AccessibleByOthers { mode })
        );
    }
    chmod(&t.join("store"), 0o700);

    // a second name for the file
    std::fs::hard_link(t.join("file"), t.join("second")).unwrap();
    assert_eq!(
        check_private_file(&d.stat_at(os("file")).unwrap(), me()),
        Err(Violation::HardLinked { links: 2 })
    );
    assert_eq!(
        check_private_file(
            &Meta::of(&d.open_file(os("file"), false).unwrap()).unwrap(),
            me()
        ),
        Err(Violation::HardLinked { links: 2 })
    );
    std::fs::remove_file(t.join("second")).unwrap();
    assert_eq!(
        check_private_file(&d.stat_at(os("file")).unwrap(), me()),
        Ok(())
    );

    // a link is described, not followed
    symlink(t.join("file"), t.join("link")).unwrap();
    let lm = d.stat_at(os("link")).unwrap();
    assert_eq!(lm.kind(), Kind::Symlink);
    assert!(check_private_file(&lm, me()).is_err());

    let mut names = d.entries().unwrap();
    names.sort();
    assert_eq!(names, ["file", "link", "store"]);
    // twice: the listing starts from the beginning each time
    assert_eq!(d.entries().unwrap().len(), 3);
}

/// Several threads list the same handle at once; each listing has its own read position, so none
/// misses a name. Enough names that a listing takes several `getdents` calls.
#[test]
fn concurrent_listings_see_every_name() {
    let t = Temp::new("list-many");
    let d = walk(t.path()).unwrap();
    let mut want: Vec<String> = (0..3000)
        .map(|i| format!("entry-with-a-rather-long-name-to-fill-the-buffer-{i:05}"))
        .collect();
    for n in &want {
        drop(d.create_file(os(n)).unwrap());
    }
    want.sort();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..10 {
                    let mut got: Vec<String> = d
                        .entries()
                        .unwrap()
                        .into_iter()
                        .map(|n| n.into_string().unwrap())
                        .collect();
                    got.sort();
                    assert!(
                        got == want,
                        "a listing saw {} of {} names",
                        got.len(),
                        want.len()
                    );
                }
            });
        }
    });
}

/// A folder opened only to go through it: links and non-folders are refused as by `open_dir`,
/// and the methods that need a readable handle still work.
#[test]
fn search_only_handles() {
    let t = Temp::new("search");
    let top = walk(t.path()).unwrap();
    std::fs::create_dir(t.join("real")).unwrap();
    std::fs::write(t.join("f"), b"x").unwrap();
    symlink(t.join("real"), t.join("link")).unwrap();
    assert!(matches!(top.open_dir_search(os("link")), Err(Error::Link)));
    assert!(matches!(
        top.open_dir_search(os("f")),
        Err(Error::WrongKind {
            expected: Kind::Dir,
            found: Kind::File
        })
    ));
    let d = top.open_dir_search(os("real")).unwrap();
    assert!(
        d.meta()
            .unwrap()
            .same_object(&top.stat_at(os("real")).unwrap())
    );
    drop(d.create_file(os("a")).unwrap());
    d.create_dir(os("b")).unwrap();
    let mut names = d.entries().unwrap();
    names.sort();
    assert_eq!(names, ["a", "b"]);
    d.sync().unwrap();
    d.rename_noreplace(os("a"), &d, os("c")).unwrap();
    assert_eq!(d.locality().unwrap(), Locality::Local);
    assert!(!d.has_extended_acl().unwrap());
    drop(d.lock_file(os("l")).unwrap());
}

#[test]
fn opening_never_follows_links() {
    let t = Temp::new("open");
    let d = walk(t.path()).unwrap();
    std::fs::write(t.join("target"), b"secret").unwrap();
    std::fs::create_dir(t.join("tdir")).unwrap();
    symlink(t.join("target"), t.join("link")).unwrap();
    symlink(t.join("tdir"), t.join("dlink")).unwrap();
    symlink(t.join("missing"), t.join("dangling")).unwrap();

    assert!(matches!(d.open_file(os("link"), false), Err(Error::Link)));
    assert!(matches!(d.open_file(os("link"), true), Err(Error::Link)));
    assert!(matches!(d.open_dir(os("dlink")), Err(Error::Link)));
    // creating over a link, even a dangling one, does not create its target
    assert!(matches!(d.create_file(os("dangling")), Err(Error::Exists)));
    assert!(matches!(d.create_dir(os("dangling")), Err(Error::Exists)));
    assert!(!t.join("missing").exists());
    // a lock file name that is a link is refused, and the target is not created
    assert!(matches!(
        d.lock_file(os("dangling")),
        Err(bridge_os::LockError::Other(Error::Link))
    ));
    assert!(!t.join("missing").exists());

    // a folder is not a file
    assert!(matches!(
        d.open_file(os("tdir"), false),
        Err(Error::WrongKind {
            expected: Kind::File,
            found: Kind::Dir
        })
    ));
    // the real file opens
    let mut s = String::new();
    d.open_file(os("target"), false)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "secret");
}

/// A FIFO put where a file is expected is refused without hanging.
#[test]
fn fifo_is_refused_without_blocking() {
    let t = Temp::new("fifo");
    let d = walk(t.path()).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(t.join("pipe"))
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(
        d.open_file(os("pipe"), false),
        Err(Error::WrongKind {
            expected: Kind::File,
            found: Kind::Other
        })
    ));
    assert!(matches!(
        d.lock_file(os("pipe")),
        Err(bridge_os::LockError::Other(Error::WrongKind { .. }))
    ));
}

#[test]
fn names_must_be_single_components() {
    let t = Temp::new("names");
    let d = walk(t.path()).unwrap();
    std::fs::create_dir(t.join("sub")).unwrap();
    std::fs::write(t.join("sub/f"), b"").unwrap();
    for bad in ["", ".", "..", "sub/f", "/etc/passwd", "a\0b"] {
        assert!(
            matches!(d.open_file(os(bad), false), Err(Error::BadPath)),
            "{bad:?}"
        );
        assert!(matches!(d.stat_at(os(bad)), Err(Error::BadPath)), "{bad:?}");
        assert!(
            matches!(d.open_dir(os(bad)), Err(Error::BadPath)),
            "{bad:?}"
        );
        assert!(
            matches!(d.create_file(os(bad)), Err(Error::BadPath)),
            "{bad:?}"
        );
    }
    assert!(d.stat_at(os("absent")).unwrap_err().is_not_found());
}

/// `store.init -> store` must never replace an existing `store` (design W5): not a file, and not
/// an empty folder either, which a plain `rename` would silently replace.
#[test]
fn rename_noreplace_refuses_an_existing_target() {
    let t = Temp::new("rename");
    let d = walk(t.path()).unwrap();
    std::fs::write(t.join("new"), b"new").unwrap();
    std::fs::write(t.join("old"), b"old").unwrap();
    assert!(matches!(
        d.rename_noreplace(os("new"), &d, os("old")),
        Err(Error::Exists)
    ));
    assert_eq!(std::fs::read(t.join("old")).unwrap(), b"old");
    assert_eq!(std::fs::read(t.join("new")).unwrap(), b"new");

    // folders: onto an empty folder
    std::fs::create_dir(t.join("store.init")).unwrap();
    std::fs::write(t.join("store.init/db"), b"db").unwrap();
    std::fs::create_dir(t.join("store")).unwrap();
    assert!(matches!(
        d.rename_noreplace(os("store.init"), &d, os("store")),
        Err(Error::Exists)
    ));
    assert!(t.join("store.init/db").exists());
    assert_eq!(std::fs::read_dir(t.join("store")).unwrap().count(), 0);
    // onto a dangling link: the link is a name too
    symlink(t.join("nowhere"), t.join("dangling")).unwrap();
    assert!(matches!(
        d.rename_noreplace(os("new"), &d, os("dangling")),
        Err(Error::Exists)
    ));

    // without a target it works, also into another folder
    std::fs::remove_dir(t.join("store")).unwrap();
    d.rename_noreplace(os("store.init"), &d, os("store"))
        .unwrap();
    assert_eq!(std::fs::read(t.join("store/db")).unwrap(), b"db");
    assert!(!t.join("store.init").exists());
    let store = d.open_dir(os("store")).unwrap();
    d.rename_noreplace(os("new"), &store, os("moved")).unwrap();
    assert_eq!(std::fs::read(t.join("store/moved")).unwrap(), b"new");
}

#[test]
fn rename_replace_replaces_a_file() {
    let t = Temp::new("replace");
    let d = walk(t.path()).unwrap();
    let mut f = d.create_file(os("A.tmp")).unwrap();
    f.write_all(b"two").unwrap();
    f.sync_all().unwrap();
    std::fs::write(t.join("A"), b"one").unwrap();
    d.rename_replace(os("A.tmp"), &d, os("A")).unwrap();
    assert_eq!(std::fs::read(t.join("A")).unwrap(), b"two");
    assert!(!t.join("A.tmp").exists());
    d.sync().unwrap();
}

#[test]
fn remove_file_removes_names_never_targets_or_folders() {
    let t = Temp::new("remove");
    let d = walk(t.path()).unwrap();
    std::fs::write(t.join("target"), b"kept").unwrap();
    symlink(t.join("target"), t.join("link")).unwrap();
    d.remove_file(os("link")).unwrap();
    assert!(std::fs::symlink_metadata(t.join("link")).is_err());
    assert_eq!(std::fs::read(t.join("target")).unwrap(), b"kept");
    d.remove_file(os("target")).unwrap();
    assert!(!t.join("target").exists());
    assert!(d.remove_file(os("target")).unwrap_err().is_not_found());
    std::fs::create_dir(t.join("sub")).unwrap();
    assert!(d.remove_file(os("sub")).is_err());
    assert!(t.join("sub").is_dir());
    for bad in ["", ".", "..", "a/b"] {
        assert!(
            matches!(d.remove_file(os(bad)), Err(Error::BadPath)),
            "{bad:?}"
        );
    }
}

#[test]
fn temp_folder_is_local() {
    let t = Temp::new("local");
    let d = walk(t.path()).unwrap();
    assert_eq!(d.locality().unwrap(), Locality::Local);
    // Linux: POSIX ACLs are covered by the mode check; macOS: a fresh folder has no ACL.
    assert!(!d.has_extended_acl().unwrap());
}
