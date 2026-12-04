//! Cases with a second real account: the fixture tree that root builds in
//! scripts/linux-check/Dockerfile (entries owned by `AGETTALK_OS_OTHER_UID` and by root).
//!
//! `#[ignore]`d, because they need that tree; the container runs them with
//! `scripts/linux-check.sh test -p bridge-os -- --include-ignored`.
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use bridge_os::meta::{check_private_dir, check_private_file};
use bridge_os::{Dir, Error, LockError, Meta, Violation};
use common::{fixtures, me, os, other_uid};

#[test]
#[ignore = "needs the second-account fixtures of scripts/linux-check/Dockerfile"]
fn root_owned_ancestors_are_fine() {
    let f = fixtures();
    // root-0711: we may go through but not read it, like `/home` on some systems
    for p in ["root-0755/mine", "root-sticky/mine", "root-0711/mine"] {
        let d = Dir::open_checked(&f.join(p), me()).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert_eq!(check_private_dir(&d.meta().unwrap(), me()), Ok(()), "{p}");
    }
    // ...and the listing of the folder below it is ours to read
    let d = Dir::open_checked(&f.join("root-0711/mine"), me()).unwrap();
    assert!(d.entries().unwrap().is_empty());
    // as the end of the walk it is opened for reading, which root does not allow us
    let e = Dir::open_checked(&f.join("root-0711"), me()).unwrap_err();
    assert_eq!(e.at, f.join("root-0711"));
    assert!(
        matches!(&e.error, Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
        "{e}"
    );
}

/// Root's folders where others may write (and that are not sticky): the next name could be
/// swapped by any account.
#[test]
#[ignore = "needs the second-account fixtures of scripts/linux-check/Dockerfile"]
fn writable_root_ancestors_are_refused() {
    let f = fixtures();
    for (p, at, mode) in [
        ("root-group-w/mine", "root-group-w", 0o775),
        ("root-other-w/mine", "root-other-w", 0o777),
    ] {
        let e = Dir::open_checked(&f.join(p), me()).unwrap_err();
        assert_eq!(e.at, f.join(at), "{p}");
        assert!(
            matches!(e.error, Error::Unsafe(Violation::WritableByOthers { mode: m }) if m == mode),
            "{p}: {e}"
        );
    }
}

/// Another account's folder on the way is refused even if nobody else may write in it (its owner
/// can always rename what is inside), and even if it is sticky.
#[test]
#[ignore = "needs the second-account fixtures of scripts/linux-check/Dockerfile"]
fn another_accounts_ancestor_is_refused() {
    let f = fixtures();
    let other = other_uid();
    for (p, at) in [
        ("foreign-0755/mine", "foreign-0755"),
        ("foreign-sticky/mine", "foreign-sticky"),
        // as the data folder itself
        ("foreign-0755", "foreign-0755"),
    ] {
        let e = Dir::open_checked(&f.join(p), me()).unwrap_err();
        assert_eq!(e.at, f.join(at), "{p}");
        assert!(
            matches!(e.error, Error::Unsafe(Violation::Owner { uid }) if uid == other),
            "{p}: {e}"
        );
    }
    // a folder we may not even open is refused too (fail-closed)
    let e = Dir::open_checked(&f.join("foreign-private"), me()).unwrap_err();
    assert!(
        matches!(&e.error, Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
        "{e}"
    );
}

/// Entries of another account (or root) inside our own private folder are refused, whatever
/// their mode: judged by `lstat` without opening, and by `fstat` when they can be opened.
#[test]
#[ignore = "needs the second-account fixtures of scripts/linux-check/Dockerfile"]
fn foreign_entries_in_our_folder_are_refused() {
    let f = fixtures();
    let other = other_uid();
    let d = Dir::open_checked(&f.join("mine-mixed"), me()).unwrap();
    assert_eq!(check_private_dir(&d.meta().unwrap(), me()), Ok(()));

    assert_eq!(
        check_private_file(&d.stat_at(os("mine-file")).unwrap(), me()),
        Ok(())
    );
    for (name, uid) in [
        ("foreign-file", other),
        ("foreign-readable", other),
        ("root-file", 0),
    ] {
        assert_eq!(
            check_private_file(&d.stat_at(os(name)).unwrap(), me()),
            Err(Violation::Owner { uid }),
            "{name}"
        );
    }
    assert_eq!(
        check_private_dir(&d.stat_at(os("foreign-dir")).unwrap(), me()),
        Err(Violation::Owner { uid: other })
    );
    // opened: the handle says the same
    let file = d.open_file(os("foreign-readable"), false).unwrap();
    assert_eq!(
        check_private_file(&Meta::of(&file).unwrap(), me()),
        Err(Violation::Owner { uid: other })
    );
    // a 0600 file of another account cannot even be opened
    assert!(d.open_file(os("foreign-file"), false).is_err());
    // nor taken as our lock file
    assert!(matches!(
        d.lock_file(os("foreign-file")),
        Err(LockError::Other(Error::Io(_)))
    ));
    // another account's link is a link: not followed
    assert!(matches!(
        d.open_file(os("foreign-link"), false),
        Err(Error::Link)
    ));

    let mut names = d.entries().unwrap();
    names.sort();
    assert_eq!(
        names,
        [
            "foreign-dir",
            "foreign-file",
            "foreign-link",
            "foreign-readable",
            "mine-file",
            "root-file"
        ]
    );
}
