//! `exe_identity` on a real file system and real processes (docs/design/ai-cli-rooms.md §3.5,
//! SEC-PROF-02, 03, 04, 06, 10).
//!
//! Folders are made below `AGETTALK_TEST_ROOT` (on D: on Windows; `.work/env.sh` sets it, the
//! Linux check image sets its own) and removed at the end of each test.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use bridge_os::exe_identity::{
    HeldDir, IdentityError, measure, open_and_hash, open_entry_file, verify_running,
};

/// SHA-256 of `b"first version"`.
const FIRST_SHA: &str = "80d8f975e768eecac59d22a788bf8e811e51ca85e309ee47f1e821e3e58280f2";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Another spelling of the canonical `p` that leads to the same object. Windows: without the
/// `\\?\` prefix (a verbatim path would not resolve `.`). Unix: with a `.` component.
fn other_spelling(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_str().unwrap();
        PathBuf::from(
            s.strip_prefix(r"\\?\")
                .unwrap_or_else(|| panic!("not verbatim: {s}")),
        )
    }
    #[cfg(unix)]
    {
        p.parent().unwrap().join(".").join(p.file_name().unwrap())
    }
}

/// A fresh, private folder below the test root (canonical), removed on drop.
struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Temp {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::var_os("AGETTALK_TEST_ROOT")
            .filter(|r| !r.is_empty())
            .map(PathBuf::from)
            .expect("AGETTALK_TEST_ROOT is not set (source .work/env.sh)");
        #[cfg(windows)]
        assert!(
            !root
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("C:"),
            "AGETTALK_TEST_ROOT must not be on C: ({})",
            root.display()
        );
        fs::create_dir_all(&root).unwrap();
        let p = root.join(format!(
            "bridge-os-exe-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Temp(fs::canonicalize(&p).unwrap())
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        fs::write(&p, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        p
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Ends the child on every path out of a test.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(program: &Path, args: &[&str], cwd: &Path) -> Running {
    Running(
        Command::new(program)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {}: {e}", program.display())),
    )
}

// ---- Both platforms ----

#[test]
fn an_approved_file_opens_again_and_is_hashed_on_the_handle() {
    let t = Temp::new("match");
    let exe = t.file("tool.exe", b"first version");
    let held = measure(&exe).unwrap();
    let snap = held.snapshot().clone();
    assert_eq!(snap.size, 13);
    assert_eq!(hex(&snap.sha256), FIRST_SHA);
    assert_eq!(held.canonical_path(), snap.canonical_path.as_path());
    drop(held);

    let again = open_and_hash(&exe, &snap).unwrap();
    assert_eq!(again.snapshot(), &snap);
    // Two holds at once (two rooms of one profile).
    let third = open_and_hash(&exe, &snap).unwrap();
    drop((again, third));
    fs::remove_file(&exe).unwrap();
}

#[test]
fn content_changed_after_approval_is_refused() {
    let t = Temp::new("changed");
    let exe = t.file("tool.exe", b"first version");
    let snap = measure(&exe).unwrap().snapshot().clone();

    // Same size, other bytes (written in place: same file ID).
    fs::write(&exe, b"FIRST version").unwrap();
    match open_and_hash(&exe, &snap) {
        Err(IdentityError::HashMismatch { found }) => assert_ne!(hex(&found), FIRST_SHA),
        other => panic!("{other:?}"),
    }
    // Other size.
    fs::write(&exe, b"second, longer version").unwrap();
    assert!(matches!(
        open_and_hash(&exe, &snap),
        Err(IdentityError::SizeMismatch { found: 22 })
    ));
}

#[test]
fn a_replaced_file_is_refused_even_with_the_same_content() {
    let t = Temp::new("replaced");
    let exe = t.file("tool.exe", b"first version");
    let snap = measure(&exe).unwrap().snapshot().clone();
    // Put a new file with the same bytes at the same name: another file ID.
    let fresh = t.file("fresh.exe", b"first version");
    fs::remove_file(&exe).unwrap();
    fs::rename(&fresh, &exe).unwrap();
    assert!(matches!(
        open_and_hash(&exe, &snap),
        Err(IdentityError::FileIdMismatch { .. })
    ));
}

#[test]
fn a_moved_file_is_refused_by_its_path() {
    let t = Temp::new("moved");
    let exe = t.file("tool.exe", b"first version");
    let snap = measure(&exe).unwrap().snapshot().clone();
    let moved = t.0.join("moved.exe");
    fs::rename(&exe, &moved).unwrap();
    match open_and_hash(&moved, &snap) {
        Err(IdentityError::PathMismatch { found }) => {
            assert_eq!(found.file_name().unwrap(), "moved.exe")
        }
        other => panic!("{other:?}"),
    }
    // Nothing at the approved path any more: an error, never a search for something else.
    assert!(matches!(
        open_and_hash(&exe, &snap),
        Err(IdentityError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound
    ));
}

#[test]
fn entry_files_are_checked_by_canonical_path_and_hash() {
    let t = Temp::new("entry");
    let script = t.file("cli.js", b"first version");
    let snap = measure(&script).unwrap().snapshot().clone();
    let path = snap.canonical_path.clone();
    open_entry_file(&path, &snap.sha256).unwrap();
    assert!(matches!(
        open_entry_file(&path, &[0; 32]),
        Err(IdentityError::HashMismatch { .. })
    ));
    // A path that only leads to the file is not the approved (canonical) one.
    let dotted = other_spelling(&path);
    assert!(matches!(
        open_entry_file(&dotted, &snap.sha256),
        Err(IdentityError::PathMismatch { .. })
    ));
}

#[test]
fn working_folders_must_exist_and_be_canonical() {
    let t = Temp::new("cwd");
    let work = t.0.join("work");
    fs::create_dir(&work).unwrap();
    let held = HeldDir::open(&work).unwrap();
    let canonical = held.canonical_path().to_path_buf();
    drop(held);
    let again = HeldDir::open_cwd(&canonical).unwrap();
    assert_eq!(again.canonical_path(), canonical.as_path());
    drop(again);

    // SEC-PROF-10: a folder that is not there fails; nothing falls back to the home folder.
    let missing = canonical.with_file_name("missing");
    assert!(matches!(
        HeldDir::open_cwd(&missing),
        Err(IdentityError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound
    ));
    // A file is not a folder.
    let file = t.file("plain.txt", b"x");
    let file = fs::canonicalize(file).unwrap();
    assert!(matches!(
        HeldDir::open_cwd(&file),
        Err(IdentityError::NotADirectory)
    ));
    // Not the canonical spelling.
    let dotted = other_spelling(&canonical);
    assert!(matches!(
        HeldDir::open_cwd(&dotted),
        Err(IdentityError::CwdMismatch { .. })
    ));
    // A file is not opened as a working folder either way round.
    assert!(measure(&canonical).is_err());
}

// ---- Windows ----

#[cfg(windows)]
mod windows {
    use super::*;
    use std::fs::OpenOptions;

    const ERROR_SHARING_VIOLATION: i32 = 32;

    fn system32(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        PathBuf::from(root).join("System32").join(name)
    }

    fn is_sharing_violation(r: std::io::Result<()>) -> bool {
        matches!(r, Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
    }

    #[test]
    fn canonical_paths_are_final_paths() {
        let t = Temp::new("final");
        let exe = t.file("tool.exe", b"first version");
        let held = measure(&exe).unwrap();
        let s = held.canonical_path().to_string_lossy().into_owned();
        assert!(s.starts_with(r"\\?\"), "{s}");
        assert!(s.ends_with(r"\tool.exe"), "{s}");
        drop(held);
        // A requested path that is not canonical still reaches the approved file.
        let snap = measure(&exe).unwrap().snapshot().clone();
        let dotted = other_spelling(&snap.canonical_path);
        open_and_hash(&dotted, &snap).unwrap();
    }

    /// SEC-PROF-04 (Windows), N2: while the file is held it cannot be written, deleted or
    /// renamed, so `claude.exe` cannot disappear and let `PATHEXT` find a `claude.cmd`.
    #[test]
    fn a_held_file_cannot_be_written_deleted_or_renamed() {
        let t = Temp::new("held");
        let exe = t.file("tool.exe", b"first version");
        let cmd = t.0.join("tool.cmd");
        let held = measure(&exe).unwrap();

        assert!(is_sharing_violation(fs::remove_file(&exe)));
        assert!(is_sharing_violation(fs::rename(&exe, &cmd)));
        assert!(is_sharing_violation(
            OpenOptions::new().write(true).open(&exe).map(drop)
        ));
        assert!(is_sharing_violation(
            OpenOptions::new().append(true).open(&exe).map(drop)
        ));
        assert!(exe.exists() && !cmd.exists());
        assert_eq!(fs::read(&exe).unwrap(), b"first version");

        drop(held);
        fs::rename(&exe, &cmd).unwrap();
        fs::remove_file(&cmd).unwrap();
    }

    /// An open for writing that is already there makes the hold fail, closed.
    #[test]
    fn a_file_open_for_writing_cannot_be_held() {
        let t = Temp::new("writer");
        let exe = t.file("tool.exe", b"first version");
        let writer = OpenOptions::new().write(true).open(&exe).unwrap();
        assert!(matches!(
            measure(&exe),
            Err(IdentityError::Io(e)) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
        ));
        drop(writer);
        measure(&exe).unwrap();
    }

    /// N1: a held working folder cannot be renamed or deleted.
    #[test]
    fn a_held_folder_cannot_be_deleted_or_renamed() {
        let t = Temp::new("dirheld");
        let work = t.0.join("work");
        fs::create_dir(&work).unwrap();
        let held = HeldDir::open(&work).unwrap();
        assert!(fs::remove_dir(&work).is_err());
        assert!(fs::rename(&work, t.0.join("elsewhere")).is_err());
        assert!(work.is_dir());
        drop(held);
        fs::rename(&work, t.0.join("elsewhere")).unwrap();
    }

    /// The check after the start: the process runs the held file; another program is refused.
    #[test]
    fn verify_running_compares_the_image_file() {
        let t = Temp::new("run");
        let cwd = HeldDir::open(&t.0).unwrap();
        let cmd = measure(&system32("cmd.exe")).unwrap();

        // `cmd /k` with stdin from us waits for input and ends when stdin closes.
        let child = spawn(
            cmd.canonical_path(),
            &["/d", "/q", "/k"],
            cwd.canonical_path(),
        );
        verify_running(child.0.id(), &cmd, &cwd).unwrap();
        // The held file stays held while the child runs.
        drop(child);

        // `sort` reads stdin until it closes.
        let other = spawn(&system32("sort.exe"), &[], cwd.canonical_path());
        match verify_running(other.0.id(), &cmd, &cwd) {
            Err(IdentityError::ImageMismatch { found }) => {
                assert_ne!(found, cmd.snapshot().file_id)
            }
            r => panic!("{r:?}"),
        }
    }

    /// Process ID 0 (the idle process) is never a child: an error, not a pass.
    #[test]
    fn verify_running_refuses_pid_zero() {
        let t = Temp::new("pid0");
        let cwd = HeldDir::open(&t.0).unwrap();
        let cmd = measure(&system32("cmd.exe")).unwrap();
        assert!(verify_running(0, &cmd, &cwd).is_err());
    }
}

// ---- Linux and macOS ----

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn chmod(p: &Path, mode: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn system(name: &str) -> PathBuf {
        for dir in ["/usr/bin", "/bin"] {
            let p = Path::new(dir).join(name);
            if p.exists() {
                return fs::canonicalize(p).unwrap();
            }
        }
        panic!("{name} not found");
    }

    /// SEC-PROF-06: setuid and setgid files are refused.
    #[test]
    fn setid_files_are_refused() {
        let t = Temp::new("setid");
        let exe = t.file("tool", b"first version");
        for mode in [0o4700, 0o2700] {
            chmod(&exe, mode);
            assert!(
                matches!(measure(&exe), Err(IdentityError::SetId { .. })),
                "{mode:o}"
            );
        }
    }

    /// SEC-PROF-06: a file or parent folder that group or others may write is refused.
    #[test]
    fn files_and_parents_writable_by_others_are_refused() {
        let t = Temp::new("mode");
        let exe = t.file("tool", b"first version");
        for mode in [0o720, 0o702, 0o777] {
            chmod(&exe, mode);
            match measure(&exe) {
                Err(IdentityError::Mode { at, .. }) => assert_eq!(at, exe),
                r => panic!("{mode:o}: {r:?}"),
            }
        }
        chmod(&exe, 0o700);
        measure(&exe).unwrap();
        for mode in [0o770, 0o1777] {
            chmod(&t.0, mode);
            match measure(&exe) {
                Err(IdentityError::Mode { at, .. }) => assert_eq!(at, t.0),
                r => panic!("{mode:o}: {r:?}"),
            }
        }
        chmod(&t.0, 0o700);
    }

    /// SEC-PROF-03: the link was approved with one target; pointed elsewhere, it is refused.
    #[test]
    fn a_retargeted_link_is_refused() {
        let t = Temp::new("link");
        let a = t.file("a", b"first version");
        let b = t.file("b", b"first version");
        let link = t.0.join("tool");
        symlink(&a, &link).unwrap();
        let snap = measure(&link).unwrap().snapshot().clone();
        assert_eq!(snap.canonical_path, a);
        open_and_hash(&link, &snap).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(&b, &link).unwrap();
        match open_and_hash(&link, &snap) {
            Err(IdentityError::PathMismatch { found }) => assert_eq!(found, b),
            r => panic!("{r:?}"),
        }
    }

    /// The check after the start: image (device, inode) and working folder.
    #[test]
    fn verify_running_compares_image_and_working_folder() {
        let t = Temp::new("run");
        let cwd = HeldDir::open(&t.0).unwrap();
        let sleep = measure(&system("sleep")).unwrap();
        let cat = measure(&system("cat")).unwrap();

        let child = spawn(sleep.canonical_path(), &["30"], cwd.canonical_path());
        verify_running(child.0.id(), &sleep, &cwd).unwrap();
        assert!(matches!(
            verify_running(child.0.id(), &cat, &cwd),
            Err(IdentityError::ImageMismatch { .. })
        ));
        drop(child);

        // Started in another folder than the held one.
        let elsewhere = spawn(sleep.canonical_path(), &["30"], Path::new("/"));
        assert!(matches!(
            verify_running(elsewhere.0.id(), &sleep, &cwd),
            Err(IdentityError::RunningCwdMismatch { .. })
        ));
    }

    /// Unix cannot forbid a change while the file is held: a change since the hash is refused.
    #[test]
    fn a_file_changed_since_the_hash_is_refused_after_the_start() {
        let t = Temp::new("touched");
        let cwd = HeldDir::open(&t.0).unwrap();
        let copy = t.0.join("mysleep");
        fs::copy(system("sleep"), &copy).unwrap();
        chmod(&copy, 0o700);
        let held = measure(&copy).unwrap();
        let child = spawn(held.canonical_path(), &["30"], cwd.canonical_path());
        verify_running(child.0.id(), &held, &cwd).unwrap();
        // The change time has a coarse clock on some file systems: let one tick pass.
        std::thread::sleep(std::time::Duration::from_millis(50));
        // A mode change moves the change time (the content of a running file cannot be written:
        // ETXTBSY).
        chmod(&copy, 0o500);
        assert!(matches!(
            verify_running(child.0.id(), &held, &cwd),
            Err(IdentityError::ChangedWhileHeld)
        ));
    }
}
