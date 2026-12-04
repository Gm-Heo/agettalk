//! Fails when the locked mio or Tokio changes, because parts of the pipe transport rely on how
//! exactly these versions work. It compares their version, source and checksum.
//!
//! It also goes through everything else that this package depends on in the lock file. Each
//! package must come from crates.io and have a checksum, except for our own three, which must
//! have neither. So a git or patched dependency fails too. The other checksums aren't compared with
//! reviewed values here.
//!
//! **This only reads the lock file. It doesn't prove that a build used it, or `--locked`.**
//! Without `--locked`, Cargo may change the lock file before it builds. Check the build command
//! separately.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[path = "common/test_dir.rs"]
mod test_dir;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const MIO: &str = "1.2.5";
const MIO_CHECKSUM: &str = "20521a903f02b0a573cd6840e9d0a5a0cc043d361fe924092cd70f8556cc9c4a";
const TOKIO: &str = "1.54.1";
const TOKIO_CHECKSUM: &str = "b52fd3255258d26fac7264ab5a76b53c13367136dc011d3d6ad4f8ed070396a3";
/// The only packages without a source. They are in this repository. bridge-os is the Linux and
/// macOS system call crate of the Unix socket transport.
const OURS: [&str; 3] = ["bridge-admin", "bridge-protocol", "bridge-os"];

const TO_DO: &str = "A locked version isn't the reviewed one (mio 1.2.5, Tokio 1.54.1). Before \
changing the version in this test:
1. Re-read the new mio's `sys/windows/named_pipe.rs`, and Tokio's `named_pipe.rs`, \
`poll_evented.rs` and `registration.rs`:
   - The client uses `NamedPipeClient::from_raw_handle` with a handle that we opened. That must \
still take ownership (also on an error) and expect an overlapped handle without a port.
   - A server that disconnects must still show up as error 233 on the client, not as another \
error.
   - `timeout_at` must still poll its future before its timer. The frame code and the client \
check the clock themselves because of that.
   - The server uses no mio pipe, so nothing needs to be re-checked for it. Never move it back \
to mio unless mio no longer holds a mutex during `DisconnectNamedPipe` that its completion \
handlers also need.
2. Re-read Tokio's `signal/windows/sys.rs`: with a subscriber, its console handler must still \
return TRUE for Ctrl-C and Ctrl-Break, and must still not return for close, logoff and \
shutdown (the daemon's shutdown design relies on it, appendix A30.5).
3. On the Windows build to be released, run every transport test at least 5 times with \
AGETTALK_REQUIRE_ALL=1, which also needs AGETTALK_TEST_APP_CONTAINER=1 and the G4 tests. \
Skipped isn't passed. Especially:
   - another_writer_cannot_lend_its_identity_to_the_first_frame (the race)
   - control_read_ahead_replaces_the_identity_of_the_frames_sender
   - an_unchecked_connection_never_reads_ahead_or_writes
   - direct_operations_can_be_dropped_at_any_time
   - leftover_bytes_do_not_reach_the_next_client
   - a_client_from_before_the_first_disconnect_is_cut_off
   - every test of the low bit
   - mio_operations_survive_a_thread_exit
   - every test named no_step_depends_on_*";

/// The lock file that Cargo uses for the package in `package`: the one next to the nearest
/// manifest with a `[workspace]` table. Other lock files on the way are unused leftovers.
fn lock_file(package: &Path) -> Result<PathBuf, String> {
    for dir in package.ancestors() {
        let Ok(manifest) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let is_workspace = manifest.lines().any(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            line == "[workspace]" || line.starts_with("[workspace.")
        });
        if is_workspace {
            let lock = dir.join("Cargo.lock");
            return if lock.is_file() {
                Ok(lock)
            } else {
                Err(format!("there is no {}", lock.display()))
            };
        }
    }
    Err(format!("no workspace above {}", package.display()))
}

/// One `[[package]]` of a lock file. A missing field is empty.
#[derive(Debug, Default, Clone)]
struct Locked {
    version: String,
    source: String,
    checksum: String,
    /// Only their names.
    dependencies: Vec<String>,
}

/// All packages in a lock file, by name. A name can have several versions.
fn packages(lock: &str) -> BTreeMap<String, Vec<Locked>> {
    let mut all = BTreeMap::<_, Vec<_>>::new();
    for entry in lock.split("[[package]]").skip(1) {
        let (mut name, mut package) = (String::new(), Locked::default());
        for line in entry.lines().map(str::trim) {
            if line.starts_with("[[") {
                break; // another kind of entry, such as unused patches
            }
            if let Some((key, value)) = line.split_once(" = ") {
                let value = value.trim_matches('"').to_owned();
                match key {
                    "name" => name = value,
                    "version" => package.version = value,
                    "source" => package.source = value,
                    "checksum" => package.checksum = value,
                    _ => {}
                }
            } else if let Some(item) = line.strip_prefix('"') {
                // "name", "name version" or "name version (source)"
                let end = item.find([' ', '"']).unwrap_or(item.len());
                package.dependencies.push(item[..end].to_owned());
            }
        }
        all.entry(name).or_default().push(package);
    }
    all
}

fn check(package: &Path) -> Result<(), String> {
    let path = lock_file(package)?;
    let lock = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let path = path.display();
    let all = packages(&lock);
    for (name, version, checksum) in [("mio", MIO, MIO_CHECKSUM), ("tokio", TOKIO, TOKIO_CHECKSUM)]
    {
        let found = all.get(name).cloned().unwrap_or_default();
        let found: Vec<_> = found.iter().map(|p| p.version.as_str()).collect();
        if found != [version] {
            return Err(format!("{path}: {name} {found:?}\n{TO_DO}"));
        }
        let Locked {
            source,
            checksum: found,
            ..
        } = &all[name][0];
        if source != CRATES_IO || found != checksum {
            return Err(format!(
                "{path}: {name}: not the reviewed source and checksum: {source:?}, {found:?}\n{TO_DO}"
            ));
        }
    }

    // Everything this package depends on. Where a name has several versions, all of them count.
    let (mut seen, mut left) = (BTreeSet::new(), vec!["bridge-admin".to_owned()]);
    while let Some(name) = left.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(found) = all.get(&name) else {
            return Err(format!("{path}: {name} is missing"));
        };
        for package in found {
            let Locked {
                version,
                source,
                checksum,
                dependencies,
            } = package;
            let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
            let ok = if OURS.contains(&name.as_str()) {
                source.is_empty() && checksum.is_empty()
            } else {
                source == CRATES_IO && checksum.len() == 64 && checksum.bytes().all(hex)
            };
            if !ok {
                return Err(format!(
                    "{path}: {name} {version}: wrong source or checksum: {source:?}, {checksum:?}"
                ));
            }
            left.extend(dependencies.iter().cloned());
        }
    }
    // Otherwise, this check would have looked at nothing.
    for name in ["mio", "tokio", "windows-sys"] {
        if !seen.contains(name) {
            return Err(format!("{path}: bridge-admin doesn't depend on {name}"));
        }
    }
    Ok(())
}

#[test]
fn the_locked_mio_and_tokio_versions_are_the_reviewed_ones() {
    if let Err(e) = check(Path::new(env!("CARGO_MANIFEST_DIR"))) {
        panic!("{e}");
    }
}

/// Deleted on drop.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Also after the crate moves into the root workspace, and never by accident.
#[test]
fn the_check_uses_the_right_lock_file_and_never_passes_without_one() {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("agettalk-lock-test-{}-{time:x}", std::process::id());
    let root = TempDir(test_dir::create(&name));
    let package = root.0.join("crates").join("member");
    std::fs::create_dir_all(&package).unwrap();
    let write = |dir: &Path, file: &str, text: &str| std::fs::write(dir.join(file), text).unwrap();
    let entry = |name: &str, version: &str, checksum: &str, dependencies: &str| {
        let source = format!("source = \"{CRATES_IO}\"\nchecksum = \"{checksum}\"\n");
        let source = if OURS.contains(&name) { "" } else { &source };
        format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n{source}dependencies = \
             [\n{dependencies}]\n"
        )
    };
    let other = "ab".repeat(32);
    let lock = |entries: &[(&str, &str)]| -> String {
        let ours = [
            entry(
                "bridge-admin",
                "0.1.0",
                "",
                " \"bridge-protocol\",\n \"tokio\",\n",
            ),
            entry("bridge-protocol", "0.1.0", "", " \"bytes 1.0.0\",\n"),
            entry("bytes", "1.0.0", &other, ""),
            entry("windows-sys", "0.61.2", &other, ""),
            // Nothing here depends on it, so it isn't checked.
            "\n[[package]]\nname = \"unrelated\"\nversion = \"1.0.0\"\n".to_owned(),
        ];
        let entry = |(name, version): &(&str, &str)| match *name {
            "mio" => entry(name, version, MIO_CHECKSUM, " \"windows-sys\",\n"),
            "tokio" => entry(name, version, TOKIO_CHECKSUM, " \"mio\",\n \"bytes\",\n"),
            _ => entry(name, version, &other, ""),
        };
        ours.into_iter().chain(entries.iter().map(entry)).collect()
    };
    let good = lock(&[("mio", MIO), ("tokio", TOKIO)]);
    let newer = lock(&[("mio", "1.2.6"), ("tokio", TOKIO)]);

    // As now: the package is its own workspace.
    write(&root.0, "Cargo.toml", "[workspace]\nmembers = []\n");
    write(&root.0, "Cargo.lock", &newer);
    write(&package, "Cargo.toml", "[package]\n[workspace] # its own\n");
    assert!(check(&package).unwrap_err().contains("there is no "));
    write(&package, "Cargo.lock", &good);
    check(&package).unwrap();

    // Later: it is a member, so the root's lock file counts, not the leftover one.
    write(
        &package,
        "Cargo.toml",
        "[package]\nversion.workspace = true\n",
    );
    let e = check(&package).unwrap_err();
    assert!(e.contains("1.2.6") && e.contains("the race"), "{e}");
    write(&root.0, "Cargo.lock", &good);
    write(&package, "Cargo.lock", &newer);
    check(&package).unwrap();

    // Other ways in which it must not pass: a missing package, two versions of one, another
    // version of only one of them, no lock file. The message names the right package.
    for (bad, package_name) in [
        (lock(&[("mio-extra", MIO), ("tokio", TOKIO)]), "mio"),
        (
            lock(&[("mio", MIO), ("mio", "0.8.0"), ("tokio", TOKIO)]),
            "mio",
        ),
        (lock(&[("mio", MIO), ("tokio", "1.54.2")]), "tokio"),
        (lock(&[("mio", MIO), ("tokio-macros", TOKIO)]), "tokio"),
        (
            lock(&[("mio", MIO), ("tokio", TOKIO), ("tokio", "1.0.0")]),
            "tokio",
        ),
        (String::new(), "mio"),
    ] {
        write(&root.0, "Cargo.lock", &bad);
        let e = check(&package).unwrap_err();
        assert!(e.contains(&format!("Cargo.lock: {package_name} [")), "{e}");
    }

    // The versions are right, but the source or the checksum isn't, for mio, Tokio, or anything
    // else that the package depends on, directly or not.
    let git = "git+https://example.invalid/fork#0123";
    let of = |name: &str, line: &str, new: &str| {
        let start = good.find(&format!("name = \"{name}\"")).unwrap();
        let (before, after) = good.split_at(start);
        assert!(after.contains(line), "{name}: {line}");
        format!("{before}{}", after.replacen(line, new, 1))
    };
    let source = format!("source = \"{CRATES_IO}\"\n");
    let bytes_sum = format!("checksum = \"{other}\"\n");
    for (bad, why) in [
        (of("mio", MIO_CHECKSUM, &other), "mio: not the reviewed"),
        (
            of("tokio", TOKIO_CHECKSUM, &other),
            "tokio: not the reviewed",
        ),
        (of("mio", CRATES_IO, git), "mio: not the reviewed"),
        (of("tokio", &source, ""), "tokio: not the reviewed"),
        (of("bytes", CRATES_IO, git), "bytes 1.0.0: wrong source"),
        (of("bytes", &source, ""), "bytes 1.0.0: wrong source"),
        (of("bytes", &bytes_sum, ""), "bytes 1.0.0: wrong source"),
        (of("bytes", &other, "ab"), "bytes 1.0.0: wrong source"),
        (of("bytes", &other, &"AB".repeat(32)), "bytes 1.0.0: wrong"),
        (
            of("windows-sys", CRATES_IO, git),
            "windows-sys 0.61.2: wrong",
        ),
        (
            of(
                "bridge-protocol",
                "dependencies",
                &format!("{source}dependencies"),
            ),
            "bridge-protocol 0.1.0: wrong source",
        ),
        (
            of("bytes", "name = \"bytes\"", "name = \"x\""),
            "bytes is missing",
        ),
        (
            of("bridge-admin", " \"tokio\",\n", ""),
            "bridge-admin doesn't depend on mio",
        ),
    ] {
        write(&root.0, "Cargo.lock", &bad);
        let e = check(&package).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }
    write(&root.0, "Cargo.lock", &good);
    check(&package).unwrap();
    std::fs::remove_file(root.0.join("Cargo.lock")).unwrap();
    assert!(check(&package).unwrap_err().contains("there is no "));
}

// ---- build settings: serde_json (appendices A19 and A30) ---------------------------------------

/// The `cargo tree -e features` output for `serde_json`, from the root workspace.
fn serde_json_features(selection: &[&str]) -> String {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tree", "--locked", "--offline", "-e", "features"])
        .args(["--prefix", "none", "-i", "serde_json"])
        .args(selection)
        .output()
        .expect("cargo tree didn't start");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "cargo tree {selection:?}: {errors}"
    );
    text
}

/// serde_json's `arbitrary_precision` turns numbers into maps for every decoder that shares the
/// feature resolution, so one crate that enables it would break this crate's decoders in the same
/// build. The runtime test in `protocol.rs` only sees the feature set of the build that runs it.
/// This one asks Cargo for the resolved features of several selections: the whole workspace
/// (which includes the daemon and all its dev-dependencies), the daemon on its own with
/// `test-hooks`, and this crate on its own. It fails if the feature appears anywhere.
#[test]
fn serde_json_arbitrary_precision_is_off_in_every_workspace_build() {
    for selection in [
        &["--workspace", "--all-features"][..],
        &["-p", "bridge-daemon", "--all-features"],
        &["-p", "bridge-daemon"],
        &["-p", "bridge-admin"],
    ] {
        let tree = serde_json_features(selection);
        // The query must have found the package and its features, or it proves nothing.
        assert!(
            tree.contains("serde_json v1.0.154"),
            "{selection:?}: {tree}"
        );
        assert!(tree.contains("feature \"std\""), "{selection:?}: {tree}");
        assert!(
            !tree.contains("arbitrary_precision"),
            "serde_json's arbitrary_precision is on for {selection:?}:\n{tree}"
        );
    }
    // The daemon and this crate share the one package, so they can't differ.
    let daemon = serde_json_features(&["-p", "bridge-daemon"]);
    assert!(daemon.contains("bridge-daemon"), "{daemon}");
}
