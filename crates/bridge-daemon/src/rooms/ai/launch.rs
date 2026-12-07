//! Starting the process of an AI room (design §3.5, T43-T46, N1-N3, S6 required (b)).
//!
//! The start is split in two types so that it cannot be done out of order:
//! 1. [`Launcher::prepare`] is §3.5 steps 1-3: open and hash the executable against the
//!    approved values (canonical path, file ID, size, SHA-256), every entry file, and the working
//!    folder (canonical path). Its [`Prepared`] keeps them open.
//! 2. [`Prepared::spawn`] is steps 4-5: spawn the held file in the held folder and check the
//!    running process ([`exe_identity::verify_running`]) **before a single byte of input**, then
//!    let the handles go.
//!
//! There is no way to spawn without a [`Prepared`], and the room actor calls `prepare` on every
//! start, a restored `Approved` profile and a restart included. `startable` alone never runs
//! anything.
//!
//! [`PtyLauncher`] is the real one (bridge-pty, bridge-os). Tests use fakes of the traits.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bridge_os::exe_identity::{self, ExeSnapshot, HeldDir, HeldExe, IdentityError};
use bridge_pty::{PtyError, PtyEvent, PtySession, SpawnOptions, SpawnSpec};
use bridge_rooms::exec_profile::{
    ExecProfileSpec, FileId, MAX_PTY_COLS, MAX_PTY_ROWS, MIN_PTY_COLS, MIN_PTY_ROWS,
    ReapprovalReason,
};
use tokio::sync::mpsc;

use super::types::{CreateFailed, FailCode, Stage};

/// Output chunks buffered between the PTY reader and the room actor (64 × 8 KiB, design §4.2).
pub const PTY_CHANNEL: usize = 64;

/// Everything a start needs, decided by the Bridge from the approved profile. Nothing in it comes
/// from the phone except the choice of `cwd` by index and `resume`.
#[derive(Debug, Clone)]
pub struct LaunchPlan {
    pub profile_id: String,
    pub spec: ExecProfileSpec,
    /// The digest seen at validation; compared again right before the spawn and at `active`.
    pub digest: [u8; 32],
    /// One of `spec.cwd_choices`, as approved (canonical).
    pub cwd: String,
    /// `spec.args`, or `spec.resume_args` for "이어서 시작". A user message is never an argument.
    pub args: Vec<String>,
    /// The child's whole environment ([`child_environment`]).
    pub env: Vec<(OsString, OsString)>,
    pub rows: u16,
    pub cols: u16,
}

/// The child's terminal, shared by the room actor and its writer thread.
pub trait Terminal: Send + Sync {
    /// Write to the child's input. **May block** (a child that does not read): only the writer
    /// thread calls it.
    fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError>;
    /// Does not block.
    fn resize(&self, rows: u16, cols: u16) -> Result<(), PtyError>;
    /// End the child; input is locked at once. Does not block. `PtySession`: Windows closes the
    /// pseudo console's process, Unix signals the process group.
    fn kill(&self);
}

impl Terminal for PtySession {
    fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError> {
        PtySession::write_input(self, bytes)
    }
    fn resize(&self, rows: u16, cols: u16) -> Result<(), PtyError> {
        PtySession::resize(self, rows, cols)
    }
    fn kill(&self) {
        PtySession::kill(self);
    }
}

/// A started, checked process.
pub struct Launched {
    pub terminal: Arc<dyn Terminal>,
    /// Output, then `Exited` last.
    pub events: mpsc::Receiver<PtyEvent>,
}

/// §3.5 steps 1-3. Called on the room's own thread: it may block (hashing).
pub trait Launcher: Send + Sync {
    fn prepare(&self, plan: &LaunchPlan) -> Result<Box<dyn Prepared>, CreateFailed>;
}

/// The files and folder held open by [`Launcher::prepare`]; §3.5 steps 4-5.
pub trait Prepared: Send {
    fn spawn(self: Box<Self>) -> Result<Launched, CreateFailed>;
}

/// Where `env.pass` values come from: the Bridge's environment, read by name at each start.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<OsString> + Send + Sync>;

/// The real environment lookup.
pub fn bridge_environment() -> EnvLookup {
    Arc::new(|name: &str| std::env::var_os(name))
}

/// The child's environment (N3, SEC-PROF-09): the base list of this OS and `TERM`, then the
/// profile's `env.set`, then its `env.pass` names that the Bridge has a value for. A later
/// entry replaces an earlier one of the same name (case-insensitive on Windows). A
/// Bridge-internal name (`AGETTALK_*`) is refused even though registration already refuses it.
pub fn child_environment(
    spec: &ExecProfileSpec,
    get: &(dyn Fn(&str) -> Option<OsString> + Send + Sync),
) -> Result<Vec<(OsString, OsString)>, CreateFailed> {
    let invalid = || CreateFailed::new(Stage::Validating, FailCode::ProfileInvalid);
    let mut env = bridge_pty::env::base_environment_from(get);
    let same = |a: &OsString, b: &str| {
        if cfg!(windows) {
            a.to_string_lossy().eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let put = |env: &mut Vec<(OsString, OsString)>, name: &str, value: OsString| {
        env.retain(|(k, _)| !same(k, name));
        env.push((OsString::from(name), value));
    };
    for v in &spec.env_set {
        if bridge_pty::env::is_internal(OsStr::new(&v.name)) {
            return Err(invalid());
        }
        put(&mut env, &v.name, OsString::from(&v.value));
    }
    for name in &spec.env_pass {
        if bridge_pty::env::is_internal(OsStr::new(name)) {
            return Err(invalid());
        }
        if let Some(value) = get(name) {
            put(&mut env, name, value);
        }
    }
    Ok(env)
}

/// The argument list: `args`, or `resume_args` for a resume (`None` when the profile has none).
pub fn argv(spec: &ExecProfileSpec, resume: bool) -> Option<Vec<String>> {
    if resume {
        spec.resume_args.clone()
    } else {
        Some(spec.args.clone())
    }
}

/// `(rows, cols)` within 10..=60 × 40..=200 (the profile's default, normally 40 × 100).
pub fn pty_size(spec: &ExecProfileSpec) -> (u16, u16) {
    (
        spec.pty_default.rows.clamp(MIN_PTY_ROWS, MAX_PTY_ROWS),
        spec.pty_default.cols.clamp(MIN_PTY_COLS, MAX_PTY_COLS),
    )
}

/// A `room.resize` size, or `None` when out of range (no clamping of what the phone asks).
pub fn checked_size(rows: u16, cols: u16) -> Option<(u16, u16)> {
    ((MIN_PTY_ROWS..=MAX_PTY_ROWS).contains(&rows) && (MIN_PTY_COLS..=MAX_PTY_COLS).contains(&cols))
        .then_some((rows, cols))
}

/// The approved identity of the executable, as `exe_identity` compares it (the daemon's
/// `exec.rs::snapshot_of`, S6 required (b): size and file ID are compared, not only the hash).
pub fn approved_snapshot(spec: &ExecProfileSpec) -> ExeSnapshot {
    ExeSnapshot {
        canonical_path: PathBuf::from(&spec.canonical_path),
        file_id: match spec.file_id {
            FileId::Windows {
                volume_serial,
                file_id,
            } => exe_identity::FileId::Windows {
                volume_serial,
                file_id,
            },
            FileId::Unix { dev, ino } => exe_identity::FileId::Unix { dev, ino },
        },
        size: spec.file_size,
        sha256: spec.file_sha256,
    }
}

/// An identity error before the start: the code, and what the PC must approve again (§3.3).
/// Every error refuses the start.
fn identity_failure(e: &IdentityError, entry: bool) -> CreateFailed {
    let reason = match e {
        IdentityError::PathMismatch { .. } => Some(ReapprovalReason::CanonicalPathChanged),
        IdentityError::FileIdMismatch { .. } => Some(ReapprovalReason::FileIdChanged),
        IdentityError::SizeMismatch { .. } | IdentityError::HashMismatch { .. } if entry => {
            Some(ReapprovalReason::EntryFileHashMismatch)
        }
        IdentityError::SizeMismatch { .. } | IdentityError::HashMismatch { .. } => {
            Some(ReapprovalReason::FileHashMismatch)
        }
        IdentityError::SetId { .. } => Some(ReapprovalReason::SetIdBit),
        _ => None,
    };
    let mut f = CreateFailed::new(Stage::Validating, FailCode::ExecIdentity);
    f.reasons.extend(reason);
    f
}

/// The real launcher: `bridge_os::exe_identity` and `bridge_pty::PtySession`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PtyLauncher;

struct PtyPrepared {
    plan: LaunchPlan,
    exe: Arc<HeldExe>,
    _entries: Vec<HeldExe>,
    dir: Arc<HeldDir>,
}

impl Launcher for PtyLauncher {
    fn prepare(&self, plan: &LaunchPlan) -> Result<Box<dyn Prepared>, CreateFailed> {
        let spec = &plan.spec;
        // Steps 1-2: canonical path, file ID, size and hash on the held handle.
        let exe =
            exe_identity::open_and_hash(Path::new(&spec.requested_path), &approved_snapshot(spec))
                .map_err(|e| identity_failure(&e, false))?;
        let mut entries = Vec::with_capacity(spec.entry_files.len());
        for e in &spec.entry_files {
            entries.push(
                exe_identity::open_entry_file(Path::new(&e.path), &e.sha256)
                    .map_err(|e| identity_failure(&e, true))?,
            );
        }
        // Step 3: the folder must be exactly the approved one (no fallback to home, N1).
        let dir = HeldDir::open_cwd(Path::new(&plan.cwd))
            .map_err(|_| CreateFailed::new(Stage::Validating, FailCode::ExecCwd))?;
        Ok(Box::new(PtyPrepared {
            plan: plan.clone(),
            exe: Arc::new(exe),
            _entries: entries,
            dir: Arc::new(dir),
        }))
    }
}

fn spawn_failure(e: &PtyError) -> CreateFailed {
    match e {
        PtyError::Identity(_) => CreateFailed::new(Stage::Identity, FailCode::ExecIdentity),
        PtyError::Cwd(_) => CreateFailed::new(Stage::Starting, FailCode::ExecCwd),
        PtyError::Env(_) => CreateFailed::new(Stage::Starting, FailCode::ProfileInvalid),
        PtyError::Io(io) => {
            let mut f = CreateFailed::new(Stage::Starting, FailCode::SpawnFailed);
            f.os_code = io.raw_os_error();
            f
        }
        _ => CreateFailed::new(Stage::Starting, FailCode::SpawnFailed),
    }
}

impl Prepared for PtyPrepared {
    fn spawn(self: Box<Self>) -> Result<Launched, CreateFailed> {
        let PtyPrepared {
            plan,
            exe,
            _entries,
            dir,
        } = *self;
        let spec = SpawnSpec {
            // The held file, never the requested path or a bare name.
            executable: exe.canonical_path().to_path_buf(),
            args: plan.args.iter().map(OsString::from).collect(),
            cwd: Some(dir.canonical_path().to_path_buf()),
            env: plan.env.clone(),
            rows: plan.rows,
            cols: plan.cols,
        };
        // Step 5, run by bridge-pty with the pid before any thread that could write exists.
        let (check_exe, check_dir) = (exe.clone(), dir.clone());
        let identity: bridge_pty::IdentityCheck = Box::new(move |pid| {
            exe_identity::verify_running(pid, &check_exe, &check_dir).map_err(|e| e.into())
        });
        let options = SpawnOptions {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            cwd_dir: Some(
                open_dir_fd(dir.canonical_path())
                    .map_err(|_| CreateFailed::new(Stage::Starting, FailCode::ExecCwd))?,
            ),
            identity: Some(identity),
        };
        let started = PtySession::spawn_with(spec, PTY_CHANNEL, options);
        // Step 6: the handles go only now (the callback's clones went with the spawn).
        drop((exe, _entries, dir));
        let (session, events) = started.map_err(|e| spawn_failure(&e))?;
        Ok(Launched {
            terminal: Arc::new(session),
            events,
        })
    }
}

/// Linux and macOS (**Unix 미확인**: not run in this slice): the folder to start in, as an open
/// descriptor. `HeldDir` does not lend its own, so the canonical path is opened again; the check
/// after the spawn compares the child's working folder with the held one (dev and inode), which
/// catches a swap in between.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_fd(path: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    Ok(std::fs::File::open(path)?.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_rooms::exec_profile::{
        ApprovalPolicy, Converter, EnvVar, ExecAccess, ExecClass, PtySize, Readiness,
    };

    fn spec() -> ExecProfileSpec {
        ExecProfileSpec {
            name: "AI".into(),
            class: ExecClass::Cli,
            requested_path: r"D:\t\tool.exe".into(),
            canonical_path: r"\\?\D:\t\tool.exe".into(),
            file_sha256: [1; 32],
            file_size: 10,
            file_id: FileId::Windows {
                volume_serial: 1,
                file_id: [2; 16],
            },
            entry_files: vec![],
            args: vec!["--a".into(), "b c".into()],
            resume_args: None,
            cwd_choices: vec![r"\\?\D:\w".into()],
            env_set: vec![],
            env_pass: vec![],
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy::default(),
            readiness: Readiness::UserConfirm,
            pty_default: PtySize::default(),
        }
    }

    fn names(env: &[(OsString, OsString)]) -> Vec<String> {
        env.iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect()
    }

    /// SEC-PROF-09: base list + TERM + declared names only; `env.pass` values come from the
    /// Bridge's environment by name; nothing else of it, `AGETTALK_*` never.
    #[test]
    fn the_environment_is_the_base_plus_what_the_profile_declares() {
        let mut s = spec();
        s.env_set = vec![EnvVar {
            name: "MODE".into(),
            value: "x".into(),
        }];
        s.env_pass = vec!["API_KEY".into(), "UNSET".into()];
        let get = |n: &str| match n {
            "PATH" => Some(OsString::from("p")),
            "API_KEY" => Some(OsString::from("secret")),
            "AGETTALK_TOKEN" | "OTHER" => Some(OsString::from("no")),
            _ => None,
        };
        let env = child_environment(&s, &get).unwrap();
        let n = names(&env);
        assert_eq!(n, ["PATH", "TERM", "MODE", "API_KEY"]);
        assert!(
            env.iter()
                .any(|(k, v)| k == "API_KEY" && v.to_string_lossy() == "secret")
        );

        // A declared name replaces the base entry instead of doubling it.
        s.env_set = vec![EnvVar {
            name: "TERM".into(),
            value: "dumb".into(),
        }];
        s.env_pass = vec![];
        let env = child_environment(&s, &get).unwrap();
        assert_eq!(names(&env), ["PATH", "TERM"]);
        assert_eq!(env[1].1, OsString::from("dumb"));

        for bad in ["AGETTALK_TOKEN", "agettalk_x"] {
            let mut s = spec();
            s.env_pass = vec![bad.into()];
            assert_eq!(
                child_environment(&s, &get).unwrap_err().code,
                FailCode::ProfileInvalid
            );
            let mut s = spec();
            s.env_set = vec![EnvVar {
                name: bad.into(),
                value: "v".into(),
            }];
            assert!(child_environment(&s, &get).is_err());
        }
    }

    #[test]
    fn argv_and_sizes() {
        let mut s = spec();
        assert_eq!(argv(&s, false).unwrap(), ["--a", "b c"]);
        assert_eq!(argv(&s, true), None);
        s.resume_args = Some(vec!["--resume".into()]);
        assert_eq!(argv(&s, true).unwrap(), ["--resume"]);
        assert_eq!(pty_size(&s), (40, 100));
        s.pty_default = PtySize { rows: 1, cols: 999 };
        assert_eq!(pty_size(&s), (10, 200));
        assert_eq!(checked_size(10, 40), Some((10, 40)));
        assert_eq!(checked_size(60, 200), Some((60, 200)));
        assert_eq!(checked_size(9, 100), None);
        assert_eq!(checked_size(40, 201), None);
    }

    #[test]
    fn the_approved_snapshot_carries_size_and_file_id() {
        let s = spec();
        let snap = approved_snapshot(&s);
        assert_eq!(snap.size, 10);
        assert_eq!(snap.sha256, [1; 32]);
        assert_eq!(
            snap.file_id,
            exe_identity::FileId::Windows {
                volume_serial: 1,
                file_id: [2; 16]
            }
        );
        assert_eq!(snap.canonical_path, PathBuf::from(r"\\?\D:\t\tool.exe"));
    }

    #[test]
    fn identity_errors_name_what_needs_approval() {
        let f = identity_failure(&IdentityError::HashMismatch { found: [0; 32] }, false);
        assert_eq!(
            (f.stage, f.code),
            (Stage::Validating, FailCode::ExecIdentity)
        );
        assert_eq!(f.reasons, [ReapprovalReason::FileHashMismatch]);
        let f = identity_failure(&IdentityError::SizeMismatch { found: 1 }, true);
        assert_eq!(f.reasons, [ReapprovalReason::EntryFileHashMismatch]);
        let f = identity_failure(&IdentityError::Timeout, false);
        assert!(f.reasons.is_empty());
        assert_eq!(f.code, FailCode::ExecIdentity);
    }
}
