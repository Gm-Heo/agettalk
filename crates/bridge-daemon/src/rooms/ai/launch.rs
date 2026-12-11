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
use bridge_pty::env::McpEnv;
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
/// from the phone except the choice of `cwd` by index and `resume`. Its `Debug` shows
/// environment names only ([`redacted_spec`]).
#[derive(Clone)]
pub struct LaunchPlan {
    pub profile_id: String,
    pub spec: ExecProfileSpec,
    /// The digest seen at validation; compared again right before the spawn and at `active`.
    pub digest: [u8; 32],
    /// One of `spec.cwd_choices`, as approved (canonical).
    pub cwd: String,
    /// `spec.args`, or `spec.resume_args` for "이어서 시작". A user message is never an argument.
    /// A lane with an MCP token also gets the Bridge's fixed, secret-free MCP config arguments
    /// (`mcp_cred::lane_mcp_args`; never the token).
    pub args: Vec<String>,
    /// The child's whole environment ([`child_environment`]). Never an `AGETTALK_*` name.
    pub env: Vec<(OsString, OsString)>,
    /// The one exception (SEC-MCP-08): the Bridge-made `AGETTALK_MCP_URL`/`AGETTALK_MCP_TOKEN`
    /// of a lane session with MCP (`mcp_cred.rs`), set by the spawn after `env`. `None` for every
    /// other start. Never argv, never logged (`Debug` shows only whether it is there).
    pub mcp_env: Option<Arc<McpEnv>>,
    /// An AI talk group lane: what `chat_root` checked when it resolved `cwd` just before (the
    /// folder's file ID and the root it is in). [`PtyLauncher`] refuses the start when the folder
    /// it opens is not that object directly in that root (a folder swapped in after the check).
    /// `None` for a start from the profile's own `cwd_choices`.
    pub cwd_identity: Option<CwdIdentity>,
    pub rows: u16,
    pub cols: u16,
}

/// The folder a lane was resolved to (`rooms::talk::chat_root_resolve`): its file ID, and the
/// canonical path and file ID of the root it is the root of or directly below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CwdIdentity {
    pub file_id: exe_identity::FileId,
    pub root: PathBuf,
    pub root_id: exe_identity::FileId,
}

/// The folder opened for the start (`dir`) is the one that was resolved (`want`): the same file
/// ID, and either the root itself or directly below the root's canonical path, where the root
/// is still the same object (opened again; kept until the spawn, which on Windows keeps it from
/// being renamed). Any difference refuses the start (`exec.cwd`, like any other folder problem
/// at this step).
fn check_cwd_identity(dir: &HeldDir, want: &CwdIdentity) -> Result<Option<HeldDir>, CreateFailed> {
    let changed = || CreateFailed::new(Stage::Validating, FailCode::ExecCwd);
    if dir.file_id() != want.file_id {
        return Err(changed());
    }
    if dir.canonical_path() == want.root.as_path() {
        return if want.file_id == want.root_id {
            Ok(None)
        } else {
            Err(changed())
        };
    }
    if dir.canonical_path().parent() != Some(want.root.as_path()) {
        return Err(changed());
    }
    let root = HeldDir::open_cwd(&want.root).map_err(|_| changed())?;
    if root.file_id() != want.root_id {
        return Err(changed());
    }
    Ok(Some(root))
}

impl std::fmt::Debug for LaunchPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env: Vec<_> = self.env.iter().map(|(k, _)| k).collect();
        f.debug_struct("LaunchPlan")
            .field("profile_id", &self.profile_id)
            .field("spec", &redacted_spec(&self.spec))
            .field("cwd", &self.cwd)
            .field("args", &self.args)
            .field("env_names", &env)
            .field("mcp", &self.mcp_env.is_some())
            .field("rows", &self.rows)
            .field("cols", &self.cols)
            .finish_non_exhaustive()
    }
}

/// An execution profile for `Debug`: what identifies it, and the names of its environment
/// variables, never their values (`ExecProfileSpec`'s own `Debug` prints `env.set` values).
pub fn redacted_spec(spec: &ExecProfileSpec) -> impl std::fmt::Debug + '_ {
    struct Shown<'a>(&'a ExecProfileSpec);
    impl std::fmt::Debug for Shown<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let s = self.0;
            let set: Vec<&str> = s.env_set.iter().map(|v| v.name.as_str()).collect();
            f.debug_struct("ExecProfileSpec")
                .field("name", &s.name)
                .field("class", &s.class)
                .field("canonical_path", &s.canonical_path)
                .field("env_set_names", &set)
                .field("env_pass", &s.env_pass)
                .field("readiness", &s.readiness)
                .finish_non_exhaustive()
        }
    }
    Shown(spec)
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
/// entry replaces an earlier one of the same name (case-insensitive on Windows). Defence in
/// depth, although registration refuses them already: a Bridge-internal name (`AGETTALK_*`) or a
/// denied one (`DENIED_ENV_NAMES`: loaders `LD_*`/`DYLD_*`, interpreter options, `PATH`) declared
/// by the profile refuses the start, and no `LD_*`/`DYLD_*` name ever reaches the child.
pub fn child_environment(
    spec: &ExecProfileSpec,
    get: &(dyn Fn(&str) -> Option<OsString> + Send + Sync),
) -> Result<Vec<(OsString, OsString)>, CreateFailed> {
    let invalid = || CreateFailed::new(Stage::Validating, FailCode::ProfileInvalid);
    let declared = spec
        .env_set
        .iter()
        .map(|v| v.name.as_str())
        .chain(spec.env_pass.iter().map(String::as_str));
    for name in declared {
        if bridge_pty::env::is_internal(OsStr::new(name))
            || bridge_rooms::exec_profile::check_env_name_allowed(name).is_err()
        {
            return Err(invalid());
        }
    }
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
        put(&mut env, &v.name, OsString::from(&v.value));
    }
    for name in &spec.env_pass {
        if let Some(value) = get(name) {
            put(&mut env, name, value);
        }
    }
    env.retain(|(k, _)| !is_loader_variable(k));
    Ok(env)
}

/// `LD_*` (Linux loader) and `DYLD_*` (macOS loader), without case.
fn is_loader_variable(name: &OsStr) -> bool {
    let n = name.to_string_lossy().to_ascii_uppercase();
    n.starts_with("LD_") || n.starts_with("DYLD_")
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
    /// A lane's root, held with its folder until the spawn ([`check_cwd_identity`]).
    _root: Option<HeldDir>,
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
        // A lane: the very folder `chat_root` checked, directly in the same root (T67).
        let root = match &plan.cwd_identity {
            Some(want) => check_cwd_identity(&dir, want)?,
            None => None,
        };
        Ok(Box::new(PtyPrepared {
            plan: plan.clone(),
            exe: Arc::new(exe),
            _entries: entries,
            dir: Arc::new(dir),
            _root: root,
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
            _root,
        } = *self;
        let spec = SpawnSpec {
            // The held file, never the requested path or a bare name.
            executable: exe.canonical_path().to_path_buf(),
            args: plan.args.iter().map(OsString::from).collect(),
            // The held folder, in the form a CLI can use (Windows: no `\\?\` prefix, which
            // many programs cannot handle); `HeldDir::open_cwd` above kept the canonical one.
            cwd: Some(
                bridge_os::chat_root::cli_path(dir.canonical_path())
                    .unwrap_or_else(|| dir.canonical_path().to_path_buf()),
            ),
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
                open_dir_fd(dir.canonical_path(), dir.file_id())
                    .map_err(|_| CreateFailed::new(Stage::Starting, FailCode::ExecCwd))?,
            ),
            identity: Some(identity),
            mcp_env: plan.mcp_env.clone(),
        };
        let started = PtySession::spawn_with(spec, PTY_CHANNEL, options);
        // Step 6: the handles go only now (the callback's clones went with the spawn).
        drop((exe, _entries, dir, _root));
        let (session, events) = started.map_err(|e| spawn_failure(&e))?;
        Ok(Launched {
            terminal: Arc::new(session),
            events,
        })
    }
}

/// Linux and macOS (**Unix 미확인**: not run in this slice): the folder to start in, as an open
/// descriptor. `HeldDir` does not lend its own, so the canonical path is opened again, with
/// `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` (a link or a FIFO put in its place is refused instead
/// of followed or waited on), and must be the very folder that is held (dev and inode on the
/// open descriptor). The check after the spawn compares the child's working folder with the held
/// one as well.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_dir_fd(path: &Path, held: exe_identity::FileId) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(open_flags::DIRECTORY | open_flags::NOFOLLOW | open_flags::NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let same = matches!(held, exe_identity::FileId::Unix { dev, ino } if dev == meta.dev() && ino == meta.ino());
    if !meta.is_dir() || !same {
        return Err(std::io::Error::other("not the held folder"));
    }
    Ok(file.into())
}

/// `open(2)` flags. The crate has no `libc` dependency (none is added for this), so the values of
/// the supported targets are written out; `open_dir_fd_refuses_links_and_files` checks them on
/// each Unix target. `O_CLOEXEC` is added by `std` itself.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod open_flags {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const DIRECTORY: i32 = 0o40000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const NOFOLLOW: i32 = 0o100000;
    // asm-generic values.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x"
        )
    ))]
    pub const DIRECTORY: i32 = 0o200000;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x"
        )
    ))]
    pub const NOFOLLOW: i32 = 0o400000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x"
        ))
    ))]
    compile_error!("open_flags: write out O_DIRECTORY and O_NOFOLLOW of this Linux target");
    #[cfg(target_os = "linux")]
    pub const NONBLOCK: i32 = 0o4000;
    #[cfg(target_os = "macos")]
    pub const DIRECTORY: i32 = 0x0010_0000;
    #[cfg(target_os = "macos")]
    pub const NOFOLLOW: i32 = 0x0100;
    #[cfg(target_os = "macos")]
    pub const NONBLOCK: i32 = 0x0004;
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
        let classic = bridge_pty::env::CLASSIC_SCREEN;
        let no_update = bridge_pty::env::NO_AUTOUPDATE;
        assert_eq!(
            n,
            ["PATH", "TERM", classic.0, no_update.0, "MODE", "API_KEY"]
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "API_KEY" && v.to_string_lossy() == "secret")
        );
        assert!(env.iter().any(|(k, v)| k == classic.0 && v == classic.1));
        // SEC-PROC-11: Claude Code's auto-updater is off in every room and lane.
        assert_eq!(no_update, ("DISABLE_AUTOUPDATER", "1"));
        assert!(env.iter().any(|(k, v)| k == no_update.0 && v == no_update.1));

        // A declared name replaces the base entry instead of doubling it.
        s.env_set = vec![EnvVar {
            name: "TERM".into(),
            value: "dumb".into(),
        }];
        s.env_pass = vec![];
        let env = child_environment(&s, &get).unwrap();
        assert_eq!(names(&env), ["PATH", classic.0, no_update.0, "TERM"]);
        assert_eq!(env[3].1, OsString::from("dumb"));

        // So are the fixed switches (the owner's profile has the last word): never doubled.
        for fixed in [classic.0, no_update.0] {
            s.env_set = vec![EnvVar {
                name: fixed.into(),
                value: "0".into(),
            }];
            let env = child_environment(&s, &get).unwrap();
            assert_eq!(env.iter().filter(|(k, _)| k == fixed).count(), 1, "{fixed}");
            assert_eq!(
                env.last().unwrap(),
                &(OsString::from(fixed), OsString::from("0"))
            );
        }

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

    /// Defence in depth: a loader or interpreter variable that slipped past registration refuses
    /// the start, and none of `LD_*`/`DYLD_*` reaches the child from the base list either.
    #[test]
    fn loader_and_denied_variables_never_reach_the_child() {
        let get = |n: &str| Some(OsString::from(format!("v-{n}")));
        for bad in [
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "PATH",
        ] {
            let mut s = spec();
            s.env_pass = vec![bad.into()];
            assert_eq!(
                child_environment(&s, &get).unwrap_err().code,
                FailCode::ProfileInvalid,
                "{bad}"
            );
            let mut s = spec();
            s.env_set = vec![EnvVar {
                name: bad.into(),
                value: "x".into(),
            }];
            assert!(child_environment(&s, &get).is_err(), "{bad}");
        }
        let env = child_environment(&spec(), &get).unwrap();
        assert!(env.iter().all(|(k, _)| !is_loader_variable(k)));
        assert!(is_loader_variable(OsStr::new("Ld_x")));
        assert!(is_loader_variable(OsStr::new("dyld_x")));
        assert!(!is_loader_variable(OsStr::new("OLD_X")));
    }

    /// `Debug` of a plan shows environment names, never values.
    #[test]
    fn debug_of_a_plan_hides_environment_values() {
        let mut s = spec();
        s.env_set = vec![EnvVar {
            name: "MODE".into(),
            value: "set-secret-value".into(),
        }];
        let plan = LaunchPlan {
            profile_id: "p".into(),
            spec: s,
            digest: [0; 32],
            cwd: "w".into(),
            args: vec![],
            env: vec![(
                OsString::from("API_KEY"),
                OsString::from("pass-secret-value"),
            )],
            mcp_env: None,
            cwd_identity: None,
            rows: 40,
            cols: 100,
        };
        let shown = format!("{plan:?}");
        assert!(
            shown.contains("API_KEY") && shown.contains("MODE"),
            "{shown}"
        );
        assert!(!shown.contains("secret-value"), "{shown}");
    }

    /// SEC-MCP-08: `AGETTALK_MCP_URL`/`AGETTALK_MCP_TOKEN` reach a child only as the Bridge-made
    /// [`McpEnv`]. A profile that declares either (or any `AGETTALK_*`) is refused, the Bridge's
    /// own values of them are never passed on, and the token is in neither argv, the environment
    /// list nor the plan's `Debug`.
    #[test]
    fn sec_mcp_08_env_exception_only() {
        use bridge_pty::env::{MCP_TOKEN_NAME, MCP_URL_NAME};
        const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_x";
        let get = |n: &str| match n {
            "PATH" => Some(OsString::from("p")),
            _ if n.to_ascii_uppercase().starts_with("AGETTALK_") => {
                Some(OsString::from("from-bridge-env"))
            }
            _ => None,
        };
        for bad in [
            MCP_TOKEN_NAME,
            MCP_URL_NAME,
            "agettalk_mcp_token",
            "AGETTALK_OTHER",
        ] {
            let mut s = spec();
            s.env_pass = vec![bad.into()];
            assert_eq!(
                child_environment(&s, &get).unwrap_err().code,
                FailCode::ProfileInvalid,
                "{bad}"
            );
            let mut s = spec();
            s.env_set = vec![EnvVar {
                name: bad.into(),
                value: TOKEN.into(),
            }];
            assert_eq!(
                child_environment(&s, &get).unwrap_err().code,
                FailCode::ProfileInvalid,
                "{bad}"
            );
        }
        let env = child_environment(&spec(), &get).unwrap();
        assert!(
            env.iter().all(|(k, v)| !bridge_pty::env::is_internal(k)
                && v.to_string_lossy() != "from-bridge-env")
        );

        let s = spec();
        let plan = LaunchPlan {
            profile_id: "p".into(),
            args: argv(&s, false).unwrap(),
            spec: s,
            digest: [0; 32],
            cwd: "w".into(),
            env,
            mcp_env: Some(Arc::new(
                McpEnv::new("http://127.0.0.1:47123/mcp", TOKEN).unwrap(),
            )),
            cwd_identity: None,
            rows: 40,
            cols: 100,
        };
        assert!(plan.args.iter().all(|a| !a.contains(TOKEN)));
        assert!(
            plan.env
                .iter()
                .all(|(_, v)| !v.to_string_lossy().contains(TOKEN))
        );
        let shown = format!("{plan:?}");
        assert!(
            !shown.contains(TOKEN) && !shown.contains("47123"),
            "{shown}"
        );
        // What the spawn adds: exactly the two names, after the checked list.
        let names: Vec<&OsStr> = plan
            .mcp_env
            .as_ref()
            .unwrap()
            .pairs()
            .iter()
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(
            names,
            [OsStr::new(MCP_URL_NAME), OsStr::new(MCP_TOKEN_NAME)]
        );
    }

    /// The open flags written out for this Unix target: a folder opens, a link to it, a file and
    /// a folder other than the held one are refused (**Unix 미확인** on this PC).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn open_dir_fd_refuses_links_and_files() {
        use std::os::unix::fs::MetadataExt;
        // A private folder below `AGETTALK_TEST_ROOT`, deleted when `root` is dropped.
        let root = bridge_storage::test_support::TestRoot::new();
        let base = root.path();
        let dir = base.join("d");
        let other = base.join("o");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(base.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(&dir, base.join("l")).unwrap();
        let m = std::fs::metadata(&dir).unwrap();
        let id = exe_identity::FileId::Unix {
            dev: m.dev(),
            ino: m.ino(),
        };
        let ok = open_dir_fd(&dir, id);
        let link = open_dir_fd(&base.join("l"), id);
        let file = open_dir_fd(&base.join("f"), id);
        let moved = open_dir_fd(&other, id);
        assert!(ok.is_ok(), "{ok:?}");
        assert!(link.is_err() && file.is_err() && moved.is_err());
    }

    /// T67: a lane's folder swapped for another one (same path, new object) after `chat_root`
    /// checked it, or one that is not directly in the checked root, or a root swapped itself,
    /// refuses the start.
    #[test]
    fn a_swapped_lane_folder_refuses_the_start() {
        // A private folder below `AGETTALK_TEST_ROOT`, deleted when `t` is dropped.
        let t = bridge_storage::test_support::TestRoot::new();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let root = base.join("root");
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let open = |p: &Path| HeldDir::open_cwd(p).unwrap();
        let (r, p) = (open(&root), open(&proj));
        let want = CwdIdentity {
            file_id: p.file_id(),
            root: r.canonical_path().to_path_buf(),
            root_id: r.file_id(),
        };
        let root_want = CwdIdentity {
            file_id: r.file_id(),
            ..want.clone()
        };
        let proj_path = p.canonical_path().to_path_buf();
        drop((r, p));
        // As checked: allowed (the root is held with it), the root itself too.
        assert!(
            check_cwd_identity(&open(&proj_path), &want)
                .unwrap()
                .is_some()
        );
        assert!(
            check_cwd_identity(&open(&want.root), &root_want)
                .unwrap()
                .is_none()
        );
        // The root's folder where a project was expected, and the other way round.
        let cwd_err = |r: Result<Option<HeldDir>, CreateFailed>| r.unwrap_err().code;
        assert_eq!(
            cwd_err(check_cwd_identity(&open(&want.root), &want)),
            FailCode::ExecCwd
        );
        // Not directly in the checked root.
        let deeper = proj.join("sub");
        std::fs::create_dir(&deeper).unwrap();
        let sub = open(&deeper);
        let elsewhere = CwdIdentity {
            file_id: sub.file_id(),
            ..want.clone()
        };
        assert_eq!(
            cwd_err(check_cwd_identity(&sub, &elsewhere)),
            FailCode::ExecCwd
        );
        drop(sub);
        // The project swapped: moved away, a new folder made at its path.
        std::fs::rename(&proj, base.join("moved")).unwrap();
        std::fs::create_dir(&proj).unwrap();
        let swapped = open(&proj_path);
        assert_ne!(swapped.file_id(), want.file_id);
        let f = check_cwd_identity(&swapped, &want).unwrap_err();
        assert_eq!((f.stage, f.code), (Stage::Validating, FailCode::ExecCwd));
        drop(swapped);
        // The root swapped (the project moved along into the new root keeps its ID).
        std::fs::remove_dir(&proj).unwrap();
        std::fs::rename(&root, base.join("old-root")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::rename(base.join("moved"), &proj).unwrap();
        let moved_in = open(&proj_path);
        assert_eq!(moved_in.file_id(), want.file_id);
        assert_eq!(
            cwd_err(check_cwd_identity(&moved_in, &want)),
            FailCode::ExecCwd
        );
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
