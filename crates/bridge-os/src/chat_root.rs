//! The root folder of AI talk groups and the project folders below it (docs/design/
//! ai-talk-group.md §1.4; PROTOCOL §12.5 `aiSettingsSet`; threat T67; SEC-TALK-05, SEC-TALK-06).
//!
//! Pure I/O and rules, no policy about who may call: setting the root is a PC admin command
//! (`expectedRevision`, confirmation, audit first), which is the caller's job. Every error fails
//! closed.
//!
//! The order a caller follows:
//! 1. PC sets the root: [`validate_root`] with the path the owner typed. Store
//!    [`ValidatedRoot::saved`] (`rootCanonical`, `rootFileId`). Show
//!    [`RootWarning::CanonicalDiffers`] (the canonical path to confirm) and
//!    [`RootWarning::OwnerNotCurrentUser`] (Windows) before saving.
//! 2. **Every lane start**: [`open_root_checked`] with the saved values. A different object at the
//!    path is [`RootError::Changed`] (`ai.root_changed`).
//! 3. [`list_projects`] for the phone (names only), [`resolve_project`] for the one name a request
//!    carries. Both take the [`RootContext`] again and re-run the forbidden-place check on the
//!    root and on each project's canonical path (a context that changed since the root was saved,
//!    a project that is a bind mount of the home folder, ...). Keep [`ResolvedProject::held`]
//!    until the CLI has been started in it ([`crate::exe_identity`] order: it is the working
//!    folder handle). Hand the CLI [`ResolvedProject::cli_path`] (Windows: without `\\?\`), keep
//!    [`ResolvedProject::path`] for comparisons.
//!
//! Forbidden places are found in two layers: the path strings first (folded keys of the
//! given and canonical context folders), then the file IDs: the context folders (home, data,
//! install) and every folder above them are opened and their [`FileId`]s compared with the
//! candidate and every folder above it. The second layer catches what strings cannot: a `subst`
//! drive, a bind mount, a second name for the same folder.
//!
//! What is reused, not repeated: [`HeldDir`] (open a folder, its canonical path and [`FileId`],
//! held without delete sharing on Windows, walked from `/` without links on Unix), the Windows
//! device-path rule of `exe_identity`, [`crate::dir::Dir`] for `*at` calls below the held root on
//! Unix (`O_NOFOLLOW`, entries, `lstat`, file system locality).
//!
//! Names: this crate must not depend on bridge-rooms (bridge-rooms' dependencies reach this
//! crate), so [`list_projects`] and [`resolve_project`] take the project name rule as a closure;
//! pass `|n| bridge_rooms::talk::ProjectName::new(n).is_some()`. A floor is applied first
//! whatever the closure says — the same character rule as `ProjectName` (first character a
//! Unicode letter or digit, the rest letters, digits or `._-`, no trailing dot, at most 128
//! bytes, no Windows device name including `COM¹`-style ones) — so a permissive closure can never
//! leave the root or name something odd.
//!
//! Paths are compared in a folded form: `\\?\` dropped, drive letter and (Windows, macOS, whose
//! usual file systems ignore case) names lower-cased. Folding can only make two paths match that
//! should not, which here only refuses more.
//!
//! Residual (T67): between the last check and the start of the CLI a short window stays on Unix,
//! where nothing stops a rename of the folder; [`crate::exe_identity::verify_running`] compares the
//! started process's working folder with the held one there. On Windows the held handles keep
//! root and project from being renamed or deleted.

use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::exe_identity::{FileId, HeldDir, IdentityError};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

/// Most project names [`list_projects`] returns.
pub const MAX_PROJECTS: usize = 64;

/// Most entries of the root (folders, files and links alike, in the order the file system lists
/// them) that [`list_projects`] and [`resolve_project`] read: a root with more is listed as
/// `truncated`, and a name past them is not found ([`RootError::UnknownProject`]). Bounds the
/// work a crowded root can cause.
pub const MAX_ROOT_ENTRIES: usize = 256;

/// The account the Bridge runs as. Unix: the uid. Windows: the binary SID of the process token
/// user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserId(platform::RawUser);

impl UserId {
    /// The user of this process.
    pub fn current() -> io::Result<UserId> {
        platform::current_user().map(UserId)
    }

    #[cfg(unix)]
    pub fn from_uid(uid: u32) -> UserId {
        UserId(uid)
    }

    #[cfg(unix)]
    pub fn uid(&self) -> u32 {
        self.0
    }

    /// A SID in its binary form (`GetLengthSid` bytes), e.g. for a test.
    #[cfg(windows)]
    pub fn from_sid_bytes(sid: Vec<u8>) -> UserId {
        UserId(sid)
    }

    #[cfg(windows)]
    pub fn sid_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The places a root must keep away from, given by the caller so tests can choose them.
#[derive(Clone, Debug)]
pub struct RootContext {
    /// The Bridge data folder: refused itself, inside it and as any folder that contains it.
    pub data_dir: PathBuf,
    /// The folder of the Bridge executable: refused itself, inside it and as any folder that
    /// contains it.
    pub install_dir: PathBuf,
    /// The user's home folder: refused itself and as any folder that contains it. Must be below
    /// a file system root (a home of `/` or `C:\` would switch the system-folder check off, so
    /// such a context is refused as a whole, [`RootError::Io`]).
    pub home_dir: PathBuf,
    pub current_user: UserId,
    /// System folders: refused themselves and inside them, except below the home folder (Fedora
    /// Silverblue keeps homes in `/var/home`). See [`default_system_dirs`].
    pub system_dirs: Vec<PathBuf>,
}

impl RootContext {
    /// The context of this process: current user, [`default_system_dirs`].
    pub fn new(data_dir: PathBuf, install_dir: PathBuf, home_dir: PathBuf) -> io::Result<Self> {
        Ok(RootContext {
            data_dir,
            install_dir,
            home_dir,
            current_user: UserId::current()?,
            system_dirs: default_system_dirs(),
        })
    }

    /// The context of this process with its data folder: the install folder is the folder of
    /// the running executable, the home folder `USERPROFILE` (Windows) or `HOME` (elsewhere).
    /// Either missing or not absolute is an error.
    pub fn of_process(data_dir: PathBuf) -> io::Result<Self> {
        let install_dir = std::env::current_exe()?
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| io::Error::other("the executable has no folder"))?;
        let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let home = std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| io::Error::other("no absolute home folder"))?;
        RootContext::new(data_dir, install_dir, home)
    }
}

/// System folders of this platform. Windows: `C:\Windows`, both Program Files, `C:\ProgramData`
/// and the same folders from `SystemRoot`, `windir`, `ProgramFiles`, `ProgramFiles(x86)`,
/// `ProgramW6432`, `ProgramData`. Unix: `/bin`, `/boot`, `/dev`, `/etc`, `/lib*`, `/proc`,
/// `/run`, `/sbin`, `/snap`, `/sys`, `/usr`, `/var`, and on macOS `/System`, `/Library`,
/// `/private` (where `/etc`, `/var` and `/tmp` really are).
pub fn default_system_dirs() -> Vec<PathBuf> {
    platform::default_system_dirs()
}

/// Why a folder may not be the root (`root_forbidden`). [`ForbiddenReason::as_str`] is stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForbiddenReason {
    /// Windows `\\.\`, `\\?\GLOBALROOT`, `\\?\Volume{…}`, a device name (`CON`, `NUL`, …) or a
    /// stream (`:`) in the path.
    Device,
    /// UNC path, mapped network drive, or (Unix) a network or user-space file system.
    Network,
    /// A drive root, `/`, or (Unix) the top of a mounted file system.
    FilesystemRoot,
    Home,
    ContainsHome,
    DataDir,
    InstallDir,
    SystemDir,
    /// The given path itself is a symbolic link or reparse point (junction, mount point, …).
    Link,
    /// An AI CLI's own configuration folder below the home folder (`.claude`, `.codex`,
    /// `.gemini`) or a folder inside one: a lane started there could rewrite its own CLI's
    /// settings, MCP servers or credentials ([`AI_CLI_HOME_DIRS`]).
    AiCliConfig,
}

impl ForbiddenReason {
    pub fn as_str(self) -> &'static str {
        match self {
            ForbiddenReason::Device => "device",
            ForbiddenReason::Network => "network",
            ForbiddenReason::FilesystemRoot => "filesystem_root",
            ForbiddenReason::Home => "home",
            ForbiddenReason::ContainsHome => "contains_home",
            ForbiddenReason::DataDir => "data_dir",
            ForbiddenReason::InstallDir => "install_dir",
            ForbiddenReason::SystemDir => "system_dir",
            ForbiddenReason::Link => "link",
            ForbiddenReason::AiCliConfig => "ai_cli_config",
        }
    }
}

/// Something the PC must show before the root is saved; not a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootWarning {
    /// Windows: the folder's owner is not the current user (or could not be read).
    OwnerNotCurrentUser,
    /// The canonical path is spelled differently from what was typed (a link above it, other
    /// letter case, `.` parts): confirm the canonical one.
    CanonicalDiffers,
    /// The root is inside a home subfolder that holds keys, credentials or tool settings
    /// ([`SENSITIVE_HOME_DIRS`]: `.ssh`, `.aws`, `.gnupg`, `.config`, `.kube`, `.docker`, `.npmrc`,
    /// `AppData\Roaming`, `AppData\Local`, `Library`): allowed, but the owner must see it.
    SensitiveFolder,
}

impl RootWarning {
    pub fn as_str(self) -> &'static str {
        match self {
            RootWarning::OwnerNotCurrentUser => "owner_not_current_user",
            RootWarning::CanonicalDiffers => "canonical_differs",
            RootWarning::SensitiveFolder => "sensitive_folder",
        }
    }
}

/// Home subfolders a root may be in only with [`RootWarning::SensitiveFolder`]. (`.npmrc` is
/// normally a file; listed so a folder of that name is flagged too.)
const SENSITIVE_HOME_DIRS: [&[&str]; 10] = [
    &[".ssh"],
    &[".aws"],
    &[".gnupg"],
    &[".config"],
    &[".kube"],
    &[".docker"],
    &[".npmrc"],
    &["AppData", "Roaming"],
    &["AppData", "Local"],
    &["Library"],
];

/// The AI CLIs' own configuration folders below the home folder: never a root or inside one
/// ([`ForbiddenReason::AiCliConfig`]), checked by path and by file ID.
pub const AI_CLI_HOME_DIRS: [&str; 3] = [".claude", ".codex", ".gemini"];

/// Why a root or project was refused. [`RootError::code`] is the stable string for the protocol
/// and the audit; the paths are not in the errors (they contain the user name).
#[derive(Debug, thiserror::Error)]
pub enum RootError {
    #[error("not an absolute path")]
    NotAbsolute,
    /// Missing, or not a folder.
    #[error("not an existing folder")]
    NotDirectory,
    #[error("this folder cannot be the root ({})", .0.as_str())]
    Forbidden(ForbiddenReason),
    /// Unix: owned by another account.
    #[error("owned by uid {uid}, not by the current user")]
    UnsafeOwner { uid: u32 },
    /// Unix: writable by group or others.
    #[error("writable by group or others (mode {mode:o})")]
    UnsafeMode { mode: u32 },
    /// The saved root path now leads to another folder, or to none (T67).
    #[error("the root folder changed since it was saved")]
    Changed,
    /// No such project folder (bad name, missing, not a folder, other letter case).
    #[error("no such project")]
    UnknownProject,
    /// The project name leads to a link, or outside the root.
    #[error("the project folder is a link or leads outside the root")]
    ProjectEscapes,
    /// Any other failure (access denied, file system without file IDs, …).
    #[error("{0}")]
    Io(#[source] io::Error),
}

impl RootError {
    pub fn code(&self) -> &'static str {
        match self {
            RootError::NotAbsolute => "root_not_absolute",
            RootError::NotDirectory => "root_not_directory",
            RootError::Forbidden(_) => "root_forbidden",
            RootError::UnsafeOwner { .. } => "root_unsafe_owner",
            RootError::UnsafeMode { .. } => "root_unsafe_mode",
            RootError::Changed => "root_changed",
            RootError::UnknownProject => "project_unknown",
            RootError::ProjectEscapes => "project_escapes",
            RootError::Io(_) => "root_unavailable",
        }
    }
}

/// The values stored as `ai_settings{rootCanonical, rootFileId}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRoot {
    pub canonical: PathBuf,
    pub file_id: FileId,
}

/// A root that passed [`validate_root`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedRoot {
    pub canonical: PathBuf,
    pub file_id: FileId,
    pub warnings: Vec<RootWarning>,
}

impl ValidatedRoot {
    pub fn saved(&self) -> SavedRoot {
        SavedRoot {
            canonical: self.canonical.clone(),
            file_id: self.file_id,
        }
    }
}

/// The root folder held open after [`open_root_checked`]. Windows: it cannot be renamed or
/// deleted while this lives.
#[derive(Debug)]
pub struct RootHandle {
    held: HeldDir,
}

impl RootHandle {
    pub fn canonical_path(&self) -> &Path {
        self.held.canonical_path()
    }

    pub fn file_id(&self) -> FileId {
        self.held.file_id()
    }

    /// The root's path in the form to hand a CLI as its working folder ([`cli_path`]).
    pub fn cli_path(&self) -> Option<PathBuf> {
        cli_path(self.held.canonical_path())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectEntry {
    pub name: String,
}

/// At most [`MAX_PROJECTS`] names in byte order; `truncated` when more were valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectList {
    pub entries: Vec<ProjectEntry>,
    pub truncated: bool,
}

/// A project folder checked for one request and held open.
#[derive(Debug)]
pub struct ResolvedProject {
    /// `root canonical` + name, which is the project's canonical path. On Windows this is the
    /// verbatim `\\?\X:\…` form: use it for comparisons (and `HeldDir::open_cwd`), and
    /// [`ResolvedProject::cli_path`] as the CLI's working folder.
    pub path: PathBuf,
    pub file_id: FileId,
    held: HeldDir,
}

impl ResolvedProject {
    /// The path to give the CLI as its working folder ([`cli_path`]): on Windows without the
    /// `\\?\` prefix, which many programs cannot handle. `None`: it has no such form.
    pub fn cli_path(&self) -> Option<PathBuf> {
        cli_path(&self.path)
    }

    /// The held folder: the working folder handle for the start (`exe_identity`).
    pub fn held(&self) -> &HeldDir {
        &self.held
    }

    pub fn into_held(self) -> HeldDir {
        self.held
    }
}

/// Check the folder the PC owner typed and measure it (design §1.4 steps 1-4).
pub fn validate_root(path: &str, ctx: &RootContext) -> Result<ValidatedRoot, RootError> {
    if path.is_empty() || path.contains('\0') {
        return Err(RootError::NotAbsolute);
    }
    let input = Path::new(path);
    // String rules first: a UNC or device path must not be touched at all.
    platform::check_path_string(input)?;
    if !input.is_absolute() {
        return Err(RootError::NotAbsolute);
    }
    let places = Places::of(ctx)?;
    // Without trailing separators, so the last name is looked at itself (Unix `link/` would
    // follow the link).
    let trimmed: PathBuf = input.components().collect();
    match platform::is_link(&trimmed) {
        Ok(true) => return Err(RootError::Forbidden(ForbiddenReason::Link)),
        Ok(false) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(RootError::NotDirectory),
        Err(e) => return Err(RootError::Io(e)),
    }
    let held = HeldDir::open(&trimmed).map_err(|e| match e {
        IdentityError::NotAbsolute => RootError::NotAbsolute,
        IdentityError::NotADirectory => RootError::NotDirectory,
        // Unix: a link appeared on the canonical path while it was walked.
        IdentityError::Link { .. } => RootError::Forbidden(ForbiddenReason::Link),
        other => identity_io(other),
    })?;
    platform::check_location(&held)?;
    places.check(held.canonical_path(), &IdChain::of_held(&held)?)?;
    let mut warnings = platform::check_owner(&held, &ctx.current_user)?;
    if Key::of(&trimmed, false) != Key::of(held.canonical_path(), false) {
        warnings.push(RootWarning::CanonicalDiffers);
    }
    if places.is_sensitive(&Key::of(held.canonical_path(), FOLD)) {
        warnings.push(RootWarning::SensitiveFolder);
    }
    Ok(ValidatedRoot {
        canonical: held.canonical_path().to_path_buf(),
        file_id: held.file_id(),
        warnings,
    })
}

/// At every lane start: open the saved canonical path again; it must still be canonical, a
/// folder, and the same object ([`RootError::Changed`] otherwise). Unix: owner and mode are
/// checked again (current process uid).
pub fn open_root_checked(saved: &SavedRoot) -> Result<RootHandle, RootError> {
    let held = reopen_root(&saved.canonical, saved.file_id)?;
    platform::recheck_owner(&held)?;
    Ok(RootHandle { held })
}

/// The direct subfolders of the root whose names pass the floor and `accept`, without links,
/// reparse points and anything that is not a folder. Names only: for the phone.
///
/// The listing reads the held folder on Unix and the canonical path on Windows (where the held
/// handle keeps the folder in place), after checking that the path still leads to the held root
/// ([`RootError::Changed`]). It is a display list: [`resolve_project`] checks again.
///
/// `ctx`: the root itself must still pass the forbidden-place check
/// ([`RootError::Forbidden`]); a project whose canonical path or file ID is a forbidden place
/// (or whose ID can't be read) is left out of the list.
pub fn list_projects(
    root: &RootHandle,
    ctx: &RootContext,
    accept: impl Fn(&str) -> bool,
) -> Result<ProjectList, RootError> {
    drop(reopen_root(root.canonical_path(), root.file_id())?);
    let places = Places::of(ctx)?;
    let root_chain = IdChain::of_held(&root.held)?;
    places.check(root.canonical_path(), &root_chain)?;
    let (subdirs, more) = platform::subdir_names(&root.held, MAX_ROOT_ENTRIES)?;
    let mut names: Vec<String> = subdirs
        .into_iter()
        .filter(|n| name_floor(n) && accept(n))
        .filter(|n| {
            let path = root.canonical_path().join(n);
            platform::dir_id(&path)
                .is_ok_and(|id| places.check(&path, &root_chain.child(id)).is_ok())
        })
        .collect();
    names.sort();
    names.dedup();
    let truncated = more || names.len() > MAX_PROJECTS;
    names.truncate(MAX_PROJECTS);
    Ok(ProjectList {
        entries: names
            .into_iter()
            .map(|name| ProjectEntry { name })
            .collect(),
        truncated,
    })
}

/// Map one project name from a request to its folder (design §1.4 (a)-(c)):
/// 1. the name passes the floor and `accept`, else [`RootError::UnknownProject`];
/// 2. the root's canonical path still leads to the held root ([`RootError::Changed`]);
/// 3. the root lists exactly this name, byte for byte (a case-insensitive file system would open
///    `PROJ` for `proj`; that is [`RootError::UnknownProject`]);
/// 4. the entry is a folder and not a link or reparse point (Unix: opened with `O_NOFOLLOW`
///    below the held root) — [`RootError::ProjectEscapes`] for a link;
/// 5. `root/name` opened by path has exactly that canonical path, so its parent is the root
///    ([`RootError::ProjectEscapes`]), and (Unix) is the same object as step 4
///    ([`RootError::Changed`]);
/// 6. the root and the project's canonical path and file ID pass the forbidden-place check of
///    `ctx` again, both layers ([`RootError::Forbidden`]).
pub fn resolve_project(
    root: &RootHandle,
    ctx: &RootContext,
    name: &str,
    accept: impl Fn(&str) -> bool,
) -> Result<ResolvedProject, RootError> {
    if !name_floor(name) || !accept(name) {
        return Err(RootError::UnknownProject);
    }
    drop(reopen_root(root.canonical_path(), root.file_id())?);
    let places = Places::of(ctx)?;
    let root_chain = IdChain::of_held(&root.held)?;
    places.check(root.canonical_path(), &root_chain)?;
    if !platform::has_exact_entry(&root.held, name, MAX_ROOT_ENTRIES)? {
        return Err(RootError::UnknownProject);
    }
    let by_handle = platform::project_by_handle(&root.held, name)?;
    let expected = root.canonical_path().join(name);
    let held = HeldDir::open_cwd(&expected).map_err(|e| match e {
        IdentityError::CwdMismatch { .. } | IdentityError::Link { .. } => RootError::ProjectEscapes,
        IdentityError::NotADirectory => RootError::UnknownProject,
        IdentityError::Io(e) if e.kind() == io::ErrorKind::NotFound => RootError::UnknownProject,
        other => identity_io(other),
    })?;
    if held.canonical_path().parent() != Some(root.canonical_path()) {
        return Err(RootError::ProjectEscapes);
    }
    if let Some(id) = by_handle
        && id != held.file_id()
    {
        return Err(RootError::Changed);
    }
    places.check(held.canonical_path(), &root_chain.child(held.file_id()))?;
    Ok(ResolvedProject {
        path: expected,
        file_id: held.file_id(),
        held,
    })
}

/// First part of every AI chat room folder name (owner decision 2026-12-10: one folder per room,
/// made by the Bridge directly below the root).
pub const CHAT_FOLDER_PREFIX: &str = "chat-";

/// Random characters after [`CHAT_FOLDER_PREFIX`]: lowercase base32 (`a-z2-7`), 50 bits.
pub const CHAT_FOLDER_RANDOM_CHARS: usize = 10;

/// Names [`create_chat_folder`] tries before it gives up (a name that exists already is not
/// reused: another one is drawn).
pub const CHAT_FOLDER_TRIES: usize = 8;

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// `chat-` followed by exactly [`CHAT_FOLDER_RANDOM_CHARS`] of `a-z2-7`. Pure.
pub fn is_chat_folder_name(name: &str) -> bool {
    name.strip_prefix(CHAT_FOLDER_PREFIX).is_some_and(|rest| {
        rest.len() == CHAT_FOLDER_RANDOM_CHARS && rest.bytes().all(|b| BASE32.contains(&b))
    })
}

/// A new random folder name from the OS random source ([`is_chat_folder_name`]).
pub fn new_chat_folder_name() -> io::Result<String> {
    let mut b = [0u8; CHAT_FOLDER_RANDOM_CHARS];
    getrandom::fill(&mut b).map_err(|_| io::Error::other("no random source"))?;
    let mut s = String::with_capacity(CHAT_FOLDER_PREFIX.len() + CHAT_FOLDER_RANDOM_CHARS);
    s.push_str(CHAT_FOLDER_PREFIX);
    s.extend(b.iter().map(|x| char::from(BASE32[usize::from(x & 31)])));
    Ok(s)
}

/// A room folder [`create_chat_folder`] made: its name (the only part that is stored, sent or
/// audited — the root path holds the user name) and file ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChatFolder {
    pub name: String,
    pub file_id: FileId,
}

/// Make a new, empty room folder directly below the root under a fresh random name
/// ([`new_chat_folder_name`]); a name that exists already is never reused (up to
/// [`CHAT_FOLDER_TRIES`] names, then [`RootError::Io`] `AlreadyExists`). Unix: `mkdirat` below
/// the held root, mode 0700, the root flushed. Windows: `CreateDirectory` at the canonical path of
/// the held root (which can't be renamed while held); the new folder inherits the root's access
/// rules. The root must still be the saved one ([`RootError::Changed`]) and not a forbidden place;
/// the new folder must open as `root/name` and pass the same check, else it is removed again (it is
/// empty) and the check's error returned.
pub fn create_chat_folder(
    root: &RootHandle,
    ctx: &RootContext,
) -> Result<NewChatFolder, RootError> {
    drop(reopen_root(root.canonical_path(), root.file_id())?);
    let places = Places::of(ctx)?;
    let root_chain = IdChain::of_held(&root.held)?;
    places.check(root.canonical_path(), &root_chain)?;
    for _ in 0..CHAT_FOLDER_TRIES {
        let name = new_chat_folder_name().map_err(RootError::Io)?;
        match platform::create_dir_below(&root.held, &name) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(RootError::Io(e)),
        }
        let checked = check_chat_folder(root, &places, &root_chain, &name, None);
        return match checked {
            Ok(held) => Ok(NewChatFolder {
                name,
                file_id: held.file_id(),
            }),
            Err(e) => {
                let _ = platform::remove_empty_dir_below(&root.held, &name, None);
                Err(e)
            }
        };
    }
    Err(RootError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free chat folder name",
    )))
}

/// Open a room's stored folder for a lane start: `name` must be a chat folder name, the root still
/// the saved one ([`RootError::Changed`]), `root/name` a real folder (not a link or reparse point,
/// [`RootError::ProjectEscapes`]) whose parent is the root, with the file ID `expected` — a
/// missing folder or another folder under that name (deleted and made again, swapped) is
/// [`RootError::UnknownProject`] (`ai.folder_missing`; it is never made again silently). Root and
/// folder pass the forbidden-place check of `ctx` again. Unlike [`resolve_project`] the root is
/// not listed, so a crowded root does not hide a room's folder.
pub fn open_chat_folder(
    root: &RootHandle,
    ctx: &RootContext,
    name: &str,
    expected: FileId,
) -> Result<ResolvedProject, RootError> {
    if !is_chat_folder_name(name) || !name_floor(name) {
        return Err(RootError::UnknownProject);
    }
    drop(reopen_root(root.canonical_path(), root.file_id())?);
    let places = Places::of(ctx)?;
    let root_chain = IdChain::of_held(&root.held)?;
    places.check(root.canonical_path(), &root_chain)?;
    let held = check_chat_folder(root, &places, &root_chain, name, Some(expected))?;
    Ok(ResolvedProject {
        path: root.canonical_path().join(name),
        file_id: held.file_id(),
        held,
    })
}

/// Remove a room folder again, only while it is empty and still the folder `expected` (the
/// roll-back of a [`create_chat_folder`] whose room was then refused). `Ok(false)`: not removed
/// (not empty, missing, another folder under the name); the folder is left alone then.
pub fn remove_empty_chat_folder(
    root: &RootHandle,
    name: &str,
    expected: FileId,
) -> Result<bool, RootError> {
    if !is_chat_folder_name(name) {
        return Ok(false);
    }
    drop(reopen_root(root.canonical_path(), root.file_id())?);
    platform::remove_empty_dir_below(&root.held, name, Some(expected)).map_err(RootError::Io)
}

/// `root/name` opened as the working-folder handle: not a link, parent is the root, same object
/// as the entry looked at below the held root (Unix), file ID `expected` when given, not a
/// forbidden place.
fn check_chat_folder(
    root: &RootHandle,
    places: &Places,
    root_chain: &IdChain,
    name: &str,
    expected: Option<FileId>,
) -> Result<HeldDir, RootError> {
    let by_handle = platform::project_by_handle(&root.held, name)?;
    let path = root.canonical_path().join(name);
    let held = HeldDir::open_cwd(&path).map_err(|e| match e {
        IdentityError::CwdMismatch { .. } | IdentityError::Link { .. } => RootError::ProjectEscapes,
        IdentityError::NotADirectory => RootError::UnknownProject,
        IdentityError::Io(e) if e.kind() == io::ErrorKind::NotFound => RootError::UnknownProject,
        other => identity_io(other),
    })?;
    if held.canonical_path().parent() != Some(root.canonical_path()) {
        return Err(RootError::ProjectEscapes);
    }
    // Another object under the name than the one looked at below the held root (swapped
    // meanwhile), or than the stored one: not the room's folder. `Changed` stays the root's.
    if by_handle.is_some_and(|id| id != held.file_id())
        || expected.is_some_and(|id| id != held.file_id())
    {
        return Err(RootError::UnknownProject);
    }
    places.check(held.canonical_path(), &root_chain.child(held.file_id()))?;
    Ok(held)
}

fn reopen_root(canonical: &Path, file_id: FileId) -> Result<HeldDir, RootError> {
    let held = HeldDir::open_cwd(canonical).map_err(|e| match e {
        IdentityError::NotAbsolute
        | IdentityError::NotADirectory
        | IdentityError::CwdMismatch { .. }
        | IdentityError::Link { .. } => RootError::Changed,
        IdentityError::Io(e) if e.kind() == io::ErrorKind::NotFound => RootError::Changed,
        other => identity_io(other),
    })?;
    if held.file_id() != file_id {
        return Err(RootError::Changed);
    }
    Ok(held)
}

fn identity_io(e: IdentityError) -> RootError {
    match e {
        IdentityError::Io(e) => RootError::Io(e),
        other => RootError::Io(io::Error::other(other.to_string())),
    }
}

/// Why [`read_owner_file`] refused. The path is never in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerFileError {
    NotAbsolute,
    /// The path string itself: UNC or network, a device namespace or name, a `:` after the
    /// drive (a stream) — the [`validate_root`] string rules.
    Refused(ForbiddenReason),
    /// Can't be opened or read.
    Unreadable,
    /// The path's own last name is a symbolic link or reparse point.
    Link,
    /// Not a regular file (a folder, a device, a pipe).
    NotFile,
    /// Over the limit.
    TooLarge,
    /// Another file was at the path when it was opened than when it was looked at.
    Changed,
}

/// Read a small file the PC owner named (an agent icon): an absolute path that passes the
/// [`validate_root`] string rules (no UNC, no device namespace, no `:` after the drive), whose
/// last name is not a link or reparse point, a regular file of at most `max` bytes (one more is
/// read to tell). Unix: opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (a FIFO can't block
/// the open). Both: the file ID looked at before the open must be the opened handle's.
pub fn read_owner_file(path: &str, max: usize) -> Result<Vec<u8>, OwnerFileError> {
    use std::io::Read;
    if path.is_empty() || path.contains('\0') {
        return Err(OwnerFileError::NotAbsolute);
    }
    let p = Path::new(path);
    match platform::check_path_string(p) {
        Ok(()) => {}
        Err(RootError::Forbidden(r)) => return Err(OwnerFileError::Refused(r)),
        Err(_) => return Err(OwnerFileError::Unreadable),
    }
    if !p.is_absolute() {
        return Err(OwnerFileError::NotAbsolute);
    }
    let file = platform::open_owner_file(p, max as u64)?;
    let mut out = Vec::with_capacity(max.saturating_add(1).min(1 << 20));
    file.take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| OwnerFileError::Unreadable)?;
    if out.len() > max {
        return Err(OwnerFileError::TooLarge);
    }
    Ok(out)
}

/// Why [`read_room_file`] refused. The path is never in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomFileError {
    /// The path string: empty, too long, a control character, `..` or `.`, a `:` (a drive other
    /// than the folder's, an alternate data stream), a device name, a UNC or device namespace
    /// path, a name Win32 would change (trailing dot or space).
    Refused,
    /// An absolute path that is not below the folder.
    Outside,
    /// The folder, a folder on the way or the file itself is a symbolic link, junction or other
    /// reparse point.
    Link,
    /// Not a regular file (a folder, a device, a pipe), or a folder on the way is not a folder.
    NotFile,
    /// Over the limit.
    TooLarge,
    /// Can't be opened or read.
    Unreadable,
    /// Something else was at the path between the looks (before and after the read).
    Changed,
    /// The file has more than one name (a hard link): it may be a file outside the folder.
    HardLinked,
}

/// The room folder as [`read_room_file`] looked at it: its file ID (opened without following a
/// link) and its canonical path.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FolderSeen {
    id: FileId,
    canon: PathBuf,
}

impl FolderSeen {
    /// The folder's own file ID without following it (a link or reparse point is
    /// [`RoomFileError::Link`]), then its canonical path, then the folder at the canonical path
    /// must have that ID (a swap between the open and the canonicalize resolves elsewhere).
    fn look(folder: &Path) -> Result<FolderSeen, RoomFileError> {
        let id = platform::folder_id_nofollow(folder)?;
        let canon = std::fs::canonicalize(folder).map_err(|_| RoomFileError::Unreadable)?;
        if platform::dir_id(&canon).map_err(|_| RoomFileError::Unreadable)? != id {
            return Err(RoomFileError::Changed);
        }
        Ok(FolderSeen { id, canon })
    }

    /// The look after the read must be this one: it worked (not a link now), the same canonical
    /// path and the same file ID. Anything else is [`RoomFileError::Changed`].
    fn still(&self, now: Result<FolderSeen, RoomFileError>) -> Result<(), RoomFileError> {
        match now {
            Ok(now) if now == *self => Ok(()),
            _ => Err(RoomFileError::Changed),
        }
    }
}

/// Longest path [`read_room_file`] takes, in bytes.
pub const MAX_ROOM_FILE_PATH_BYTES: usize = 1024;
/// Most names in a [`read_room_file`] path below the folder.
pub const MAX_ROOM_FILE_DEPTH: usize = 16;

/// The separators of a path an agent gives: `/` everywhere, `\` too on Windows (and refused as a
/// name character on Unix, so a path means the same on both).
fn split_names(s: &str) -> Vec<&str> {
    s.split(['/', '\\']).collect()
}

/// A name below a room folder: not empty, not `.` or `..`, no `:`, no control character, no
/// device name, no trailing dot or space (Win32 drops them, so two names could be one file).
fn room_file_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && !n.contains(':')
        && !n.chars().any(char::is_control)
        && !n.ends_with(['.', ' '])
        && !is_superscript_device(n)
        && platform::name_is_not_device(n)
        && !is_win_device_name(n)
}

/// Names compared the way the platform's usual file systems do (Windows and macOS ignore case).
fn fold_name(n: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        n.to_lowercase()
    } else {
        n.to_owned()
    }
}

/// Two paths are the same path, each component compared with [`fold_name`] (an existing
/// `Uploads` is the `uploads` a case-insensitive file system opens; its file ID is checked too).
fn same_path_folded(a: &Path, b: &Path) -> bool {
    let (mut x, mut y) = (a.components(), b.components());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(p), Some(q)) => {
                if fold_name(&p.as_os_str().to_string_lossy())
                    != fold_name(&q.as_os_str().to_string_lossy())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// The names of `path` below `folder` (an absolute path must lie below it; a relative one is
/// taken from it). Only the path string is looked at.
fn names_below<'a>(folder: &Path, path: &'a str) -> Result<Vec<&'a str>, RoomFileError> {
    if path.is_empty()
        || path.len() > MAX_ROOM_FILE_PATH_BYTES
        || path.chars().any(char::is_control)
    {
        return Err(RoomFileError::Refused);
    }
    let p = Path::new(path);
    // Absolute (or rooted, or with a drive): the [`validate_root`] string rules (UNC, device
    // namespace, a `:` after the drive), then the folder's names must come first.
    let rooted = p.is_absolute()
        || p.has_root()
        || matches!(p.components().next(), Some(Component::Prefix(_)));
    if !rooted {
        return names_ok(split_names(path));
    }
    if platform::check_path_string(p).is_err() {
        return Err(RoomFileError::Refused);
    }
    let strip = |s: &str| s.strip_prefix(r"\\?\").unwrap_or(s).to_owned();
    let folder_s = strip(&folder.to_string_lossy());
    let base: Vec<String> = split_names(&folder_s)
        .into_iter()
        .filter(|n| !n.is_empty())
        .map(fold_name)
        .collect();
    let given: Vec<&str> = split_names(path.strip_prefix(r"\\?\").unwrap_or(path))
        .into_iter()
        .filter(|n| !n.is_empty())
        .collect();
    if given.len() <= base.len()
        || !given
            .iter()
            .zip(&base)
            .all(|(g, b)| fold_name(g) == *b)
    {
        return Err(RoomFileError::Outside);
    }
    names_ok(given[base.len()..].to_vec())
}

fn names_ok(names: Vec<&str>) -> Result<Vec<&str>, RoomFileError> {
    if names.is_empty()
        || names.len() > MAX_ROOM_FILE_DEPTH
        || !names.iter().all(|n| room_file_name_ok(n))
    {
        return Err(RoomFileError::Refused);
    }
    Ok(names)
}

/// The folders between `folder` and the file are real folders, none a link or reparse point.
fn check_between(folder: &Path, dirs: &[&str]) -> Result<PathBuf, RoomFileError> {
    let mut cur = folder.to_path_buf();
    for d in dirs {
        cur.push(d);
        let m = std::fs::symlink_metadata(&cur).map_err(|_| RoomFileError::Unreadable)?;
        if platform::is_link(&cur).map_err(|_| RoomFileError::Unreadable)? {
            return Err(RoomFileError::Link);
        }
        if !m.is_dir() {
            return Err(RoomFileError::NotFile);
        }
    }
    Ok(cur)
}

/// Read a file an agent saved in its room folder (MCP `send_image`, design `ai-talk-group.md`
/// §6.3, SEC-TALK-18): `path` relative to `folder` (or absolute below it), at most `max` bytes.
///
/// * The path string first: [`names_below`] (no `..`, no `:` stream, no device, UNC or device
///   namespace path, nothing outside `folder`).
/// * `folder` itself and every folder on the way must be a real folder, not a link or reparse
///   point (junction), looked at name by name without following.
/// * The file: [`read_owner_file`]'s open (not a link, a regular file, Unix `O_NOFOLLOW |
///   O_NONBLOCK`, the file ID before the open must be the opened handle's).
/// * The file must have a single name: a hard link (link count above 1, read on the opened
///   handle) could be a second name of a file outside the folder, so it is refused as
///   [`RoomFileError::HardLinked`].
/// * The folder is looked at by handle before anything is read ([`FolderSeen::look`]: its file ID
///   opened without following a link, its canonical path, and the canonical path must be that
///   same folder) and again after the read ([`FolderSeen::still`]): still not a link, the same
///   canonical path, the same file ID. A folder swapped between the looks is
///   [`RoomFileError::Changed`].
/// * After the read: the canonical path of the file must still be below the canonical folder,
///   **and** the file at it must be the very file that was read (its file ID is the handle's).
///   So a folder swapped for a junction while the file was opened (the bytes would be another
///   file's) is refused as [`RoomFileError::Changed`], whatever was read.
pub fn read_room_file(folder: &Path, path: &str, max: usize) -> Result<Vec<u8>, RoomFileError> {
    use std::io::Read;
    with_room_file(folder, path, max as u64, |file| {
        let mut out = Vec::with_capacity(max.saturating_add(1).min(1 << 20));
        file.take(max as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|_| RoomFileError::Unreadable)?;
        if out.len() > max {
            return Err(RoomFileError::TooLarge);
        }
        Ok(out)
    })
    .map(|(out, _)| out)
}

/// What [`read_room_file_part`] saw of the whole file: its size and file ID (on the handle that
/// was read).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomFileSeen {
    pub size: u64,
    pub file_id: FileId,
}

/// A byte range of a file in a room folder (`attach.get`, design `attachments.md` §7): every
/// check of [`read_room_file`] (path string, no link on the way, not a link itself, a single
/// name, the folder looked at before and after, the file below it afterwards), then at most
/// `len` bytes from `offset`. The whole file must be at most `max_total` bytes
/// ([`RoomFileError::TooLarge`]); an `offset` past its end reads nothing. The caller compares
/// [`RoomFileSeen`] with what it recorded (size and file ID) and refuses another file.
pub fn read_room_file_part(
    folder: &Path,
    path: &str,
    offset: u64,
    len: usize,
    max_total: u64,
) -> Result<(Vec<u8>, RoomFileSeen), RoomFileError> {
    use std::io::{Read, Seek, SeekFrom};
    with_room_file(folder, path, max_total, |file| {
        let size = file
            .metadata()
            .map_err(|_| RoomFileError::Unreadable)?
            .len();
        if size > max_total {
            return Err(RoomFileError::TooLarge);
        }
        let mut out = Vec::new();
        if offset < size {
            let mut f = file;
            f.seek(SeekFrom::Start(offset))
                .map_err(|_| RoomFileError::Unreadable)?;
            let want = (size - offset).min(len as u64);
            out.reserve(usize::try_from(want).unwrap_or(0));
            f.take(want)
                .read_to_end(&mut out)
                .map_err(|_| RoomFileError::Unreadable)?;
        }
        Ok((out, size))
    })
    .map(|((out, size), file_id)| (out, RoomFileSeen { size, file_id }))
}

/// The checked path of a file below a room folder, as the Bridge shows it to agents and stores
/// it: the [`read_room_file`] string rules (relative, or absolute below `folder`), the names
/// joined with `/`. Only the string is looked at.
pub fn room_relative_path(folder: &Path, path: &str) -> Result<String, RoomFileError> {
    Ok(names_below(folder, path)?.join("/"))
}

/// The [`read_room_file`] checks around `read`, which gets the opened file (a regular file of a
/// single name, at most `max` bytes when opened). Returns what `read` returned and the file's ID.
fn with_room_file<T>(
    folder: &Path,
    path: &str,
    max: u64,
    read: impl FnOnce(&std::fs::File) -> Result<T, RoomFileError>,
) -> Result<(T, FileId), RoomFileError> {
    let names = names_below(folder, path)?;
    let seen = FolderSeen::look(folder)?;
    let canon_folder = seen.canon.clone();
    let (last, dirs) = names.split_last().ok_or(RoomFileError::Refused)?;
    let parent = check_between(folder, dirs)?;
    let full = parent.join(last);
    if platform::check_path_string(&full).is_err() {
        return Err(RoomFileError::Refused);
    }
    let file = platform::open_owner_file(&full, max).map_err(|e| match e {
        OwnerFileError::NotAbsolute | OwnerFileError::Refused(_) => RoomFileError::Refused,
        OwnerFileError::Unreadable => RoomFileError::Unreadable,
        OwnerFileError::Link => RoomFileError::Link,
        OwnerFileError::NotFile => RoomFileError::NotFile,
        OwnerFileError::TooLarge => RoomFileError::TooLarge,
        OwnerFileError::Changed => RoomFileError::Changed,
    })?;
    let read_id = platform::handle_id(&file).map_err(|_| RoomFileError::Unreadable)?;
    if platform::link_count(&file).map_err(|_| RoomFileError::Unreadable)? > 1 {
        return Err(RoomFileError::HardLinked);
    }
    let out = read(&file)?;
    drop(file);
    // The folder is the one looked at before (not a link, same canonical path, same file ID);
    // what was read is the file below it now: no link on the way, the canonical path below the
    // folder's, and the same file ID there.
    seen.still(FolderSeen::look(folder))?;
    check_between(folder, dirs).map_err(|_| RoomFileError::Changed)?;
    let canon = std::fs::canonicalize(&full).map_err(|_| RoomFileError::Changed)?;
    if !canon.starts_with(&canon_folder) || canon == canon_folder {
        return Err(RoomFileError::Changed);
    }
    if platform::dir_id(&canon).map_err(|_| RoomFileError::Changed)? != read_id {
        return Err(RoomFileError::Changed);
    }
    Ok((out, read_id))
}

/// The folder below a room folder that phone attachments go to (design `attachments.md` §1.1).
pub const UPLOADS_DIR: &str = "uploads";

/// Why [`create_room_file`] wrote nothing (or removed what it wrote). The path is never in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceError {
    /// The name or the sub-folder name fails the room-file name rule.
    Refused,
    /// The name is taken (in any form, a link included): choose another one.
    Exists,
    /// The room folder or the sub-folder is a link, junction or reparse point, not a folder, or
    /// changed while the file was written (the written file was removed).
    Folder,
    /// The sub-folder could not be made, or the file could not be created or written (what was
    /// written was removed).
    Write,
    /// A write or folder failure as above, but the partly written file could not be removed
    /// (never a path that is not that file): it may still be there; the caller logs it.
    NotRemoved,
}

/// `err` when the roll-back removed the file, else [`PlaceError::NotRemoved`].
fn gone_or(removed: bool, err: PlaceError) -> PlaceError {
    if removed { err } else { PlaceError::NotRemoved }
}

/// A file [`create_room_file`] made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedFile {
    pub file_id: FileId,
    pub bytes: u64,
}

/// Write a **new** file `sub/name` below a room folder (phone attachments, design
/// `attachments.md` §1.1, SEC-ATT-01) from `src`. `room` is the folder as [`open_chat_folder`]
/// opened it, held for the whole call.
///
/// * `sub` and `name` pass the room-file name rule (no separator, `:`, control character,
///   device name, trailing dot or space).
/// * The room folder is looked at before ([`FolderSeen`]: not a link, the canonical path that
///   has the held file ID) and must be the held one.
/// * `sub` is opened without following a link (Unix `O_NOFOLLOW`, Windows the entry looked at
///   without following it, then its own file ID with `FILE_FLAG_OPEN_REPARSE_POINT`) and made
///   when missing (Unix `mkdirat` 0700, flushed). A link, junction, reparse point or file under
///   that name is [`PlaceError::Folder`]: nothing is written.
/// * The file is only ever created: Unix `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` below the
///   opened sub-folder, mode 0600 (no execute bit); Windows `CREATE_NEW` with
///   `FILE_FLAG_OPEN_REPARSE_POINT` and no sharing. A taken name is [`PlaceError::Exists`],
///   never overwritten or reused.
/// * After the write (flushed): the room folder is still the one looked at, `sub` still the same
///   folder and not a link, the file's canonical path is `canonical room/sub/name`, and the file
///   there has the written handle's file ID. Anything else removes the file (only while that
///   name is still that file) and is [`PlaceError::Folder`].
pub fn create_room_file(
    room: &ResolvedProject,
    sub: &str,
    name: &str,
    src: &mut dyn io::Read,
) -> Result<PlacedFile, PlaceError> {
    if !room_file_name_ok(sub) || !room_file_name_ok(name) || split_names(name).len() != 1 {
        return Err(PlaceError::Refused);
    }
    let folder = room.path.as_path();
    let seen = FolderSeen::look(folder).map_err(|_| PlaceError::Folder)?;
    if seen.id != room.file_id || seen.id != room.held.file_id() {
        return Err(PlaceError::Folder);
    }
    let sub_id = platform::open_or_make_subdir(&room.held, sub)?;
    let sub_path = folder.join(sub);
    let full = sub_path.join(name);
    if platform::check_path_string(&full).is_err() {
        return Err(PlaceError::Refused);
    }
    let mut new = platform::create_new_file(&room.held, sub, name, sub_id)?;
    let Ok(written_id) = platform::handle_id(&new.file) else {
        return Err(gone_or(new.discard(), PlaceError::Write));
    };
    let bytes = match io::copy(src, &mut new.file).and_then(|n| new.file.sync_all().map(|()| n))
    {
        Ok(n) => n,
        Err(_) => return Err(gone_or(new.discard(), PlaceError::Write)),
    };
    // The folder, the sub-folder and the file are still what was written to (the file is still
    // held, so a roll-back removes exactly it wherever it is now).
    let canon_full = seen.canon.join(sub).join(name);
    let ok = seen.still(FolderSeen::look(folder)).is_ok()
        && platform::folder_id_nofollow(&sub_path).ok() == Some(sub_id)
        && std::fs::canonicalize(&full).is_ok_and(|c| same_path_folded(&c, &canon_full))
        && platform::dir_id(&canon_full).ok() == Some(written_id);
    if !ok {
        return Err(gone_or(new.discard(), PlaceError::Folder));
    }
    drop(new);
    Ok(PlacedFile {
        file_id: written_id,
        bytes,
    })
}

/// Remove `rel` below a room folder (a file [`create_room_file`] made, rolled back), only while
/// that path is a regular file (not a link) with the file ID `expected`, and no folder on the
/// way is a link. `false`: nothing removed.
pub fn remove_room_file(folder: &Path, rel: &str, expected: FileId) -> bool {
    let Ok(names) = names_below(folder, rel) else {
        return false;
    };
    let Some((last, dirs)) = names.split_last() else {
        return false;
    };
    if platform::folder_id_nofollow(folder).is_err() {
        return false;
    }
    let Ok(parent) = check_between(folder, dirs) else {
        return false;
    };
    platform::remove_file_if(&parent.join(last), Some(expected)).unwrap_or(false)
}

/// Mark `rel` below a room folder (a file [`create_room_file`] just made, with the file ID
/// `expected`) as downloaded from the Internet, as browsers do (the agent desktop VM's file
/// transfer, design `agent-desktop-vm.md` §7). Windows: the path string and the folders on the
/// way are checked as for [`remove_room_file`]; the `Zone.Identifier` stream (`ZoneId=3`) is
/// created new (never an existing one) without following a reparse point, and kept only when
/// the opened stream is a stream of `expected` (else it is removed again). Other systems:
/// nothing to mark (`true`). `false`: not marked.
pub fn mark_room_file_from_internet(folder: &Path, rel: &str, expected: FileId) -> bool {
    let Ok(names) = names_below(folder, rel) else {
        return false;
    };
    let Some((last, dirs)) = names.split_last() else {
        return false;
    };
    if platform::folder_id_nofollow(folder).is_err() {
        return false;
    }
    let Ok(parent) = check_between(folder, dirs) else {
        return false;
    };
    #[cfg(windows)]
    {
        platform::mark_internet_zone(&parent.join(last), expected)
    }
    #[cfg(not(windows))]
    {
        let _ = (parent, last, expected);
        true
    }
}

/// What [`measure_room_subdir`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubdirSize {
    /// The sizes of the regular files, summed.
    pub bytes: u64,
    /// Entries seen (files, folders, links and others).
    pub entries: usize,
    /// More than the allowed entries or depth: the walk stopped (treat as full).
    pub over: bool,
}

/// The real size of `sub` below a room folder (the room `uploads/` quota, design §1.3): the
/// regular files' sizes summed, walking folders without following a link (links and reparse
/// points are counted as entries, not entered), at most `max_entries` entries and
/// [`MAX_ROOM_FILE_DEPTH`] levels (more is `over`). A missing `sub` is empty; `sub` being a link
/// or not a folder is [`RoomFileError::Link`] / [`RoomFileError::NotFile`].
pub fn measure_room_subdir(
    folder: &Path,
    sub: &str,
    max_entries: usize,
) -> Result<SubdirSize, RoomFileError> {
    if !room_file_name_ok(sub) {
        return Err(RoomFileError::Refused);
    }
    platform::folder_id_nofollow(folder)?;
    let top = folder.join(sub);
    match std::fs::symlink_metadata(&top) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SubdirSize::default()),
        Err(_) => return Err(RoomFileError::Unreadable),
        Ok(_) => {}
    }
    platform::folder_id_nofollow(&top)?;
    let mut out = SubdirSize::default();
    let mut stack = vec![(top, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|_| RoomFileError::Unreadable)?;
        for entry in rd {
            let entry = entry.map_err(|_| RoomFileError::Unreadable)?;
            out.entries += 1;
            if out.entries > max_entries {
                out.over = true;
                return Ok(out);
            }
            let p = entry.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if platform::is_link(&p).unwrap_or(true) {
                continue;
            }
            if m.is_dir() {
                if depth + 1 >= MAX_ROOM_FILE_DEPTH {
                    out.over = true;
                    return Ok(out);
                }
                stack.push((p, depth + 1));
            } else if m.is_file() {
                out.bytes = out.bytes.saturating_add(m.len());
            }
        }
    }
    Ok(out)
}

/// Free bytes for this process on the volume of `path` (Windows `GetDiskFreeSpaceExW`, Unix
/// `statvfs` `f_bavail × f_frsize`).
pub fn free_space(path: &Path) -> io::Result<u64> {
    platform::free_space(path)
}

/// Longest project name the floor lets through, in bytes (`bridge_rooms::talk`).
const NAME_FLOOR_MAX_BYTES: usize = 128;

/// The name floor applied before the caller's rule, the character rule of
/// `bridge_rooms::talk::ProjectName`: the first character a Unicode letter or digit, the rest
/// letters, digits or `._-`, no trailing dot, at most [`NAME_FLOOR_MAX_BYTES`], no Windows device
/// name (on every platform for the superscript forms `COM¹`…`LPT³`). So no separator, `:`,
/// space, control character, `.` or `..` can pass.
fn name_floor(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= NAME_FLOOR_MAX_BYTES
        && chars.next().is_some_and(char::is_alphanumeric)
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.ends_with('.')
        && !is_superscript_device(name)
        && platform::name_is_not_device(name)
}

/// `COM¹`, `lpt³.txt`, …: Windows opens a device for these too.
fn is_superscript_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_lowercase();
    ["com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³"].contains(&stem.as_str())
}

/// The form of a canonical path to hand a CLI as its working folder. Windows: `\\?\X:\…`
/// becomes `X:\…` (many programs cannot work in a verbatim path); any other verbatim or UNC form
/// (`\\?\UNC\…`, `\\?\Volume{…}`, `\\server\share`) and a path with a name that Win32 would
/// change once the prefix is gone (trailing dot or space) or a device name is `None`. Unix: the
/// path as it is.
pub fn cli_path(p: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        cli_path_windows(&p.to_string_lossy()).map(PathBuf::from)
    } else {
        Some(p.to_path_buf())
    }
}

/// [`cli_path`] on the string, pure (tested on every platform).
fn cli_path_windows(s: &str) -> Option<String> {
    let plain = s.strip_prefix(r"\\?\").unwrap_or(s);
    let b = plain.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let rest = &plain[3..];
    if rest.contains(['/', ':']) {
        return None;
    }
    for name in rest.split('\\').filter(|n| !n.is_empty()) {
        if name.ends_with(['.', ' ']) || is_win_device_name(name) {
            return None;
        }
    }
    Some(plain.to_owned())
}

fn is_win_device_name(name: &str) -> bool {
    const NAMES: [&str; 28] = [
        "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
        "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "com¹",
        "com²", "com³", "lpt¹", "lpt²", "lpt³",
    ];
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end()
        .to_lowercase();
    NAMES.contains(&stem.as_str())
}

const FOLD: bool = cfg!(any(windows, target_os = "macos"));

/// A path as plain parts for comparing: `x:` for a drive, then names; `\\?\` dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Key(Vec<String>);

impl Key {
    fn of(p: &Path, fold: bool) -> Key {
        let f = |s: &str| if fold { s.to_lowercase() } else { s.to_owned() };
        let mut parts: Vec<String> = Vec::new();
        let mut base = 0;
        for c in p.components() {
            match c {
                Component::Prefix(pre) => {
                    parts.push(match pre.kind() {
                        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                            format!("{}:", char::from(d).to_ascii_lowercase())
                        }
                        _ => f(&pre.as_os_str().to_string_lossy()),
                    });
                    base = parts.len();
                }
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if parts.len() > base {
                        parts.pop();
                    }
                }
                Component::Normal(n) => parts.push(f(&n.to_string_lossy())),
            }
        }
        Key(parts)
    }

    /// `self` is `other` or below it.
    fn within(&self, other: &Key) -> bool {
        self.0.len() >= other.0.len() && self.0[..other.0.len()] == other.0[..]
    }

    /// `/` or a drive root.
    fn is_fs_root(&self) -> bool {
        self.0.len() <= usize::from(cfg!(windows))
    }
}

/// The context's folders as keys, each as given and as canonicalized (when it exists), and the
/// file IDs of home, data and install with the folders above them.
#[derive(Debug, Default)]
struct Places {
    home: Vec<Key>,
    data: Vec<Key>,
    install: Vec<Key>,
    system: Vec<Key>,
    /// [`SENSITIVE_HOME_DIRS`] below each home key.
    sensitive: Vec<Key>,
    /// [`AI_CLI_HOME_DIRS`] below each home key.
    ai_cli: Vec<Key>,
    ids: PlaceIds,
}

impl Places {
    fn of(ctx: &RootContext) -> Result<Places, RootError> {
        let mut places = Places::default();
        for (p, into) in [
            (&ctx.home_dir, &mut places.home),
            (&ctx.data_dir, &mut places.data),
            (&ctx.install_dir, &mut places.install),
        ] {
            // A context folder that is not absolute would turn into `/` and refuse everything,
            // or be skipped and refuse nothing: a caller bug, reported as such.
            if !p.is_absolute() {
                return Err(context_error("root context folder is not absolute"));
            }
            push_keys(p, into);
        }
        // A home of `/` or `C:\` would put every root "in the home folder", which switches the
        // system-folder check off: refused as a caller bug.
        if places.home.iter().any(Key::is_fs_root) {
            return Err(context_error(
                "root context home folder is a file system root",
            ));
        }
        for p in &ctx.system_dirs {
            if p.is_absolute() {
                push_keys(p, &mut places.system);
            }
        }
        let fold = |s: &str| if FOLD { s.to_lowercase() } else { s.to_owned() };
        for h in &places.home {
            for parts in SENSITIVE_HOME_DIRS {
                let mut k = h.clone();
                k.0.extend(parts.iter().map(|s| fold(s)));
                places.sensitive.push(k);
            }
            for name in AI_CLI_HOME_DIRS {
                let mut k = h.clone();
                k.0.push(fold(name));
                places.ai_cli.push(k);
            }
        }
        places.ids = PlaceIds {
            home: IdChain::of_place(&ctx.home_dir),
            data: IdChain::of_place(&ctx.data_dir),
            install: IdChain::of_place(&ctx.install_dir),
            // Only the ones that exist (a missing one has no ID; the path layer still applies).
            ai_cli: AI_CLI_HOME_DIRS
                .iter()
                .filter_map(|name| IdChain::of_place(&ctx.home_dir.join(name)))
                .collect(),
        };
        Ok(places)
    }

    /// Both layers on a canonical folder `path` whose IDs are `chain`: the path keys first,
    /// then the file IDs.
    fn check(&self, path: &Path, chain: &IdChain) -> Result<(), RootError> {
        let reason = self
            .forbidden(&Key::of(path, FOLD))
            .or_else(|| self.ids.forbidden(chain));
        match reason {
            Some(r) => Err(RootError::Forbidden(r)),
            None => Ok(()),
        }
    }

    /// Pure: the rule of design §1.4 step 2 on the canonical root `c`.
    fn forbidden(&self, c: &Key) -> Option<ForbiddenReason> {
        if c.is_fs_root() {
            return Some(ForbiddenReason::FilesystemRoot);
        }
        if self.home.iter().any(|h| c == h) {
            return Some(ForbiddenReason::Home);
        }
        if self.home.iter().any(|h| h.within(c)) {
            return Some(ForbiddenReason::ContainsHome);
        }
        if self.ai_cli.iter().any(|a| c.within(a)) {
            return Some(ForbiddenReason::AiCliConfig);
        }
        if self.data.iter().any(|d| c.within(d) || d.within(c)) {
            return Some(ForbiddenReason::DataDir);
        }
        if self.install.iter().any(|i| c.within(i) || i.within(c)) {
            return Some(ForbiddenReason::InstallDir);
        }
        let in_home = self.home.iter().any(|h| c.within(h));
        if !in_home && self.system.iter().any(|s| c.within(s)) {
            return Some(ForbiddenReason::SystemDir);
        }
        None
    }

    /// Pure: `c` is in one of the sensitive home subfolders.
    fn is_sensitive(&self, c: &Key) -> bool {
        self.sensitive.iter().any(|s| c.within(s))
    }
}

fn context_error(msg: &'static str) -> RootError {
    RootError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
}

/// A folder's file ID and the IDs of every folder above it (nearest first, up to the file
/// system root).
#[derive(Clone, Debug, PartialEq, Eq)]
struct IdChain {
    id: FileId,
    above: Vec<FileId>,
}

impl IdChain {
    /// The held candidate: every folder above it must be readable (fail closed).
    fn of_held(held: &HeldDir) -> Result<IdChain, RootError> {
        let mut above = Vec::new();
        for a in held.canonical_path().ancestors().skip(1) {
            above.push(platform::dir_id(a).map_err(RootError::Io)?);
        }
        Ok(IdChain {
            id: held.file_id(),
            above,
        })
    }

    /// A folder directly below `self` with the ID `id`.
    fn child(&self, id: FileId) -> IdChain {
        let mut above = Vec::with_capacity(self.above.len() + 1);
        above.push(self.id);
        above.extend_from_slice(&self.above);
        IdChain { id, above }
    }

    /// A context folder, best effort: `None` when it can't be opened (it may not exist yet;
    /// the path layer still applies), and folders above it that can't be read are left out.
    fn of_place(p: &Path) -> Option<IdChain> {
        let canonical = std::fs::canonicalize(p).ok()?;
        let id = platform::dir_id(&canonical).ok()?;
        let above = canonical
            .ancestors()
            .skip(1)
            .filter_map(|a| platform::dir_id(a).ok())
            .collect();
        Some(IdChain { id, above })
    }
}

/// The file-ID layer of the context (home, data, install, the AI CLIs' folders that exist).
#[derive(Debug, Default)]
struct PlaceIds {
    home: Option<IdChain>,
    data: Option<IdChain>,
    install: Option<IdChain>,
    ai_cli: Vec<IdChain>,
}

impl PlaceIds {
    /// Pure: the same rule as [`Places::forbidden`] on file IDs. `c` is the place itself or
    /// below it when its ID or one above it is the place's; it contains the place when its ID is
    /// above the place.
    fn forbidden(&self, c: &IdChain) -> Option<ForbiddenReason> {
        let within = |p: &IdChain| c.id == p.id || c.above.contains(&p.id);
        let contains = |p: &IdChain| p.above.contains(&c.id);
        if let Some(h) = &self.home {
            if c.id == h.id {
                return Some(ForbiddenReason::Home);
            }
            if contains(h) {
                return Some(ForbiddenReason::ContainsHome);
            }
        }
        if self.ai_cli.iter().any(within) {
            return Some(ForbiddenReason::AiCliConfig);
        }
        if self.data.as_ref().is_some_and(|d| within(d) || contains(d)) {
            return Some(ForbiddenReason::DataDir);
        }
        if self
            .install
            .as_ref()
            .is_some_and(|i| within(i) || contains(i))
        {
            return Some(ForbiddenReason::InstallDir);
        }
        None
    }
}

fn push_keys(p: &Path, into: &mut Vec<Key>) {
    into.push(Key::of(p, FOLD));
    if let Ok(c) = std::fs::canonicalize(p) {
        let k = Key::of(&c, FOLD);
        if !into.contains(&k) {
            into.push(k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(p: &str) -> Key {
        Key::of(Path::new(p), FOLD)
    }

    #[cfg(windows)]
    fn places() -> Places {
        Places {
            home: vec![k(r"C:\Users\me")],
            data: vec![k(r"C:\Users\me\AppData\Local\AGETTALK")],
            install: vec![k(r"D:\Tools\agettalk")],
            system: vec![k(r"C:\Windows"), k(r"C:\Program Files")],
            sensitive: vec![k(r"C:\Users\me\.ssh"), k(r"C:\Users\me\appdata\roaming")],
            ..Places::default()
        }
    }

    #[cfg(unix)]
    fn places() -> Places {
        Places {
            home: vec![k("/home/me")],
            data: vec![k("/home/me/.local/share/agettalk")],
            install: vec![k("/opt/agettalk")],
            system: vec![k("/etc"), k("/usr"), k("/var")],
            sensitive: vec![k("/home/me/.ssh"), k("/home/me/Library")],
            ..Places::default()
        }
    }

    fn fid(n: u64) -> FileId {
        FileId::Unix { dev: 1, ino: n }
    }

    fn chain(id: u64, above: &[u64]) -> IdChain {
        IdChain {
            id: fid(id),
            above: above.iter().map(|n| fid(*n)).collect(),
        }
    }

    /// SEC-TALK-18: the room folder looked at again after the read must be the same one: a link
    /// now, another canonical path or another file ID is `Changed`.
    #[test]
    fn sec_talk_18_room_folder_recheck() {
        let seen = FolderSeen {
            id: fid(7),
            canon: PathBuf::from("/root/room"),
        };
        assert_eq!(seen.still(Ok(seen.clone())), Ok(()));
        let moved = FolderSeen {
            canon: PathBuf::from("/elsewhere"),
            ..seen.clone()
        };
        let other = FolderSeen {
            id: fid(8),
            ..seen.clone()
        };
        for now in [
            Ok(moved),
            Ok(other),
            Err(RoomFileError::Link),
            Err(RoomFileError::Unreadable),
            Err(RoomFileError::NotFile),
        ] {
            assert_eq!(seen.still(now), Err(RoomFileError::Changed));
        }
    }

    /// SEC-TALK-18: the look itself refuses a room folder that is a link, and one that is not a
    /// folder.
    #[test]
    fn sec_talk_18_room_folder_look() {
        let base = std::env::var_os("AGETTALK_TEST_ROOT")
            .filter(|r| !r.is_empty())
            .map(PathBuf::from)
            .expect("AGETTALK_TEST_ROOT is not set (source .work/env.sh)")
            .join(format!("bridge-os-look-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("room")).unwrap();
        std::fs::write(base.join("file"), b"x").unwrap();
        let seen = FolderSeen::look(&base.join("room")).unwrap();
        assert_eq!(seen.canon, std::fs::canonicalize(base.join("room")).unwrap());
        assert_eq!(seen.still(FolderSeen::look(&base.join("room"))), Ok(()));
        assert_eq!(FolderSeen::look(&base.join("file")), Err(RoomFileError::NotFile));
        // The folder replaced by another one under the same name: another file ID.
        std::fs::rename(base.join("room"), base.join("old")).unwrap();
        std::fs::create_dir(base.join("room")).unwrap();
        assert_eq!(
            seen.still(FolderSeen::look(&base.join("room"))),
            Err(RoomFileError::Changed)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// B3: the file-ID layer alone. Tree: 1 = fs root, 2 = /users, 3 = home, 4 = home/data,
    /// 5 = /tools, 6 = /tools/install, 7 = /work, 8 = home/code.
    #[test]
    fn forbidden_by_file_ids() {
        let ids = PlaceIds {
            home: Some(chain(3, &[2, 1])),
            data: Some(chain(4, &[3, 2, 1])),
            install: Some(chain(6, &[5, 1])),
            ..PlaceIds::default()
        };
        // The same folders reached by other names (subst drive, bind mount): same IDs.
        for (c, want) in [
            (chain(3, &[2, 1]), Some(ForbiddenReason::Home)),
            (chain(3, &[99]), Some(ForbiddenReason::Home)),
            (chain(2, &[1]), Some(ForbiddenReason::ContainsHome)),
            (chain(4, &[3, 2, 1]), Some(ForbiddenReason::DataDir)),
            (chain(40, &[4, 3, 2, 1]), Some(ForbiddenReason::DataDir)),
            (chain(40, &[4, 77]), Some(ForbiddenReason::DataDir)),
            (chain(6, &[5, 1]), Some(ForbiddenReason::InstallDir)),
            (chain(60, &[6, 5, 1]), Some(ForbiddenReason::InstallDir)),
            (chain(5, &[1]), Some(ForbiddenReason::InstallDir)),
            (chain(5, &[88]), Some(ForbiddenReason::InstallDir)),
            (chain(7, &[1]), None),
            (chain(8, &[3, 2, 1]), None),
        ] {
            assert_eq!(ids.forbidden(&c), want, "{c:?}");
        }
        // Places that could not be opened refuse nothing by ID.
        assert_eq!(PlaceIds::default().forbidden(&chain(3, &[2, 1])), None);
        // A child folder carries its parent's chain.
        assert_eq!(chain(7, &[1]).child(fid(9)), chain(9, &[7, 1]));
        // An AI CLI's folder (10 = home/.claude) and anything below it, by any name.
        let ids = PlaceIds {
            home: Some(chain(3, &[2, 1])),
            ai_cli: vec![chain(10, &[3, 2, 1])],
            ..PlaceIds::default()
        };
        for c in [
            chain(10, &[3, 2, 1]),
            chain(10, &[99]),
            chain(11, &[10, 3, 2, 1]),
        ] {
            assert_eq!(
                ids.forbidden(&c),
                Some(ForbiddenReason::AiCliConfig),
                "{c:?}"
            );
        }
        assert_eq!(ids.forbidden(&chain(8, &[3, 2, 1])), None);
    }

    /// `.claude`, `.codex`, `.gemini` below the home folder are never a root, nor anything inside
    /// them; a folder of a similar name is fine.
    #[test]
    fn ai_cli_config_folders_are_forbidden() {
        let fold = |s: &str| if FOLD { s.to_lowercase() } else { s.to_owned() };
        let mut p = places();
        let home = p.home[0].clone();
        for name in AI_CLI_HOME_DIRS {
            let mut a = home.clone();
            a.0.push(fold(name));
            p.ai_cli.push(a);
        }
        let under = |rest: &[&str]| {
            let mut c = home.clone();
            c.0.extend(rest.iter().map(|s| fold(s)));
            c
        };
        for rest in [
            &[".claude"][..],
            &[".claude", "projects"],
            &[".codex"],
            &[".codex", "sessions", "x"],
            &[".gemini"],
            &[".gemini", "tmp"],
        ] {
            assert_eq!(
                p.forbidden(&under(rest)),
                Some(ForbiddenReason::AiCliConfig),
                "{rest:?}"
            );
        }
        for rest in [&["claude"][..], &[".claudex"], &["code", ".claude"]] {
            assert_eq!(p.forbidden(&under(rest)), None, "{rest:?}");
        }
        // The home itself and what contains it keep their own reasons.
        assert_eq!(p.forbidden(&home), Some(ForbiddenReason::Home));
        assert_eq!(ForbiddenReason::AiCliConfig.as_str(), "ai_cli_config");
    }

    /// A root with more entries than [`MAX_ROOT_ENTRIES`]: the listing reads no more than that
    /// and says `truncated`, and only names among the entries read resolve (the rest are
    /// unknown). Below `AGETTALK_TEST_ROOT`, removed at the end.
    #[test]
    fn a_crowded_root_is_read_only_up_to_the_limit() {
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        fn mkdir(p: &Path) {
            std::fs::create_dir(p).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let base = std::env::var_os("AGETTALK_TEST_ROOT")
            .filter(|r| !r.is_empty())
            .map(PathBuf::from)
            .expect("AGETTALK_TEST_ROOT is not set (source .work/env.sh)");
        std::fs::create_dir_all(&base).unwrap();
        let t = base.join(format!("bridge-os-crowded-{}", std::process::id()));
        mkdir(&t);
        let _gone = Gone(t.clone());
        let t = std::fs::canonicalize(&t).unwrap();
        for d in ["home", "install", "work"] {
            mkdir(&t.join(d));
        }
        mkdir(&t.join("home").join("data"));
        let ctx = RootContext {
            data_dir: t.join("home").join("data"),
            install_dir: t.join("install"),
            home_dir: t.join("home"),
            current_user: UserId::current().unwrap(),
            system_dirs: Vec::new(),
        };
        let work = t.join("work");
        let total = MAX_ROOT_ENTRIES + 44;
        for i in 0..total {
            mkdir(&work.join(format!("p{i:03}")));
        }
        let v = validate_root(work.to_str().unwrap(), &ctx).unwrap();
        let root = open_root_checked(&v.saved()).unwrap();
        let list = list_projects(&root, &ctx, |_| true).unwrap();
        assert!(list.truncated);
        assert_eq!(list.entries.len(), MAX_PROJECTS);
        let (mut found, mut unknown) = (0, 0);
        for i in 0..total {
            match resolve_project(&root, &ctx, &format!("p{i:03}"), |_| true) {
                Ok(_) => found += 1,
                Err(RootError::UnknownProject) => unknown += 1,
                Err(e) => panic!("p{i:03}: {e:?}"),
            }
        }
        assert_eq!(
            (found, unknown),
            (MAX_ROOT_ENTRIES, total - MAX_ROOT_ENTRIES)
        );
    }

    /// `Places::of` puts the AI CLIs' folders and the sensitive folders below the home folder.
    #[test]
    fn places_of_lists_ai_cli_and_sensitive_folders() {
        let home = if cfg!(windows) {
            r"C:\agettalk-nonexistent\home"
        } else {
            "/agettalk-nonexistent/home"
        };
        let ctx = RootContext {
            data_dir: PathBuf::from(home).join("data"),
            install_dir: PathBuf::from(home).join("..").join("install"),
            home_dir: PathBuf::from(home),
            current_user: UserId::current().unwrap(),
            system_dirs: Vec::new(),
        };
        let p = Places::of(&ctx).unwrap();
        let key = |rest: &str| Key::of(&Path::new(home).join(rest), FOLD);
        assert!(p.ai_cli.contains(&key(".claude")));
        assert!(p.ai_cli.contains(&key(".codex")));
        assert!(p.ai_cli.contains(&key(".gemini")));
        assert_eq!(
            p.forbidden(&key(".codex")),
            Some(ForbiddenReason::AiCliConfig)
        );
        for s in [
            ".config", ".kube", ".docker", ".npmrc", ".gnupg", ".ssh", ".aws",
        ] {
            assert!(p.is_sensitive(&key(s)), "{s}");
        }
        let local = Key::of(
            &Path::new(home).join("AppData").join("Local").join("x"),
            FOLD,
        );
        assert!(p.is_sensitive(&local));
        assert!(!p.is_sensitive(&key("code")));
    }

    #[test]
    fn sensitive_home_subfolders_are_flagged() {
        let p = places();
        #[cfg(windows)]
        {
            assert!(p.is_sensitive(&k(r"\\?\C:\Users\me\.ssh")));
            assert!(p.is_sensitive(&k(r"\\?\C:\Users\me\AppData\Roaming\x")));
            assert!(!p.is_sensitive(&k(r"\\?\C:\Users\me\AppData\Local\x")));
            assert!(!p.is_sensitive(&k(r"\\?\C:\Users\me\code")));
        }
        #[cfg(unix)]
        {
            assert!(p.is_sensitive(&k("/home/me/.ssh/keys")));
            assert!(p.is_sensitive(&k("/home/me/Library")));
            assert!(!p.is_sensitive(&k("/home/me/code")));
            assert!(!p.is_sensitive(&k("/home/me/.sshx")));
        }
    }

    /// A home at the file system root would switch the system check off: the context is refused.
    #[test]
    fn a_home_at_the_filesystem_root_is_refused() {
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        let elsewhere = if cfg!(windows) {
            r"C:\x\data"
        } else {
            "/x/data"
        };
        let ctx = RootContext {
            data_dir: PathBuf::from(elsewhere),
            install_dir: PathBuf::from(elsewhere),
            home_dir: PathBuf::from(root),
            current_user: UserId::current().unwrap(),
            system_dirs: Vec::new(),
        };
        let e = Places::of(&ctx).unwrap_err();
        assert!(
            matches!(&e, RootError::Io(err) if err.kind() == io::ErrorKind::InvalidInput),
            "{e:?}"
        );
    }

    /// The CLI gets `X:\…`, never the verbatim form; other forms have none.
    #[test]
    fn cli_paths_drop_the_verbatim_prefix() {
        for (p, want) in [
            (r"\\?\D:\ai\proj", Some(r"D:\ai\proj")),
            (r"\\?\D:\", Some(r"D:\")),
            (r"D:\ai\왔다감", Some(r"D:\ai\왔다감")),
            (r"\\?\d:\a b\c", Some(r"d:\a b\c")),
            (r"\\?\UNC\server\share\x", None),
            (r"\\server\share\x", None),
            (r"\\?\Volume{12345678-0000-0000-0000-000000000000}\x", None),
            (r"\\?\GLOBALROOT\Device\x", None),
            (r"\\.\D:\x", None),
            (r"\\?\D:\ai\dot.", None),
            (r"\\?\D:\ai\space ", None),
            (r"\\?\D:\ai\CON", None),
            (r"\\?\D:\ai\com¹.txt", None),
            (r"\\?\D:\ai\x:stream", None),
            (r"\\?\D:\ai/x", None),
            (r"D:", None),
            (r"ai\x", None),
        ] {
            assert_eq!(cli_path_windows(p).as_deref(), want, "{p}");
        }
        #[cfg(unix)]
        assert_eq!(
            cli_path(Path::new("/srv/ai/p")),
            Some(PathBuf::from("/srv/ai/p"))
        );
    }

    #[test]
    fn error_codes_are_stable() {
        let all = [
            (RootError::NotAbsolute, "root_not_absolute"),
            (RootError::NotDirectory, "root_not_directory"),
            (
                RootError::Forbidden(ForbiddenReason::Home),
                "root_forbidden",
            ),
            (RootError::UnsafeOwner { uid: 1 }, "root_unsafe_owner"),
            (RootError::UnsafeMode { mode: 0o777 }, "root_unsafe_mode"),
            (RootError::Changed, "root_changed"),
            (RootError::UnknownProject, "project_unknown"),
            (RootError::ProjectEscapes, "project_escapes"),
            (RootError::Io(io::Error::other("x")), "root_unavailable"),
        ];
        for (e, code) in all {
            assert_eq!(e.code(), code);
        }
    }

    #[cfg(windows)]
    #[test]
    fn forbidden_places_windows() {
        let p = places();
        for (path, want) in [
            (r"\\?\C:\", Some(ForbiddenReason::FilesystemRoot)),
            (r"D:\", Some(ForbiddenReason::FilesystemRoot)),
            (r"\\?\C:\Users\me", Some(ForbiddenReason::Home)),
            (r"\\?\c:\USERS\ME", Some(ForbiddenReason::Home)),
            (r"\\?\C:\Users", Some(ForbiddenReason::ContainsHome)),
            (
                r"\\?\C:\Users\me\AppData\Local\AGETTALK",
                Some(ForbiddenReason::DataDir),
            ),
            (
                r"\\?\C:\Users\me\AppData\Local\agettalk\db",
                Some(ForbiddenReason::DataDir),
            ),
            (r"\\?\C:\Users\me\AppData", Some(ForbiddenReason::DataDir)),
            (r"\\?\D:\Tools\agettalk", Some(ForbiddenReason::InstallDir)),
            (
                r"\\?\D:\Tools\agettalk\x",
                Some(ForbiddenReason::InstallDir),
            ),
            (r"\\?\C:\Windows", Some(ForbiddenReason::SystemDir)),
            (r"\\?\C:\Windows\System32", Some(ForbiddenReason::SystemDir)),
            (r"\\?\C:\Program Files\x", Some(ForbiddenReason::SystemDir)),
            (r"\\?\C:\Users\me\code", None),
            // A folder that contains the install folder is refused too (B2).
            (r"\\?\D:\Tools", Some(ForbiddenReason::InstallDir)),
            (r"\\?\D:\TOOLS", Some(ForbiddenReason::InstallDir)),
            (r"\\?\D:\Toolsx", None),
            (r"\\?\D:\work\ai", None),
            (r"\\?\C:\Windowsx", None),
        ] {
            assert_eq!(p.forbidden(&k(path)), want, "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn forbidden_places_unix() {
        let p = places();
        for (path, want) in [
            ("/", Some(ForbiddenReason::FilesystemRoot)),
            ("/home/me", Some(ForbiddenReason::Home)),
            ("/home", Some(ForbiddenReason::ContainsHome)),
            (
                "/home/me/.local/share/agettalk",
                Some(ForbiddenReason::DataDir),
            ),
            (
                "/home/me/.local/share/agettalk/db",
                Some(ForbiddenReason::DataDir),
            ),
            ("/home/me/.local", Some(ForbiddenReason::DataDir)),
            ("/opt/agettalk", Some(ForbiddenReason::InstallDir)),
            ("/opt/agettalk/bin", Some(ForbiddenReason::InstallDir)),
            ("/etc", Some(ForbiddenReason::SystemDir)),
            ("/usr/local/src", Some(ForbiddenReason::SystemDir)),
            ("/var/tmp/x", Some(ForbiddenReason::SystemDir)),
            ("/home/me/code", None),
            // A folder that contains the install folder is refused too (B2).
            ("/opt", Some(ForbiddenReason::InstallDir)),
            ("/opt/other", None),
            ("/srv/work", None),
            ("/etcetera", None),
        ] {
            assert_eq!(p.forbidden(&k(path)), want, "{path}");
        }
        // A home below a system folder (Silverblue `/var/home`): folders below it are allowed.
        let mut p = places();
        p.home = vec![k("/var/home/me")];
        p.data = vec![k("/var/home/me/.local/share/agettalk")];
        assert_eq!(p.forbidden(&k("/var/home/me/code")), None);
        assert_eq!(
            p.forbidden(&k("/var/home")),
            Some(ForbiddenReason::ContainsHome)
        );
        assert_eq!(
            p.forbidden(&k("/var/lib")),
            Some(ForbiddenReason::SystemDir)
        );
    }

    #[test]
    fn keys_drop_verbatim_prefixes_and_dots() {
        #[cfg(windows)]
        {
            assert_eq!(k(r"\\?\D:\a\b"), k(r"D:\a\b"));
            assert_eq!(k(r"D:\a\.\b\..\b"), k(r"D:\a\b"));
            assert_eq!(k(r"D:\.."), k(r"D:\"));
            assert_ne!(Key::of(Path::new(r"D:\A"), false), k(r"D:\a"));
        }
        #[cfg(unix)]
        {
            assert_eq!(k("/a/./b/"), k("/a/b"));
            assert_eq!(k("/.."), k("/"));
        }
        assert!(k("/").is_fs_root() || cfg!(windows));
    }

    #[test]
    fn the_name_floor() {
        let max = "가".repeat(42);
        for ok in [
            "proj",
            "a.b",
            "my-app_2",
            "Beta",
            "왔다감",
            "1st",
            "x-",
            max.as_str(),
        ] {
            assert!(name_floor(ok), "{ok}");
        }
        let over = "가".repeat(43);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "../x",
            "x:y",
            "a\0b",
            "a\nb",
            "dot.",
            "space ",
            "with space",
            "-dash",
            ".hidden",
            "_x",
            "a$b",
            "a@b",
            "a#b",
            "COM¹",
            "lpt².txt",
            "a\u{200b}",
            over.as_str(),
        ] {
            assert!(!name_floor(bad), "{bad:?}");
        }
        #[cfg(windows)]
        for bad in ["CON", "nul", "com1.txt", "LPT9"] {
            assert!(!name_floor(bad), "{bad}");
        }
    }
}
