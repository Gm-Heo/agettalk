//! Execution profiles of AI CLI rooms (design: docs/design/ai-cli-rooms.md §3, slice S1).
//!
//! **PC-side API only** (AI-D1). [`ExecProfileRegistry::create`], [`ExecProfileRegistry::update`],
//! [`ExecProfileRegistry::reapprove`] and [`ExecProfileRegistry::disable`] are called from the
//! admin GUI or CLI on the PC. Registering is the PC owner's first approval. A phone only names
//! a registered `profileId` (and a `cwdIndex`) in `room.create`; no phone message carries an
//! executable, argument, environment variable or folder.
//!
//! Pure logic: nothing here opens, hashes or runs a file. The identity values
//! (`canonicalPath`, `fileSha256`, `fileSize`, `fileId`, entry-file hashes) are measured by the
//! caller on an open handle (slice S2) and only checked for shape here. Path rules are plain
//! string rules that do not depend on the OS this code runs on: a path is either a Windows
//! path (`X:\…` or `\\?\X:\…`) or a Unix path (`/…`), and every path of one profile has the
//! same form.
//!
//! Every error fails closed: the caller must not register, update or start anything.

use std::collections::{BTreeMap, BTreeSet};

use bridge_protocol::text::has_forbidden_display_char;
use bridge_protocol::validate::check_id;

use crate::challenge::{push_lp, sha256};
use crate::error::RoomError;
use crate::random;
use crate::room::check_room_name;

pub const EXEC_PROFILE_DIGEST_DOMAIN: &[u8] = b"agettalk-exec-profile-v1";
pub const MAX_EXEC_PROFILES: usize = 256;
/// Longest executable, entry-file or folder path (UTF-8 bytes).
pub const MAX_EXEC_PATH_BYTES: usize = 4096;
pub const MAX_ARGS: usize = 64;
pub const MAX_ARG_BYTES: usize = 4096;
pub const MIN_CWD_CHOICES: usize = 1;
pub const MAX_CWD_CHOICES: usize = 16;
pub const MAX_ENTRY_FILES: usize = 8;
pub const MAX_ENV_SET: usize = 64;
pub const MAX_ENV_PASS: usize = 64;
pub const MAX_ENV_NAME_BYTES: usize = 256;
pub const MAX_ENV_VALUE_BYTES: usize = 4096;
/// `interactionTtlSec` default and range.
pub const DEFAULT_INTERACTION_TTL_SEC: u32 = 300;
pub const MIN_INTERACTION_TTL_SEC: u32 = 30;
pub const MAX_INTERACTION_TTL_SEC: u32 = 3600;
/// PTY size (AI-D11): default 100 columns × 40 rows, columns 40..=200, rows 10..=60.
pub const DEFAULT_PTY_COLS: u16 = 100;
pub const DEFAULT_PTY_ROWS: u16 = 40;
pub const MIN_PTY_COLS: u16 = 40;
pub const MAX_PTY_COLS: u16 = 200;
pub const MIN_PTY_ROWS: u16 = 10;
pub const MAX_PTY_ROWS: u16 = 60;

/// Base environment of a child on Windows (N3): after `env_clear()` only these names are copied
/// from the Bridge's own environment, then [`BASE_ENV_TERM`] and the profile's declared names.
pub const DEFAULT_ENV_WINDOWS: [&str; 16] = [
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "PATH",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
];
/// Base environment of a child on Linux and macOS (N3). `LC_ALL` only when the Bridge has it.
pub const DEFAULT_ENV_UNIX: [&str; 8] = [
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SHELL",
];
/// Set on every child. `COLORTERM` is never set by the Bridge.
pub const BASE_ENV_TERM: (&str, &str) = ("TERM", "xterm-256color");
/// Bridge-internal variables. Never passed to a child, never declarable in a profile
/// (compared without case).
pub const BRIDGE_ENV_PREFIX: &str = "AGETTALK_";

/// Canonical file names (case ignored, `.exe` and a version suffix removed) that are shells:
/// a profile running one is [`ExecClass::Shell`] (§3.4).
pub const SHELL_NAMES: [&str; 14] = [
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "nu",
    "wsl",
    "busybox",
];
/// Interpreters (AI-D3). Without an entry file they are a REPL, so [`ExecClass::Shell`].
pub const INTERPRETER_NAMES: [&str; 7] = ["python", "node", "deno", "bun", "ruby", "perl", "php"];
/// Privilege-raising tools. Registration is refused (`profile.forbidden_target`).
pub const ELEVATION_NAMES: [&str; 6] = ["sudo", "doas", "su", "runas", "pkexec", "gsudo"];

/// Windows device names, refused as a path component with or without an extension.
const WINDOWS_DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vm])* $v),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$v),+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$v => $s),+
                }
            }

            /// Exact inverse of `as_str` (PC CLI / admin protocol / storage).
            pub fn parse(s: &str) -> Result<Self, RoomError> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|x| x.as_str() == s)
                    .ok_or(RoomError::Invalid)
            }
        }
    };
}

str_enum! {
    /// `shell` is high risk (§3.4): what the user sends runs as a command.
    ExecClass {
        Cli => "cli",
        Shell => "shell",
    }
}

str_enum! {
    /// AI-D10. The only value: "작업 폴더 지정: 격리 아님, 사용자 계정 권한".
    ExecAccess {
        Workdir => "workdir",
    }
}

str_enum! {
    /// Output converter. `universal` is the only one in v1.
    Converter {
        Universal => "universal",
    }
}

str_enum! {
    /// Detected-prompt detectors (AI-D9).
    Detectors {
        Off => "off",
        Basic => "basic",
    }
}

str_enum! {
    /// When a started room counts as ready.
    Readiness {
        UserConfirm => "user_confirm",
        FirstOutput => "first_output",
    }
}

str_enum! {
    /// Why a profile needs the PC owner's approval again (§3.3). Found at start time by the
    /// identity check (S2); the PC shows old and new values.
    ReapprovalReason {
        /// The executable's SHA-256 differs from `fileSha256`.
        FileHashMismatch => "file_hash",
        /// The canonical path (link target) differs from `canonicalPath`.
        CanonicalPathChanged => "canonical_path",
        /// Unix: the executable gained a setuid or setgid bit.
        SetIdBit => "setid_bit",
        /// An entry file's SHA-256 differs.
        EntryFileHashMismatch => "entry_file_hash",
        /// The file identity (volume + file ID, or dev + inode) differs.
        FileIdChanged => "file_id",
    }
}

/// Identity of the executable file when it was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileId {
    /// Volume serial number and 128-bit file ID.
    Windows {
        volume_serial: u64,
        file_id: [u8; 16],
    },
    Unix {
        dev: u64,
        ino: u64,
    },
}

/// One interpreter entry file (AI-D3): absolute path and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFile {
    pub path: String,
    pub sha256: [u8; 32],
}

/// One non-secret `env.set` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

/// Approval behaviour of the room (AI-D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalPolicy {
    /// Allow-type answers to CLI prompts need an approve-v1 signature (`ai.approve`).
    pub sign_allow: bool,
    pub detectors: Detectors,
    pub interaction_ttl_sec: u32,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            sign_allow: true,
            detectors: Detectors::Basic,
            interaction_ttl_sec: DEFAULT_INTERACTION_TTL_SEC,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtySize {
    pub rows: u16,
    pub cols: u16,
}

impl Default for PtySize {
    fn default() -> Self {
        Self {
            rows: DEFAULT_PTY_ROWS,
            cols: DEFAULT_PTY_COLS,
        }
    }
}

/// Everything the PC owner registers for one AI CLI. No secret: `env_pass` holds names only;
/// their values are read from the Bridge's environment at start and never stored or hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProfileSpec {
    pub name: String,
    pub class: ExecClass,
    /// The path the owner entered.
    pub requested_path: String,
    /// The path after links are resolved. The one that is run.
    pub canonical_path: String,
    pub file_sha256: [u8; 32],
    pub file_size: u64,
    pub file_id: FileId,
    /// Interpreter profiles only.
    pub entry_files: Vec<EntryFile>,
    /// argv after the program, element by element. A user message never becomes an argument.
    pub args: Vec<String>,
    /// argv for "이어서 시작", approved together with the profile.
    pub resume_args: Option<Vec<String>>,
    /// Canonical absolute folders. The phone sends an index into this list, so the order is
    /// part of the profile.
    pub cwd_choices: Vec<String>,
    pub env_set: Vec<EnvVar>,
    pub env_pass: Vec<String>,
    pub access: ExecAccess,
    pub converter: Converter,
    pub approval: ApprovalPolicy,
    pub readiness: Readiness,
    pub pty_default: PtySize,
}

/// `approved` / `needs_reapproval{reasons}` / `disabled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecProfileState {
    Approved,
    /// Sorted, without duplicates, never empty.
    NeedsReapproval(Vec<ReapprovalReason>),
    /// Final in this API.
    Disabled,
}

impl ExecProfileState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecProfileState::Approved => "approved",
            ExecProfileState::NeedsReapproval(_) => "needs_reapproval",
            ExecProfileState::Disabled => "disabled",
        }
    }

    /// Rebuild a stored state. `reasons` must be empty unless `state` is `needs_reapproval`,
    /// and not empty when it is.
    pub fn parse(state: &str, reasons: &[ReapprovalReason]) -> Result<Self, RoomError> {
        let s = match state {
            "approved" => ExecProfileState::Approved,
            "disabled" => ExecProfileState::Disabled,
            "needs_reapproval" => ExecProfileState::NeedsReapproval(normalize_reasons(reasons)?),
            _ => return Err(RoomError::Invalid),
        };
        if !matches!(s, ExecProfileState::NeedsReapproval(_)) && !reasons.is_empty() {
            return Err(RoomError::Invalid);
        }
        Ok(s)
    }
}

fn normalize_reasons(reasons: &[ReapprovalReason]) -> Result<Vec<ReapprovalReason>, RoomError> {
    let set: BTreeSet<ReapprovalReason> = reasons.iter().copied().collect();
    if set.is_empty() {
        return Err(RoomError::Invalid);
    }
    Ok(set.into_iter().collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProfile {
    id: String,
    spec: ExecProfileSpec,
    digest: [u8; 32],
    state: ExecProfileState,
}

impl ExecProfile {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn spec(&self) -> &ExecProfileSpec {
        &self.spec
    }
    pub fn class(&self) -> ExecClass {
        self.spec.class
    }
    pub fn is_shell(&self) -> bool {
        self.spec.class == ExecClass::Shell
    }
    /// AI-D3 "부분 확인": an interpreter running entry files. Only the listed files are
    /// hashed; whatever they load is not.
    pub fn partial_check(&self) -> bool {
        !self.spec.entry_files.is_empty()
    }
    /// SHA-256 over the content fields (see [`exec_profile_digest`]).
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn state(&self) -> &ExecProfileState {
        &self.state
    }
}

// ---------------------------------------------------------------------------------------------
// Paths

/// Which kind of absolute path a string is. Decided from the string only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathForm {
    /// `X:\…` or `\\?\X:\…`, `\` as the only separator.
    Windows,
    /// `/…`.
    Unix,
}

/// The form and the components after the root (`X:\`, `\\?\X:\` or `/`).
fn split_path(p: &str) -> Result<(PathForm, Vec<&str>), RoomError> {
    if p.is_empty()
        || p.len() > MAX_EXEC_PATH_BYTES
        || p.contains('\0')
        || has_forbidden_display_char(p)
    {
        return Err(RoomError::Invalid);
    }
    if let Some(rest) = p.strip_prefix('/') {
        let parts: Vec<&str> = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split('/').collect()
        };
        if parts
            .iter()
            .any(|c| c.is_empty() || *c == "." || *c == "..")
        {
            return Err(RoomError::Invalid);
        }
        return Ok((PathForm::Unix, parts));
    }
    let local = p.strip_prefix(r"\\?\").unwrap_or(p);
    let b = local.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        // Relative, drive-relative (`C:x`), UNC / network and device paths are refused.
        return Err(RoomError::Invalid);
    }
    let rest = &local[3..];
    let parts: Vec<&str> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('\\').collect()
    };
    for c in &parts {
        let bad_char = c
            .chars()
            .any(|ch| matches!(ch, '/' | '<' | '>' | ':' | '"' | '|' | '?' | '*'));
        let stem = c.split('.').next().unwrap_or("").to_ascii_lowercase();
        if c.is_empty()
            || *c == "."
            || *c == ".."
            || bad_char
            || c.ends_with('.')
            || c.ends_with(' ')
            || WINDOWS_DEVICE_NAMES.contains(&stem.trim_end())
        {
            return Err(RoomError::Invalid);
        }
    }
    Ok((PathForm::Windows, parts))
}

/// Absolute path of a file: at least one component.
fn check_file_path(p: &str) -> Result<PathForm, RoomError> {
    let (form, parts) = split_path(p)?;
    if parts.is_empty() {
        return Err(RoomError::Invalid);
    }
    Ok(form)
}

/// The rule for `requestedPath` and `canonicalPath`: an absolute file path; a Windows path must
/// end in `.exe` (N2: `.cmd`, `.bat`, `.ps1`, `.vbs`, `.lnk`, any other extension and no
/// extension are refused with `profile.forbidden_target`). A string rule on any OS.
pub fn check_executable_path(p: &str) -> Result<PathForm, RoomError> {
    let form = check_file_path(p)?;
    if form == PathForm::Windows {
        let file = p.rsplit('\\').next().unwrap_or("");
        let ext = match file.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
            _ => return Err(RoomError::ProfileForbiddenTarget),
        };
        // Only `.exe`: this also refuses `.cmd`, `.bat`, `.ps1`, `.vbs`, `.lnk` and `.com`.
        if ext != "exe" {
            return Err(RoomError::ProfileForbiddenTarget);
        }
    }
    Ok(form)
}

/// An absolute folder path (a root is allowed).
pub fn check_dir_path(p: &str) -> Result<PathForm, RoomError> {
    Ok(split_path(p)?.0)
}

/// How paths are compared for duplicates: Windows paths without case and without the `\\?\`
/// prefix (they name the same file), Unix paths exactly.
fn path_key(p: &str, form: PathForm) -> String {
    match form {
        PathForm::Windows => p.strip_prefix(r"\\?\").unwrap_or(p).to_lowercase(),
        PathForm::Unix => p.to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// Shell classification (§3.4)

/// What a file name says about the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    Shell,
    Interpreter,
    Elevation,
    Other,
}

/// The name used by the tables: last component, lower case, `.exe` removed, then a version
/// suffix removed (`python3.12` → `python`, `ksh93` → `ksh`, `zsh-5.9` → `zsh`).
pub fn table_name(path: &str) -> String {
    let file = path.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase();
    let file = file.strip_suffix(".exe").unwrap_or(&file);
    let base = file.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let base = if base.len() < file.len() {
        base.strip_suffix('-').unwrap_or(base)
    } else {
        base
    };
    base.to_owned()
}

/// Table lookup of [`table_name`].
pub fn name_kind(path: &str) -> NameKind {
    let name = table_name(path);
    let n = name.as_str();
    if ELEVATION_NAMES.contains(&n) {
        NameKind::Elevation
    } else if SHELL_NAMES.contains(&n) {
        NameKind::Shell
    } else if INTERPRETER_NAMES.contains(&n) {
        NameKind::Interpreter
    } else {
        NameKind::Other
    }
}

/// The lowest class a spec may be registered as. Both the requested and the canonical name are
/// looked at (a link named `node` to a renamed shell is still a shell). Elevation tools are
/// refused (`profile.forbidden_target`). An interpreter is a shell (REPL) unless it has entry
/// files and its argv (and resume argv, if any) names at least one of them as a whole element.
/// Entry files on anything but an interpreter are refused.
pub fn classify(spec: &ExecProfileSpec) -> Result<ExecClass, RoomError> {
    let kinds = [
        name_kind(&spec.requested_path),
        name_kind(&spec.canonical_path),
    ];
    if kinds.contains(&NameKind::Elevation) {
        return Err(RoomError::ProfileForbiddenTarget);
    }
    let interpreter = kinds.contains(&NameKind::Interpreter);
    if !spec.entry_files.is_empty() && !interpreter {
        return Err(RoomError::Invalid);
    }
    if kinds.contains(&NameKind::Shell) {
        return Ok(ExecClass::Shell);
    }
    if interpreter {
        let names_entry = |argv: &[String]| spec.entry_files.iter().any(|e| argv.contains(&e.path));
        let runs_entry =
            names_entry(&spec.args) && spec.resume_args.as_deref().is_none_or(names_entry);
        if !runs_entry {
            return Ok(ExecClass::Shell);
        }
    }
    Ok(ExecClass::Cli)
}

// ---------------------------------------------------------------------------------------------
// Validation

fn check_argv(argv: &[String]) -> Result<(), RoomError> {
    if argv.len() > MAX_ARGS
        || argv
            .iter()
            .any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0'))
    {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// `[A-Za-z_][A-Za-z0-9_]*`, at most [`MAX_ENV_NAME_BYTES`], not [`BRIDGE_ENV_PREFIX`].
pub fn check_env_name(name: &str) -> Result<(), RoomError> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_ENV_NAME_BYTES
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && !name.to_ascii_uppercase().starts_with(BRIDGE_ENV_PREFIX);
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

fn validate_exec_profile(spec: &ExecProfileSpec) -> Result<(), RoomError> {
    check_room_name(&spec.name)?;
    let form = check_executable_path(&spec.canonical_path)?;
    if check_executable_path(&spec.requested_path)? != form {
        return Err(RoomError::Invalid);
    }
    match (form, spec.file_id) {
        (PathForm::Windows, FileId::Windows { .. }) | (PathForm::Unix, FileId::Unix { .. }) => {}
        _ => return Err(RoomError::Invalid),
    }
    if spec.file_size == 0 {
        return Err(RoomError::Invalid);
    }
    if spec.entry_files.len() > MAX_ENTRY_FILES {
        return Err(RoomError::Invalid);
    }
    let mut seen = BTreeSet::new();
    for e in &spec.entry_files {
        if check_file_path(&e.path)? != form || !seen.insert(path_key(&e.path, form)) {
            return Err(RoomError::Invalid);
        }
    }
    check_argv(&spec.args)?;
    if let Some(r) = &spec.resume_args {
        check_argv(r)?;
    }
    if !(MIN_CWD_CHOICES..=MAX_CWD_CHOICES).contains(&spec.cwd_choices.len()) {
        return Err(RoomError::Invalid);
    }
    let mut seen = BTreeSet::new();
    for c in &spec.cwd_choices {
        if check_dir_path(c)? != form || !seen.insert(path_key(c, form)) {
            return Err(RoomError::Invalid);
        }
    }
    if spec.env_set.len() > MAX_ENV_SET || spec.env_pass.len() > MAX_ENV_PASS {
        return Err(RoomError::Invalid);
    }
    // One name once across `set` and `pass`, without case (Windows names ignore case).
    let mut names = BTreeSet::new();
    for v in &spec.env_set {
        check_env_name(&v.name)?;
        if v.value.len() > MAX_ENV_VALUE_BYTES
            || v.value.contains('\0')
            || !names.insert(v.name.to_ascii_uppercase())
        {
            return Err(RoomError::Invalid);
        }
    }
    for n in &spec.env_pass {
        check_env_name(n)?;
        if !names.insert(n.to_ascii_uppercase()) {
            return Err(RoomError::Invalid);
        }
    }
    let ttl = spec.approval.interaction_ttl_sec;
    if !(MIN_INTERACTION_TTL_SEC..=MAX_INTERACTION_TTL_SEC).contains(&ttl) {
        return Err(RoomError::Invalid);
    }
    let pty = spec.pty_default;
    if !(MIN_PTY_ROWS..=MAX_PTY_ROWS).contains(&pty.rows)
        || !(MIN_PTY_COLS..=MAX_PTY_COLS).contains(&pty.cols)
    {
        return Err(RoomError::Invalid);
    }
    // A shell (or REPL) can only be registered as `shell`; anything may be marked `shell`.
    if classify(spec)? == ExecClass::Shell && spec.class != ExecClass::Shell {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// The rules that [`ExecProfileRegistry`] applies when it registers or updates a spec, without
/// registering anything. The PC admin GUI checks a form with it; the daemon checks again.
pub fn validate_exec_spec(spec: &ExecProfileSpec) -> Result<(), RoomError> {
    validate_exec_profile(spec)
}

// ---------------------------------------------------------------------------------------------
// Digest (§3.2)

fn push_count(out: &mut Vec<u8>, n: usize) -> Result<(), RoomError> {
    let n = u32::try_from(n).map_err(|_| RoomError::Invalid)?;
    push_lp(out, &n.to_be_bytes())
}

fn push_list<'a>(
    out: &mut Vec<u8>,
    items: impl ExactSizeIterator<Item = &'a str>,
) -> Result<(), RoomError> {
    push_count(out, items.len())?;
    for s in items {
        push_lp(out, s.as_bytes())?;
    }
    Ok(())
}

/// `SHA-256(LP("agettalk-exec-profile-v1") ‖ LP(profileId) ‖ LP(class) ‖ LP(canonicalPath) ‖
/// LP(fileSha256, 32 raw bytes) ‖ LP(u32be(entry count)) ‖ (LP(path) ‖ LP(sha256))… sorted by
/// path bytes ‖ LP(u32be(arg count)) ‖ LP(arg)… ‖ resumeArgs: LP(0x00), or LP(0x01) ‖
/// LP(u32be(count)) ‖ LP(arg)… ‖ LP(u32be(cwd count)) ‖ LP(cwd)… in registered order (the
/// phone sends an index) ‖ LP(u32be(set count)) ‖ (LP(name) ‖ LP(value))… sorted by name bytes ‖
/// LP(u32be(pass count)) ‖ LP(name)… sorted ‖ LP(access) ‖ LP(converter) ‖ LP(signAllow? 1 : 0) ‖
/// LP(detectors) ‖ LP(u32be(interactionTtlSec)) ‖ LP(readiness))`.
///
/// `LP` is PROTOCOL §2.1 (u32 big-endian length, then the bytes), as in
/// [`crate::profile::profile_digest_with`]. Not bound: `name`, `requestedPath`, `fileSize`,
/// `fileId`, `ptyDefault` and the state (display, or checked against the open file at start by
/// S2). Only the Bridge computes it; the phone signs it as opaque bytes.
pub fn exec_profile_digest(id: &str, spec: &ExecProfileSpec) -> Result<[u8; 32], RoomError> {
    let mut out = Vec::with_capacity(512);
    push_lp(&mut out, EXEC_PROFILE_DIGEST_DOMAIN)?;
    push_lp(&mut out, id.as_bytes())?;
    push_lp(&mut out, spec.class.as_str().as_bytes())?;
    push_lp(&mut out, spec.canonical_path.as_bytes())?;
    push_lp(&mut out, &spec.file_sha256)?;
    let entries: BTreeMap<&str, &[u8; 32]> = spec
        .entry_files
        .iter()
        .map(|e| (e.path.as_str(), &e.sha256))
        .collect();
    if entries.len() != spec.entry_files.len() {
        return Err(RoomError::Invalid);
    }
    push_count(&mut out, entries.len())?;
    for (path, hash) in entries {
        push_lp(&mut out, path.as_bytes())?;
        push_lp(&mut out, hash)?;
    }
    push_list(&mut out, spec.args.iter().map(String::as_str))?;
    match &spec.resume_args {
        None => push_lp(&mut out, &[0])?,
        Some(r) => {
            push_lp(&mut out, &[1])?;
            push_list(&mut out, r.iter().map(String::as_str))?;
        }
    }
    push_list(&mut out, spec.cwd_choices.iter().map(String::as_str))?;
    let set: BTreeMap<&str, &str> = spec
        .env_set
        .iter()
        .map(|v| (v.name.as_str(), v.value.as_str()))
        .collect();
    if set.len() != spec.env_set.len() {
        return Err(RoomError::Invalid);
    }
    push_count(&mut out, set.len())?;
    for (name, value) in set {
        push_lp(&mut out, name.as_bytes())?;
        push_lp(&mut out, value.as_bytes())?;
    }
    let pass: BTreeSet<&str> = spec.env_pass.iter().map(String::as_str).collect();
    if pass.len() != spec.env_pass.len() {
        return Err(RoomError::Invalid);
    }
    push_list(&mut out, pass.into_iter())?;
    push_lp(&mut out, spec.access.as_str().as_bytes())?;
    push_lp(&mut out, spec.converter.as_str().as_bytes())?;
    push_lp(&mut out, &[u8::from(spec.approval.sign_allow)])?;
    push_lp(&mut out, spec.approval.detectors.as_str().as_bytes())?;
    push_lp(&mut out, &spec.approval.interaction_ttl_sec.to_be_bytes())?;
    push_lp(&mut out, spec.readiness.as_str().as_bytes())?;
    Ok(sha256(&out))
}

// ---------------------------------------------------------------------------------------------
// Change rule (§3.3)

/// One way an update does not only narrow the profile (see [`exec_loosenings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecLoosening {
    NameChanged,
    ClassChanged,
    /// Another requested or canonical path.
    PathChanged,
    /// Another hash, size or file identity of the executable.
    FileChanged,
    /// An entry file added, removed or with another hash.
    EntryFilesChanged,
    ArgsChanged,
    /// Resume argv added, removed or changed.
    ResumeArgsChanged,
    /// A folder that was not a choice before.
    CwdAdded,
    /// The remaining folders are in another order (an index now names another folder).
    CwdReordered,
    /// An `env.set` entry added, removed or with another value.
    EnvSetChanged,
    /// An `env.pass` name that was not passed before.
    EnvPassAdded,
    AccessChanged,
    ConverterChanged,
    /// Allow answers no longer need a signature.
    SignAllowOff,
    /// Detectors switched on.
    DetectorsOn,
    InteractionTtlChanged,
    ReadinessChanged,
    PtyDefaultChanged,
}

/// **The one rule** of what an update loosens, shared by the daemon and the PC tools (which
/// show each item and ask for a typed word). Empty exactly when the update only narrows:
/// everything as before, except that folders are removed (the rest keep their order), `env.pass`
/// names are removed, `signAllow` goes on, or detectors go off. Anything else that differs is
/// listed, even a change that looks harmless. Disabling is not an update
/// ([`ExecProfileRegistry::disable`]).
pub fn exec_loosenings(old: &ExecProfileSpec, new: &ExecProfileSpec) -> Vec<ExecLoosening> {
    use ExecLoosening as L;
    let mut out = Vec::new();
    if old.name != new.name {
        out.push(L::NameChanged);
    }
    if old.class != new.class {
        out.push(L::ClassChanged);
    }
    if old.requested_path != new.requested_path || old.canonical_path != new.canonical_path {
        out.push(L::PathChanged);
    }
    if old.file_sha256 != new.file_sha256
        || old.file_size != new.file_size
        || old.file_id != new.file_id
    {
        out.push(L::FileChanged);
    }
    let entries = |s: &ExecProfileSpec| {
        s.entry_files
            .iter()
            .map(|e| (e.path.clone(), e.sha256))
            .collect::<BTreeMap<_, _>>()
    };
    if entries(old) != entries(new) || old.entry_files.len() != new.entry_files.len() {
        out.push(L::EntryFilesChanged);
    }
    if old.args != new.args {
        out.push(L::ArgsChanged);
    }
    if old.resume_args != new.resume_args {
        out.push(L::ResumeArgsChanged);
    }
    if new.cwd_choices.iter().any(|c| !old.cwd_choices.contains(c)) {
        out.push(L::CwdAdded);
    } else {
        // Every new folder was a choice: their old positions must still increase.
        let positions: Vec<usize> = new
            .cwd_choices
            .iter()
            .filter_map(|c| old.cwd_choices.iter().position(|o| o == c))
            .collect();
        if positions.windows(2).any(|w| w[0] >= w[1]) {
            out.push(L::CwdReordered);
        }
    }
    let set = |s: &ExecProfileSpec| {
        s.env_set
            .iter()
            .map(|v| (v.name.clone(), v.value.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    if set(old) != set(new) || old.env_set.len() != new.env_set.len() {
        out.push(L::EnvSetChanged);
    }
    if new.env_pass.iter().any(|n| !old.env_pass.contains(n)) {
        out.push(L::EnvPassAdded);
    }
    if old.access != new.access {
        out.push(L::AccessChanged);
    }
    if old.converter != new.converter {
        out.push(L::ConverterChanged);
    }
    if old.approval.sign_allow && !new.approval.sign_allow {
        out.push(L::SignAllowOff);
    }
    if old.approval.detectors == Detectors::Off && new.approval.detectors != Detectors::Off {
        out.push(L::DetectorsOn);
    }
    if old.approval.interaction_ttl_sec != new.approval.interaction_ttl_sec {
        out.push(L::InteractionTtlChanged);
    }
    if old.readiness != new.readiness {
        out.push(L::ReadinessChanged);
    }
    if old.pty_default != new.pty_default {
        out.push(L::PtyDefaultChanged);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Registry

/// Registered execution profiles of one Bridge. PC-side mutation only (see module docs).
///
/// Profile IDs share one space with connection profiles ([`crate::profile::ProfileRegistry`]):
/// `create` and `restore` take an `id_in_use` check that the caller answers from the other
/// registry. `Clone` lets the daemon check a change on a copy and swap it in once it is on disk.
#[derive(Debug, Default, Clone)]
pub struct ExecProfileRegistry {
    profiles: BTreeMap<String, ExecProfile>,
}

impl ExecProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn build(
        id: &str,
        spec: ExecProfileSpec,
        state: ExecProfileState,
    ) -> Result<ExecProfile, RoomError> {
        check_id(id).map_err(|_| RoomError::Invalid)?;
        validate_exec_profile(&spec)?;
        let digest = exec_profile_digest(id, &spec)?;
        Ok(ExecProfile {
            id: id.to_owned(),
            spec,
            digest,
            state,
        })
    }

    /// PC only. Register a new, approved profile; returns its new stable `profileId`.
    /// `id_in_use` must answer whether a connection profile already has an id.
    pub fn create(
        &mut self,
        spec: ExecProfileSpec,
        id_in_use: impl Fn(&str) -> bool,
    ) -> Result<String, RoomError> {
        if self.profiles.len() >= MAX_EXEC_PROFILES {
            return Err(RoomError::RateLimited);
        }
        validate_exec_profile(&spec)?;
        // 128 random bits: a clash is not expected, but never reuse an id.
        for _ in 0..4 {
            let id = random::id("exec-")?;
            if self.profiles.contains_key(&id) || id_in_use(&id) {
                continue;
            }
            let p = Self::build(&id, spec, ExecProfileState::Approved)?;
            self.profiles.insert(id.clone(), p);
            return Ok(id);
        }
        Err(RoomError::Internal)
    }

    /// PC only. Load a stored profile (daemon start). Refuses an id already present here or
    /// (by `id_in_use`) among connection profiles.
    pub fn restore(
        &mut self,
        id: &str,
        spec: ExecProfileSpec,
        state: ExecProfileState,
        id_in_use: impl Fn(&str) -> bool,
    ) -> Result<(), RoomError> {
        if self.profiles.contains_key(id) || id_in_use(id) {
            return Err(RoomError::Invalid);
        }
        if self.profiles.len() >= MAX_EXEC_PROFILES {
            return Err(RoomError::RateLimited);
        }
        // Stored reasons must already be sorted, unique and not empty.
        let reasons_ok = match &state {
            ExecProfileState::NeedsReapproval(r) => *r == normalize_reasons(r)?,
            _ => true,
        };
        if !reasons_ok {
            return Err(RoomError::Invalid);
        }
        let p = Self::build(id, spec, state)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    fn not_disabled(&self, id: &str) -> Result<&ExecProfile, RoomError> {
        self.profiles
            .get(id)
            .filter(|p| p.state != ExecProfileState::Disabled)
            .ok_or(RoomError::ProfileNotFound)
    }

    /// PC only. Replace the content of a profile that is not disabled. The state is kept: a
    /// profile that needs reapproval still does (only [`ExecProfileRegistry::reapprove`] clears
    /// it). Whether the owner confirmed the items of [`exec_loosenings`] is the caller's check.
    /// The digest changes, so outstanding challenges become stale.
    pub fn update(&mut self, id: &str, spec: ExecProfileSpec) -> Result<(), RoomError> {
        let state = self.not_disabled(id)?.state.clone();
        let p = Self::build(id, spec, state)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. The owner approved this spec (typically with newly measured identity values,
    /// after seeing old and new): replace the content and set `approved`.
    pub fn reapprove(&mut self, id: &str, spec: ExecProfileSpec) -> Result<(), RoomError> {
        self.not_disabled(id)?;
        let p = Self::build(id, spec, ExecProfileState::Approved)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// The identity check found a difference (§3.3): the profile needs the PC again. Reasons
    /// add up until [`ExecProfileRegistry::reapprove`]. A disabled profile stays disabled
    /// (`profile.not_found`).
    pub fn mark_needs_reapproval(
        &mut self,
        id: &str,
        reasons: &[ReapprovalReason],
    ) -> Result<(), RoomError> {
        self.not_disabled(id)?;
        let p = self
            .profiles
            .get_mut(id)
            .ok_or(RoomError::ProfileNotFound)?;
        let mut all = reasons.to_vec();
        if let ExecProfileState::NeedsReapproval(old) = &p.state {
            all.extend_from_slice(old);
        } else if reasons.is_empty() {
            return Err(RoomError::Invalid);
        }
        p.state = ExecProfileState::NeedsReapproval(normalize_reasons(&all)?);
        Ok(())
    }

    /// PC only. Disabling is final in this API (register a new profile instead).
    pub fn disable(&mut self, id: &str) -> Result<(), RoomError> {
        let p = self
            .profiles
            .get_mut(id)
            .ok_or(RoomError::ProfileNotFound)?;
        p.state = ExecProfileState::Disabled;
        Ok(())
    }

    /// Any profile, in any state (PC listing).
    pub fn get(&self, id: &str) -> Option<&ExecProfile> {
        self.profiles.get(id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.profiles.contains_key(id)
    }

    /// A profile that may start a process: `approved`. `needs_reapproval` is
    /// `profile.reapproval_required`; missing or disabled is `profile.not_found`.
    pub fn startable(&self, id: &str) -> Result<&ExecProfile, RoomError> {
        let p = self.profiles.get(id).ok_or(RoomError::ProfileNotFound)?;
        match p.state {
            ExecProfileState::Approved => Ok(p),
            ExecProfileState::NeedsReapproval(_) => Err(RoomError::ProfileReapprovalRequired),
            ExecProfileState::Disabled => Err(RoomError::ProfileNotFound),
        }
    }

    /// Digest of an approved profile; `None` when missing, disabled or needing reapproval, so
    /// every challenge bound to it is stale.
    pub fn current_digest(&self, id: &str) -> Option<[u8; 32]> {
        self.startable(id).ok().map(ExecProfile::digest)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ExecProfile> {
        self.profiles.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];

    fn win_spec() -> ExecProfileSpec {
        ExecProfileSpec {
            name: "Claude".into(),
            class: ExecClass::Cli,
            requested_path: r"C:\Users\me\.local\bin\claude.exe".into(),
            canonical_path: r"C:\Users\me\.local\bin\claude.exe".into(),
            file_sha256: H1,
            file_size: 1234,
            file_id: FileId::Windows {
                volume_serial: 7,
                file_id: [3; 16],
            },
            entry_files: Vec::new(),
            args: vec!["--verbose".into()],
            resume_args: Some(vec!["--continue".into()]),
            cwd_choices: vec![
                r"D:\work\a".into(),
                r"D:\work\b".into(),
                r"D:\work\c".into(),
            ],
            env_set: vec![EnvVar {
                name: "NO_COLOR".into(),
                value: "1".into(),
            }],
            env_pass: vec!["ANTHROPIC_API_KEY".into(), "HTTPS_PROXY".into()],
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy {
                sign_allow: true,
                detectors: Detectors::Basic,
                interaction_ttl_sec: 300,
            },
            readiness: Readiness::UserConfirm,
            pty_default: PtySize::default(),
        }
    }

    fn unix_node_spec() -> ExecProfileSpec {
        ExecProfileSpec {
            name: "Codex".into(),
            class: ExecClass::Cli,
            requested_path: "/usr/local/bin/node".into(),
            canonical_path: "/usr/local/bin/node".into(),
            file_sha256: H1,
            file_size: 99,
            file_id: FileId::Unix { dev: 1, ino: 2 },
            entry_files: vec![EntryFile {
                path: "/opt/codex/cli.js".into(),
                sha256: H2,
            }],
            args: vec!["/opt/codex/cli.js".into()],
            resume_args: None,
            cwd_choices: vec!["/home/me/src".into()],
            env_set: Vec::new(),
            env_pass: Vec::new(),
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy::default(),
            readiness: Readiness::FirstOutput,
            pty_default: PtySize::default(),
        }
    }

    fn with(base: &ExecProfileSpec, f: impl Fn(&mut ExecProfileSpec)) -> ExecProfileSpec {
        let mut s = base.clone();
        f(&mut s);
        s
    }

    fn none_in_use(_: &str) -> bool {
        false
    }

    #[test]
    fn valid_specs_register() {
        validate_exec_spec(&win_spec()).unwrap();
        validate_exec_spec(&unix_node_spec()).unwrap();
        let mut reg = ExecProfileRegistry::new();
        let id = reg.create(win_spec(), none_in_use).unwrap();
        assert!(id.starts_with("exec-"));
        let p = reg.startable(&id).unwrap();
        assert_eq!(p.state(), &ExecProfileState::Approved);
        assert_eq!(p.digest(), exec_profile_digest(&id, &win_spec()).unwrap());
        assert!(!p.partial_check());
        let node = reg.create(unix_node_spec(), none_in_use).unwrap();
        assert!(reg.get(&node).unwrap().partial_check());
    }

    #[test]
    fn executable_path_rules() {
        let ok = [
            (r"C:\a\claude.exe", PathForm::Windows),
            (r"c:\a\CLAUDE.EXE", PathForm::Windows),
            (r"\\?\C:\a\claude.exe", PathForm::Windows),
            (r"C:\Program Files\x.y\tool.v2.exe", PathForm::Windows),
            ("/usr/bin/claude", PathForm::Unix),
            ("/usr/bin/claude.cmd", PathForm::Unix),
            ("/opt/x/tool.exe", PathForm::Unix),
        ];
        for (p, form) in ok {
            assert_eq!(check_executable_path(p), Ok(form), "{p}");
        }
        let forbidden = [
            r"C:\a\claude.cmd",
            r"C:\a\claude.CMD",
            r"C:\a\claude.bat",
            r"C:\a\claude.ps1",
            r"C:\a\claude.vbs",
            r"C:\a\claude.lnk",
            r"C:\a\claude",
            r"C:\a\claude.exe.cmd",
            r"C:\a\claude.com",
            r"C:\a\.exe",
            r"C:\a.exe\claude",
        ];
        for p in forbidden {
            assert_eq!(
                check_executable_path(p),
                Err(RoomError::ProfileForbiddenTarget),
                "{p}"
            );
        }
        let long = format!("/{}", "a".repeat(MAX_EXEC_PATH_BYTES));
        let invalid = [
            "",
            "claude.exe",
            r"bin\claude.exe",
            "./claude",
            "~/claude",
            r"C:claude.exe",
            r"C:/a/claude.exe",
            r"C:\a/b\claude.exe",
            r"\\server\share\claude.exe",
            r"\\?\UNC\server\share\claude.exe",
            r"\\.\C:\claude.exe",
            r"C:\a\..\claude.exe",
            r"C:\a\.\claude.exe",
            r"C:\a\\claude.exe",
            r"C:\a\claude.exe:stream",
            r"C:\a\claude.exe.",
            r"C:\a\claude.exe ",
            r"C:\a\nul\claude.exe",
            r"C:\a\CON.txt\claude.exe",
            r"C:\a\clau*de.exe",
            r"C:\a\claude.exe\",
            r"C:\",
            "/",
            "/usr//bin/x",
            "/usr/bin/../x",
            "/usr/bin/./x",
            "/usr/bin/x/",
            "/usr/bin/a\0b",
            "/usr/bin/a\u{202E}b",
            "/usr/bin/a\nb",
            long.as_str(),
        ];
        for p in invalid {
            assert_eq!(check_executable_path(p), Err(RoomError::Invalid), "{p:?}");
        }
        assert_eq!(check_dir_path(r"C:\"), Ok(PathForm::Windows));
        assert_eq!(check_dir_path("/"), Ok(PathForm::Unix));
        assert_eq!(check_dir_path(r"D:\work"), Ok(PathForm::Windows));
        assert_eq!(check_dir_path("work"), Err(RoomError::Invalid));
    }

    #[test]
    fn shell_name_table() {
        let table = [
            ("/bin/bash", NameKind::Shell),
            ("/bin/sh", NameKind::Shell),
            ("/bin/dash", NameKind::Shell),
            ("/bin/zsh", NameKind::Shell),
            ("/bin/zsh-5.9", NameKind::Shell),
            ("/usr/bin/fish", NameKind::Shell),
            ("/bin/ksh93", NameKind::Shell),
            ("/bin/csh", NameKind::Shell),
            ("/bin/tcsh", NameKind::Shell),
            ("/usr/bin/nu", NameKind::Shell),
            ("/bin/busybox", NameKind::Shell),
            (r"C:\Windows\System32\cmd.exe", NameKind::Shell),
            (r"C:\Windows\System32\CMD.EXE", NameKind::Shell),
            (r"C:\x\powershell.exe", NameKind::Shell),
            (r"C:\x\pwsh.exe", NameKind::Shell),
            (r"C:\x\wsl.exe", NameKind::Shell),
            (r"C:\Git\bin\bash.exe", NameKind::Shell),
            ("/usr/bin/python", NameKind::Interpreter),
            ("/usr/bin/python3", NameKind::Interpreter),
            ("/usr/bin/python3.12", NameKind::Interpreter),
            (r"C:\Py\python.exe", NameKind::Interpreter),
            ("/usr/bin/node", NameKind::Interpreter),
            (r"C:\n\node.exe", NameKind::Interpreter),
            ("/usr/bin/deno", NameKind::Interpreter),
            ("/usr/bin/bun", NameKind::Interpreter),
            ("/usr/bin/ruby", NameKind::Interpreter),
            ("/usr/bin/perl5.36", NameKind::Interpreter),
            ("/usr/bin/php8.2", NameKind::Interpreter),
            ("/usr/bin/sudo", NameKind::Elevation),
            ("/usr/bin/doas", NameKind::Elevation),
            ("/bin/su", NameKind::Elevation),
            (r"C:\Windows\System32\runas.exe", NameKind::Elevation),
            ("/usr/bin/pkexec", NameKind::Elevation),
            (r"C:\x\gsudo.exe", NameKind::Elevation),
            ("/usr/bin/claude", NameKind::Other),
            (r"C:\x\codex.exe", NameKind::Other),
            ("/usr/bin/bashful", NameKind::Other),
            ("/usr/bin/shx", NameKind::Other),
            ("/usr/bin/nodejs-helper", NameKind::Other),
            ("/usr/bin/7z", NameKind::Other),
        ];
        for (p, kind) in table {
            assert_eq!(name_kind(p), kind, "{p}");
        }
    }

    #[test]
    fn classification_and_class_rules() {
        let mut reg = ExecProfileRegistry::new();
        // A shell must be registered as `shell`.
        let bash = with(&unix_node_spec(), |s| {
            s.requested_path = "/bin/bash".into();
            s.canonical_path = "/usr/bin/bash".into();
            s.entry_files.clear();
            s.args.clear();
        });
        assert_eq!(classify(&bash), Ok(ExecClass::Shell));
        assert_eq!(
            reg.create(bash.clone(), none_in_use),
            Err(RoomError::Invalid)
        );
        let bash = with(&bash, |s| s.class = ExecClass::Shell);
        let id = reg.create(bash, none_in_use).unwrap();
        assert!(reg.get(&id).unwrap().is_shell());
        // A link with a harmless name to a shell, and a shell name linking elsewhere.
        let link = with(&win_spec(), |s| {
            s.canonical_path = r"C:\Windows\System32\cmd.exe".into();
        });
        assert_eq!(classify(&link), Ok(ExecClass::Shell));
        let link = with(&win_spec(), |s| s.requested_path = r"C:\x\pwsh.exe".into());
        assert_eq!(classify(&link), Ok(ExecClass::Shell));
        // Interpreter: REPL without entry files, or when argv does not name one.
        let repl = with(&unix_node_spec(), |s| s.entry_files.clear());
        assert_eq!(classify(&repl), Ok(ExecClass::Shell));
        let unnamed = with(&unix_node_spec(), |s| s.args = vec!["-i".into()]);
        assert_eq!(classify(&unnamed), Ok(ExecClass::Shell));
        let resume_repl = with(&unix_node_spec(), |s| s.resume_args = Some(Vec::new()));
        assert_eq!(classify(&resume_repl), Ok(ExecClass::Shell));
        let resume_ok = with(&unix_node_spec(), |s| {
            s.resume_args = Some(vec!["/opt/codex/cli.js".into(), "resume".into()]);
        });
        assert_eq!(classify(&resume_ok), Ok(ExecClass::Cli));
        assert_eq!(classify(&unix_node_spec()), Ok(ExecClass::Cli));
        // Entry files are for interpreters only.
        let bad = with(&win_spec(), |s| {
            s.entry_files = vec![EntryFile {
                path: r"C:\x\a.js".into(),
                sha256: H2,
            }];
        });
        assert_eq!(classify(&bad), Err(RoomError::Invalid));
        // Anything may be marked `shell`.
        let marked = with(&win_spec(), |s| s.class = ExecClass::Shell);
        validate_exec_spec(&marked).unwrap();
        // Elevation tools are refused by either name.
        for (req, canon) in [
            ("/usr/bin/sudo", "/usr/bin/sudo"),
            ("/usr/local/bin/claude", "/usr/bin/doas"),
            ("/usr/local/bin/su", "/usr/bin/claude"),
        ] {
            let s = with(&unix_node_spec(), |s| {
                s.requested_path = req.into();
                s.canonical_path = canon.into();
                s.entry_files.clear();
                s.class = ExecClass::Shell;
            });
            assert_eq!(
                reg.create(s, none_in_use),
                Err(RoomError::ProfileForbiddenTarget),
                "{req} {canon}"
            );
        }
        let runas = with(&win_spec(), |s| {
            s.canonical_path = r"C:\Windows\System32\runas.exe".into();
        });
        assert_eq!(
            validate_exec_spec(&runas),
            Err(RoomError::ProfileForbiddenTarget)
        );
    }

    #[test]
    fn refusal_rules() {
        let w = win_spec();
        let n = unix_node_spec();
        let s = |s: &str| s.to_owned();
        let many = |count: usize, v: &str| vec![v.to_owned(); count];
        let cases: Vec<(&str, ExecProfileSpec, RoomError)> = vec![
            (
                "blank name",
                with(&w, |x| x.name = s(" ")),
                RoomError::Invalid,
            ),
            (
                "emoji name",
                with(&w, |x| x.name = s("a\u{1F600}")),
                RoomError::Invalid,
            ),
            (
                "cmd shim",
                with(&w, |x| x.canonical_path = s(r"C:\npm\claude.cmd")),
                RoomError::ProfileForbiddenTarget,
            ),
            (
                "no extension requested",
                with(&w, |x| x.requested_path = s(r"C:\npm\claude")),
                RoomError::ProfileForbiddenTarget,
            ),
            (
                "mixed forms",
                with(&w, |x| x.requested_path = s("/usr/bin/claude")),
                RoomError::Invalid,
            ),
            (
                "unix file id on windows",
                with(&w, |x| x.file_id = FileId::Unix { dev: 1, ino: 1 }),
                RoomError::Invalid,
            ),
            (
                "empty file",
                with(&w, |x| x.file_size = 0),
                RoomError::Invalid,
            ),
            (
                "65 args",
                with(&w, |x| x.args = many(65, "a")),
                RoomError::Invalid,
            ),
            (
                "long arg",
                with(&w, |x| x.args = vec!["a".repeat(MAX_ARG_BYTES + 1)]),
                RoomError::Invalid,
            ),
            (
                "NUL arg",
                with(&w, |x| x.args = vec![s("a\0b")]),
                RoomError::Invalid,
            ),
            (
                "NUL resume arg",
                with(&w, |x| x.resume_args = Some(vec![s("\0")])),
                RoomError::Invalid,
            ),
            (
                "65 resume args",
                with(&w, |x| x.resume_args = Some(many(65, "a"))),
                RoomError::Invalid,
            ),
            (
                "no cwd",
                with(&w, |x| x.cwd_choices.clear()),
                RoomError::Invalid,
            ),
            (
                "17 cwd",
                with(&w, |x| {
                    x.cwd_choices = (0..17).map(|i| format!(r"D:\w\{i}")).collect();
                }),
                RoomError::Invalid,
            ),
            (
                "relative cwd",
                with(&w, |x| x.cwd_choices = vec![s("work")]),
                RoomError::Invalid,
            ),
            (
                "unix cwd on windows",
                with(&w, |x| x.cwd_choices = vec![s("/home")]),
                RoomError::Invalid,
            ),
            (
                "duplicate cwd ignoring case",
                with(&w, |x| x.cwd_choices = vec![s(r"D:\Work"), s(r"d:\work")]),
                RoomError::Invalid,
            ),
            (
                "duplicate cwd verbatim prefix",
                with(&w, |x| x.cwd_choices = vec![s(r"D:\w"), s(r"\\?\D:\w")]),
                RoomError::Invalid,
            ),
            (
                "9 entry files",
                with(&n, |x| {
                    x.entry_files = (0..9)
                        .map(|i| EntryFile {
                            path: format!("/opt/{i}.js"),
                            sha256: H2,
                        })
                        .collect();
                    x.args = vec![s("/opt/0.js")];
                }),
                RoomError::Invalid,
            ),
            (
                "relative entry file",
                with(&n, |x| x.entry_files[0].path = s("cli.js")),
                RoomError::Invalid,
            ),
            (
                "duplicate entry file",
                with(&n, |x| {
                    let e = x.entry_files[0].clone();
                    x.entry_files.push(e);
                }),
                RoomError::Invalid,
            ),
            (
                "REPL as cli",
                with(&n, |x| x.entry_files.clear()),
                RoomError::Invalid,
            ),
            (
                "env name digit first",
                with(&w, |x| x.env_set[0].name = s("1A")),
                RoomError::Invalid,
            ),
            (
                "env name dash",
                with(&w, |x| x.env_pass = vec![s("A-B")]),
                RoomError::Invalid,
            ),
            (
                "env name empty",
                with(&w, |x| x.env_pass = vec![s("")]),
                RoomError::Invalid,
            ),
            (
                "env name equals",
                with(&w, |x| x.env_set[0].name = s("A=B")),
                RoomError::Invalid,
            ),
            (
                "bridge variable",
                with(&w, |x| x.env_pass = vec![s("AGETTALK_DATA_DIR")]),
                RoomError::Invalid,
            ),
            (
                "bridge variable lower case",
                with(&w, |x| x.env_set[0].name = s("agettalk_x")),
                RoomError::Invalid,
            ),
            (
                "long value",
                with(&w, |x| {
                    x.env_set[0].value = "v".repeat(MAX_ENV_VALUE_BYTES + 1)
                }),
                RoomError::Invalid,
            ),
            (
                "NUL value",
                with(&w, |x| x.env_set[0].value = s("a\0")),
                RoomError::Invalid,
            ),
            (
                "same name in set and pass",
                with(&w, |x| x.env_pass = vec![s("no_color")]),
                RoomError::Invalid,
            ),
            (
                "duplicate pass",
                with(&w, |x| x.env_pass = vec![s("A"), s("A")]),
                RoomError::Invalid,
            ),
            (
                "65 pass",
                with(&w, |x| {
                    x.env_pass = (0..65).map(|i| format!("V{i}")).collect()
                }),
                RoomError::Invalid,
            ),
            (
                "ttl too short",
                with(&w, |x| {
                    x.approval.interaction_ttl_sec = MIN_INTERACTION_TTL_SEC - 1
                }),
                RoomError::Invalid,
            ),
            (
                "ttl too long",
                with(&w, |x| {
                    x.approval.interaction_ttl_sec = MAX_INTERACTION_TTL_SEC + 1
                }),
                RoomError::Invalid,
            ),
            (
                "pty too small",
                with(&w, |x| x.pty_default.cols = MIN_PTY_COLS - 1),
                RoomError::Invalid,
            ),
            (
                "pty too tall",
                with(&w, |x| x.pty_default.rows = MAX_PTY_ROWS + 1),
                RoomError::Invalid,
            ),
        ];
        for (what, spec, err) in cases {
            assert_eq!(validate_exec_spec(&spec), Err(err), "{what}");
        }
        // Limits themselves are accepted.
        let edge = with(&w, |x| {
            x.args = vec!["a".repeat(MAX_ARG_BYTES); MAX_ARGS];
            x.resume_args = Some(Vec::new());
            x.cwd_choices = (0..MAX_CWD_CHOICES).map(|i| format!(r"D:\w\{i}")).collect();
            x.env_set[0].value = "v".repeat(MAX_ENV_VALUE_BYTES);
            x.env_pass = vec![s("_"), s("a1")];
            x.pty_default = PtySize {
                rows: MAX_PTY_ROWS,
                cols: MIN_PTY_COLS,
            };
            x.approval.interaction_ttl_sec = MAX_INTERACTION_TTL_SEC;
        });
        validate_exec_spec(&edge).unwrap();
    }

    /// Every bound field moves the digest; the unbound ones do not.
    #[test]
    fn every_bound_field_changes_the_digest() {
        let base = win_spec();
        let node = unix_node_spec();
        let variants: Vec<(&str, ExecProfileSpec)> = vec![
            ("class", with(&base, |s| s.class = ExecClass::Shell)),
            (
                "canonicalPath",
                with(&base, |s| s.canonical_path = r"C:\x\claude.exe".into()),
            ),
            ("fileSha256", with(&base, |s| s.file_sha256[31] ^= 1)),
            (
                "entryFiles add",
                with(&node, |s| {
                    s.entry_files.push(EntryFile {
                        path: "/opt/codex/b.js".into(),
                        sha256: H2,
                    });
                }),
            ),
            (
                "entryFiles hash",
                with(&node, |s| s.entry_files[0].sha256 = H1),
            ),
            (
                "entryFiles path",
                with(&node, |s| {
                    s.entry_files[0].path = "/opt/codex/main.js".into()
                }),
            ),
            (
                "args value",
                with(&base, |s| s.args = vec!["--quiet".into()]),
            ),
            ("args added", with(&base, |s| s.args.push(String::new()))),
            (
                "args split",
                with(&base, |s| s.args = vec!["--verb".into(), "ose".into()]),
            ),
            ("resumeArgs none", with(&base, |s| s.resume_args = None)),
            (
                "resumeArgs empty",
                with(&base, |s| s.resume_args = Some(Vec::new())),
            ),
            (
                "resumeArgs value",
                with(&base, |s| s.resume_args = Some(vec!["--resume".into()])),
            ),
            (
                "cwd removed",
                with(&base, |s| {
                    s.cwd_choices.pop();
                }),
            ),
            ("cwd order", with(&base, |s| s.cwd_choices.swap(0, 1))),
            (
                "cwd value",
                with(&base, |s| s.cwd_choices[2] = r"D:\work\d".into()),
            ),
            (
                "env.set value",
                with(&base, |s| s.env_set[0].value = "0".into()),
            ),
            (
                "env.set name",
                with(&base, |s| s.env_set[0].name = "NOCOLOR".into()),
            ),
            ("env.set removed", with(&base, |s| s.env_set.clear())),
            (
                "env.pass removed",
                with(&base, |s| {
                    s.env_pass.pop();
                }),
            ),
            (
                "env.pass name",
                with(&base, |s| s.env_pass[1] = "HTTP_PROXY".into()),
            ),
            ("signAllow", with(&base, |s| s.approval.sign_allow = false)),
            (
                "detectors",
                with(&base, |s| s.approval.detectors = Detectors::Off),
            ),
            (
                "interactionTtlSec",
                with(&base, |s| s.approval.interaction_ttl_sec = 301),
            ),
            (
                "readiness",
                with(&base, |s| s.readiness = Readiness::FirstOutput),
            ),
        ];
        let mut seen = vec![
            exec_profile_digest("p", &base).unwrap(),
            exec_profile_digest("p", &node).unwrap(),
        ];
        assert_ne!(
            exec_profile_digest("q", &base).unwrap(),
            seen[0],
            "profileId is bound"
        );
        for (what, spec) in &variants {
            let d = exec_profile_digest("p", spec).unwrap();
            assert!(!seen.contains(&d), "{what} is bound");
            seen.push(d);
        }
        // access and converter have one value each; their names are bound (see the vector).
        // Not bound: display fields and values checked against the open file.
        let unbound = [
            with(&base, |s| s.name = "Other".into()),
            with(&base, |s| s.requested_path = r"C:\link\claude.exe".into()),
            with(&base, |s| s.file_size = 1),
            with(&base, |s| {
                s.file_id = FileId::Windows {
                    volume_serial: 8,
                    file_id: [4; 16],
                };
            }),
            with(&base, |s| s.pty_default.rows = 30),
            with(&base, |s| s.env_pass.reverse()),
            with(&base, |s| {
                s.env_set.push(EnvVar {
                    name: "A".into(),
                    value: String::new(),
                });
                s.env_set.reverse();
            }),
        ];
        let with_a = with(&base, |s| {
            s.env_set.push(EnvVar {
                name: "A".into(),
                value: String::new(),
            });
        });
        for (i, s) in unbound.iter().enumerate() {
            let expected = if i == 6 { &with_a } else { &base };
            assert_eq!(
                exec_profile_digest("p", s).unwrap(),
                exec_profile_digest("p", expected).unwrap(),
                "unbound #{i}"
            );
        }
        // Sorted entry files: order does not matter.
        let two = with(&node, |s| {
            s.entry_files.push(EntryFile {
                path: "/opt/a.js".into(),
                sha256: H1,
            });
        });
        let swapped = with(&two, |s| s.entry_files.reverse());
        assert_eq!(
            exec_profile_digest("p", &two).unwrap(),
            exec_profile_digest("p", &swapped).unwrap()
        );
    }

    fn lp(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
        out.extend_from_slice(b);
    }

    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Fixed vector: the bytes written out by hand, and the resulting hash pinned.
    #[test]
    fn digest_fixed_vector() {
        let spec = with(&win_spec(), |s| {
            s.env_set.push(EnvVar {
                name: "A".into(),
                value: "x".into(),
            });
        });
        let mut m = Vec::new();
        lp(&mut m, b"agettalk-exec-profile-v1");
        lp(&mut m, b"exec-1");
        lp(&mut m, b"cli");
        lp(&mut m, br"C:\Users\me\.local\bin\claude.exe");
        lp(&mut m, &H1);
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, &1u32.to_be_bytes());
        lp(&mut m, b"--verbose");
        lp(&mut m, &[1]);
        lp(&mut m, &1u32.to_be_bytes());
        lp(&mut m, b"--continue");
        lp(&mut m, &3u32.to_be_bytes());
        lp(&mut m, br"D:\work\a");
        lp(&mut m, br"D:\work\b");
        lp(&mut m, br"D:\work\c");
        lp(&mut m, &2u32.to_be_bytes());
        lp(&mut m, b"A");
        lp(&mut m, b"x");
        lp(&mut m, b"NO_COLOR");
        lp(&mut m, b"1");
        lp(&mut m, &2u32.to_be_bytes());
        lp(&mut m, b"ANTHROPIC_API_KEY");
        lp(&mut m, b"HTTPS_PROXY");
        lp(&mut m, b"workdir");
        lp(&mut m, b"universal");
        lp(&mut m, &[1]);
        lp(&mut m, b"basic");
        lp(&mut m, &300u32.to_be_bytes());
        lp(&mut m, b"user_confirm");
        let d = exec_profile_digest("exec-1", &spec).unwrap();
        assert_eq!(d, sha256(&m));
        assert_eq!(hex(&d), FIXED_VECTOR_HEX);

        let mut m = Vec::new();
        lp(&mut m, b"agettalk-exec-profile-v1");
        lp(&mut m, b"exec-2");
        lp(&mut m, b"cli");
        lp(&mut m, b"/usr/local/bin/node");
        lp(&mut m, &H1);
        lp(&mut m, &1u32.to_be_bytes());
        lp(&mut m, b"/opt/codex/cli.js");
        lp(&mut m, &H2);
        lp(&mut m, &1u32.to_be_bytes());
        lp(&mut m, b"/opt/codex/cli.js");
        lp(&mut m, &[0]);
        lp(&mut m, &1u32.to_be_bytes());
        lp(&mut m, b"/home/me/src");
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, b"workdir");
        lp(&mut m, b"universal");
        lp(&mut m, &[1]);
        lp(&mut m, b"basic");
        lp(&mut m, &300u32.to_be_bytes());
        lp(&mut m, b"first_output");
        let d = exec_profile_digest("exec-2", &unix_node_spec()).unwrap();
        assert_eq!(d, sha256(&m));
        assert_eq!(hex(&d), FIXED_VECTOR_NODE_HEX);
    }

    const FIXED_VECTOR_HEX: &str =
        "e913514f9c673cb553d6870e0fdea57760bcdb4aba7db8d68efcc965c519923b";
    const FIXED_VECTOR_NODE_HEX: &str =
        "d156528f079ed375c021a62b77376fc1f3e08bfdff6fccec9410b2096b25440b";

    /// The rule written out by hand: empty exactly when it holds.
    fn narrows_by_hand(old: &ExecProfileSpec, new: &ExecProfileSpec) -> bool {
        let rest_same = ExecProfileSpec {
            cwd_choices: old.cwd_choices.clone(),
            env_pass: old.env_pass.clone(),
            approval: ApprovalPolicy {
                sign_allow: old.approval.sign_allow,
                detectors: old.approval.detectors,
                ..new.approval
            },
            ..new.clone()
        } == *old;
        let mut it = old.cwd_choices.iter();
        let cwd_subsequence = new.cwd_choices.iter().all(|c| it.any(|o| o == c));
        rest_same
            && cwd_subsequence
            && new.env_pass.iter().all(|n| old.env_pass.contains(n))
            && (new.approval.sign_allow || !old.approval.sign_allow)
            && (new.approval.detectors == Detectors::Off
                || new.approval.detectors == old.approval.detectors)
    }

    #[test]
    fn narrowing_and_reapproval_changes() {
        use ExecLoosening as L;
        let base = with(&win_spec(), |s| s.approval.sign_allow = false);
        let node = unix_node_spec();
        let cases: Vec<(ExecProfileSpec, Vec<ExecLoosening>)> = vec![
            (base.clone(), vec![]),
            // Narrowing only.
            (
                with(&base, |s| {
                    s.cwd_choices.remove(1);
                }),
                vec![],
            ),
            (with(&base, |s| s.cwd_choices.truncate(1)), vec![]),
            (
                with(&base, |s| {
                    s.env_pass.pop();
                }),
                vec![],
            ),
            (with(&base, |s| s.env_pass.clear()), vec![]),
            (with(&base, |s| s.approval.sign_allow = true), vec![]),
            (
                with(&base, |s| s.approval.detectors = Detectors::Off),
                vec![],
            ),
            (with(&base, |s| s.env_pass.reverse()), vec![]),
            // Everything else.
            (with(&base, |s| s.name = "X".into()), vec![L::NameChanged]),
            (
                with(&base, |s| s.class = ExecClass::Shell),
                vec![L::ClassChanged],
            ),
            (
                with(&base, |s| s.requested_path = r"C:\l\claude.exe".into()),
                vec![L::PathChanged],
            ),
            (
                with(&base, |s| s.canonical_path = r"C:\l\claude.exe".into()),
                vec![L::PathChanged],
            ),
            (with(&base, |s| s.file_sha256 = H2), vec![L::FileChanged]),
            (with(&base, |s| s.file_size += 1), vec![L::FileChanged]),
            (
                with(&base, |s| {
                    s.file_id = FileId::Windows {
                        volume_serial: 0,
                        file_id: [0; 16],
                    }
                }),
                vec![L::FileChanged],
            ),
            (with(&base, |s| s.args.clear()), vec![L::ArgsChanged]),
            (
                with(&base, |s| s.resume_args = None),
                vec![L::ResumeArgsChanged],
            ),
            (
                with(&base, |s| s.cwd_choices.push(r"D:\other".into())),
                vec![L::CwdAdded],
            ),
            (
                with(&base, |s| s.cwd_choices.swap(0, 2)),
                vec![L::CwdReordered],
            ),
            (
                with(&base, |s| {
                    s.cwd_choices.remove(0);
                    s.cwd_choices.reverse();
                }),
                vec![L::CwdReordered],
            ),
            (with(&base, |s| s.env_set.clear()), vec![L::EnvSetChanged]),
            (
                with(&base, |s| s.env_set[0].value = "0".into()),
                vec![L::EnvSetChanged],
            ),
            (
                with(&base, |s| s.env_pass.push("OPENAI_API_KEY".into())),
                vec![L::EnvPassAdded],
            ),
            (
                with(&base, |s| {
                    s.approval.sign_allow = true;
                    s.approval.interaction_ttl_sec = 60;
                }),
                vec![L::InteractionTtlChanged],
            ),
            (
                with(&base, |s| s.readiness = Readiness::FirstOutput),
                vec![L::ReadinessChanged],
            ),
            (
                with(&base, |s| s.pty_default.cols = 120),
                vec![L::PtyDefaultChanged],
            ),
        ];
        for (new, expected) in &cases {
            let got = exec_loosenings(&base, new);
            assert_eq!(&got, expected, "{new:?}");
            assert_eq!(got.is_empty(), narrows_by_hand(&base, new), "{new:?}");
        }
        // Reverse directions loosen.
        let signed = with(&base, |s| s.approval.sign_allow = true);
        assert_eq!(exec_loosenings(&signed, &base), vec![L::SignAllowOff]);
        let off = with(&base, |s| s.approval.detectors = Detectors::Off);
        assert_eq!(exec_loosenings(&off, &base), vec![L::DetectorsOn]);
        let fewer = with(&base, |s| {
            s.env_pass.pop();
        });
        assert_eq!(exec_loosenings(&fewer, &base), vec![L::EnvPassAdded]);
        let one = with(&base, |s| s.cwd_choices.truncate(1));
        assert_eq!(exec_loosenings(&one, &base), vec![L::CwdAdded]);
        // Entry files: added, removed, other hash.
        for new in [
            with(&node, |s| s.entry_files[0].sha256 = H1),
            with(&node, |s| s.entry_files.clear()),
            with(&node, |s| {
                s.entry_files.push(EntryFile {
                    path: "/opt/b.js".into(),
                    sha256: H1,
                });
            }),
        ] {
            assert_eq!(exec_loosenings(&node, &new), vec![L::EntryFilesChanged]);
            assert!(!narrows_by_hand(&node, &new));
        }
        // Several items at once are all listed.
        let many = with(&base, |s| {
            s.file_sha256 = H2;
            s.args.push("--x".into());
            s.env_pass.push("Z".into());
        });
        assert_eq!(
            exec_loosenings(&base, &many),
            vec![L::FileChanged, L::ArgsChanged, L::EnvPassAdded]
        );
    }

    #[test]
    fn registry_states() {
        let mut reg = ExecProfileRegistry::new();
        let id = reg.create(win_spec(), none_in_use).unwrap();
        let d0 = reg.current_digest(&id).unwrap();

        // Runtime mismatch: start refused, digest gone, reasons add up sorted.
        reg.mark_needs_reapproval(&id, &[ReapprovalReason::SetIdBit])
            .unwrap();
        reg.mark_needs_reapproval(
            &id,
            &[
                ReapprovalReason::FileHashMismatch,
                ReapprovalReason::SetIdBit,
            ],
        )
        .unwrap();
        assert_eq!(
            reg.get(&id).unwrap().state(),
            &ExecProfileState::NeedsReapproval(vec![
                ReapprovalReason::FileHashMismatch,
                ReapprovalReason::SetIdBit
            ])
        );
        assert_eq!(
            reg.startable(&id).unwrap_err(),
            RoomError::ProfileReapprovalRequired
        );
        assert_eq!(
            RoomError::ProfileReapprovalRequired.code(),
            "profile.reapproval_required"
        );
        assert_eq!(reg.current_digest(&id), None);

        // An update keeps the state; only reapproval clears it.
        let narrowed = with(&win_spec(), |s| s.cwd_choices.truncate(1));
        reg.update(&id, narrowed.clone()).unwrap();
        assert!(matches!(
            reg.get(&id).unwrap().state(),
            ExecProfileState::NeedsReapproval(_)
        ));
        let measured = with(&narrowed, |s| s.file_sha256 = H2);
        reg.reapprove(&id, measured.clone()).unwrap();
        assert_eq!(reg.get(&id).unwrap().state(), &ExecProfileState::Approved);
        let d1 = reg.current_digest(&id).unwrap();
        assert_ne!(d0, d1);
        assert_eq!(d1, exec_profile_digest(&id, &measured).unwrap());

        // Invalid specs change nothing.
        let bad = with(&win_spec(), |s| s.cwd_choices.clear());
        assert_eq!(reg.update(&id, bad.clone()), Err(RoomError::Invalid));
        assert_eq!(reg.reapprove(&id, bad), Err(RoomError::Invalid));
        assert_eq!(reg.current_digest(&id), Some(d1));
        assert_eq!(reg.mark_needs_reapproval(&id, &[]), Err(RoomError::Invalid));
        assert_eq!(reg.get(&id).unwrap().state(), &ExecProfileState::Approved);

        // Disabled is final.
        reg.disable(&id).unwrap();
        assert_eq!(reg.startable(&id).unwrap_err(), RoomError::ProfileNotFound);
        assert_eq!(reg.current_digest(&id), None);
        assert_eq!(reg.update(&id, win_spec()), Err(RoomError::ProfileNotFound));
        assert_eq!(
            reg.reapprove(&id, win_spec()),
            Err(RoomError::ProfileNotFound)
        );
        assert_eq!(
            reg.mark_needs_reapproval(&id, &[ReapprovalReason::FileIdChanged]),
            Err(RoomError::ProfileNotFound)
        );
        assert!(reg.get(&id).is_some());
        assert_eq!(
            reg.startable("missing").unwrap_err(),
            RoomError::ProfileNotFound
        );
        assert_eq!(reg.disable("missing"), Err(RoomError::ProfileNotFound));
    }

    #[test]
    fn ids_share_one_space_with_connection_profiles() {
        let mut reg = ExecProfileRegistry::new();
        // Restore refuses an id a connection profile has, or one already here.
        assert_eq!(
            reg.restore("prof-1", win_spec(), ExecProfileState::Approved, |id| id
                == "prof-1"),
            Err(RoomError::Invalid)
        );
        reg.restore(
            "exec-1",
            win_spec(),
            ExecProfileState::Approved,
            none_in_use,
        )
        .unwrap();
        assert!(reg.contains("exec-1"));
        assert_eq!(
            reg.restore(
                "exec-1",
                win_spec(),
                ExecProfileState::Approved,
                none_in_use
            ),
            Err(RoomError::Invalid)
        );
        assert_eq!(
            reg.restore(
                "bad id",
                win_spec(),
                ExecProfileState::Approved,
                none_in_use
            ),
            Err(RoomError::Invalid)
        );
        // A stored state comes back as it was; reasons must be normalised and not empty.
        reg.restore(
            "exec-2",
            win_spec(),
            ExecProfileState::parse("needs_reapproval", &[ReapprovalReason::FileIdChanged])
                .unwrap(),
            none_in_use,
        )
        .unwrap();
        assert_eq!(
            reg.startable("exec-2").unwrap_err(),
            RoomError::ProfileReapprovalRequired
        );
        assert_eq!(
            reg.restore(
                "exec-3",
                win_spec(),
                ExecProfileState::NeedsReapproval(Vec::new()),
                none_in_use
            ),
            Err(RoomError::Invalid)
        );
        assert_eq!(
            reg.restore(
                "exec-3",
                win_spec(),
                ExecProfileState::NeedsReapproval(vec![
                    ReapprovalReason::SetIdBit,
                    ReapprovalReason::FileHashMismatch
                ]),
                none_in_use
            ),
            Err(RoomError::Invalid)
        );
        reg.restore(
            "exec-4",
            win_spec(),
            ExecProfileState::Disabled,
            none_in_use,
        )
        .unwrap();
        assert_eq!(
            reg.startable("exec-4").unwrap_err(),
            RoomError::ProfileNotFound
        );
        // Create retries past ids in use and fails closed when every try clashes.
        assert_eq!(reg.create(win_spec(), |_| true), Err(RoomError::Internal));
        let id = reg
            .create(win_spec(), |id| id.starts_with("prof-"))
            .unwrap();
        assert!(reg.startable(&id).is_ok());
        // Invalid spec: nothing registered.
        let n = reg.iter().count();
        assert!(
            reg.create(
                with(&win_spec(), |s| s.args = vec!["\0".into()]),
                none_in_use
            )
            .is_err()
        );
        assert_eq!(reg.iter().count(), n);
    }

    #[test]
    fn string_forms_round_trip() {
        for c in ExecClass::ALL {
            assert_eq!(ExecClass::parse(c.as_str()), Ok(*c));
        }
        for d in Detectors::ALL {
            assert_eq!(Detectors::parse(d.as_str()), Ok(*d));
        }
        for r in Readiness::ALL {
            assert_eq!(Readiness::parse(r.as_str()), Ok(*r));
        }
        for r in ReapprovalReason::ALL {
            assert_eq!(ReapprovalReason::parse(r.as_str()), Ok(*r));
        }
        assert_eq!(ExecAccess::parse("workdir"), Ok(ExecAccess::Workdir));
        assert_eq!(Converter::parse("universal"), Ok(Converter::Universal));
        assert_eq!(ExecClass::parse("Shell"), Err(RoomError::Invalid));
        assert_eq!(Readiness::parse("userConfirm"), Err(RoomError::Invalid));
        assert_eq!(
            ExecProfileState::parse("approved", &[]),
            Ok(ExecProfileState::Approved)
        );
        assert_eq!(
            ExecProfileState::parse("approved", &[ReapprovalReason::SetIdBit]),
            Err(RoomError::Invalid)
        );
        assert_eq!(
            ExecProfileState::parse("needs_reapproval", &[]),
            Err(RoomError::Invalid)
        );
        assert_eq!(
            ExecProfileState::parse("enabled", &[]),
            Err(RoomError::Invalid)
        );
        for s in [
            ExecProfileState::Approved,
            ExecProfileState::Disabled,
            ExecProfileState::NeedsReapproval(vec![ReapprovalReason::SetIdBit]),
        ] {
            let reasons = match &s {
                ExecProfileState::NeedsReapproval(r) => r.clone(),
                _ => Vec::new(),
            };
            assert_eq!(ExecProfileState::parse(s.as_str(), &reasons), Ok(s));
        }
    }

    #[test]
    fn base_environment_lists() {
        for n in DEFAULT_ENV_WINDOWS.iter().chain(DEFAULT_ENV_UNIX.iter()) {
            assert!(check_env_name(n).is_ok(), "{n}");
        }
        assert!(!DEFAULT_ENV_UNIX.contains(&"COLORTERM"));
        assert_eq!(BASE_ENV_TERM, ("TERM", "xterm-256color"));
        assert!(check_env_name("AGETTALK_STORE_KEY").is_err());
        assert!(check_env_name("Agettalk_x").is_err());
        assert!(check_env_name("AGETTALKX").is_ok());
    }
}
