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

use bridge_protocol::text::{has_forbidden_display_char, is_valid_name};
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
/// At most this many working folders. None is allowed (owner decision 2026-12-10): the group
/// chat's lanes run in the AI root folder or a project below it (`cwdPolicy=root`), so a new
/// profile is registered without folders; a 1:1 room on such a profile is refused at start.
pub const MAX_CWD_CHOICES: usize = 16;
/// Longest display label of one working folder ([`check_cwd_label`]), in UTF-8 bytes.
pub const MAX_CWD_LABEL_BYTES: usize = 64;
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

/// Canonical file names (see [`table_name`]) that are shells: a profile running one is
/// [`ExecClass::Shell`] (§3.4). Includes terminal and script hosts (`wt`, `mshta`, `wscript`,
/// `cscript`), WSL distribution launchers, and programs that run another command line
/// (`env`, `xargs`, `ssh`, `nsenter`, `script`, `expect`, `nohup`, `timeout`, `setsid`,
/// `runuser`): what they start is not what the profile approved.
///
/// **Limit (T55, accepted):** this is a table of names. A shell that is copied or renamed to
/// another name is not recognised; registering is the PC owner's own act.
pub const SHELL_NAMES: [&str; 41] = [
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
    "rbash",
    "ash",
    "mksh",
    "oksh",
    "yash",
    "elvish",
    "xonsh",
    "wt",
    "ubuntu",
    "debian",
    "kali",
    "opensuse",
    "sles",
    "oracle",
    "mshta",
    "wscript",
    "cscript",
    "env",
    "xargs",
    "ssh",
    "nsenter",
    "script",
    "expect",
    "nohup",
    "timeout",
    "setsid",
    "runuser",
];
/// Interpreters (AI-D3). Without an entry file they are a REPL, so [`ExecClass::Shell`]. Names
/// starting with `python` or `node` followed only by a version-like tail are interpreters too
/// (see [`name_kind`]).
pub const INTERPRETER_NAMES: [&str; 15] = [
    "python",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "pythonw",
    "py",
    "pypy",
    "nodejs",
    "ipython",
    "lua",
    "tclsh",
    "osascript",
];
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
        /// At the daemon's start, the stored profile did not match the digest stored with it
        /// (S5a). Its content may not be what the owner approved.
        StoredDigestMismatch => "stored_digest",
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
    /// Display labels of the working folders, by index (see [`check_cwd_labels`]): `""` is no
    /// label, never a trailing `""`. **Not content:** outside the spec and the digest, so a
    /// change never needs an approval and never voids a challenge.
    cwd_labels: Vec<String>,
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
    /// The owner's folder labels by index (`""`: none), at most one per folder.
    pub fn cwd_labels(&self) -> &[String] {
        &self.cwd_labels
    }
    /// The label of folder `index`, if it has one.
    pub fn cwd_label(&self, index: usize) -> Option<&str> {
        self.cwd_labels
            .get(index)
            .map(String::as_str)
            .filter(|l| !l.is_empty())
    }
}

// ---------------------------------------------------------------------------------------------
// Folder labels

/// One working folder's display label, typed by the PC owner and **shown on the phone**
/// (`exec.profile.list.result`). The name rules (PROTOCOL §9: not blank, no control, bidi,
/// invisible or emoji character, so no line break), at most [`MAX_CWD_LABEL_BYTES`], and none of
/// `/`, `\` and `:`: a label must not look like a path (the path never leaves the PC).
pub fn check_cwd_label(label: &str) -> Result<(), RoomError> {
    if label.len() > MAX_CWD_LABEL_BYTES
        || !is_valid_name(label)
        || label.contains(['/', '\\', ':'])
    {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// The labels of a profile with `slots` folders, by index: at most one per folder, each `""`
/// (no label) or a [`check_cwd_label`] label, and no label on two folders (the phone tells the
/// folders apart by them). Equal means the same string; nothing is normalized.
pub fn check_cwd_labels(labels: &[String], slots: usize) -> Result<(), RoomError> {
    if labels.len() > slots {
        return Err(RoomError::Invalid);
    }
    for (i, l) in labels.iter().enumerate() {
        if !l.is_empty() {
            check_cwd_label(l)?;
            if labels[..i].contains(l) {
                return Err(RoomError::Invalid);
            }
        }
    }
    Ok(())
}

/// Without trailing `""`, so that one set of labels has one form.
fn trim_labels(mut labels: Vec<String>) -> Vec<String> {
    while labels.last().is_some_and(String::is_empty) {
        labels.pop();
    }
    labels
}

/// The labels after the folders changed from `old` to `new`: a label belongs to its folder (the
/// same canonical string), wherever that folder is now. A folder that is new has none.
fn carry_labels(old: &ExecProfile, new: &ExecProfileSpec) -> Vec<String> {
    trim_labels(
        new.cwd_choices
            .iter()
            .map(|c| {
                old.spec
                    .cwd_choices
                    .iter()
                    .position(|o| o == c)
                    .and_then(|i| old.cwd_labels.get(i))
                    .cloned()
                    .unwrap_or_default()
            })
            .collect(),
    )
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

/// Suffixes of a file name that do not change what the program is.
const NAME_SUFFIXES: [&str; 4] = [".exe", ".bin", ".real", ".static"];
/// Words after a hyphen that are release labels (`pwsh-preview`), removed like a version.
const NAME_TAIL_WORDS: [&str; 6] = ["preview", "beta", "alpha", "rc", "lts", "dev"];

/// Last component, lower case, without `.exe`, `.bin`, `.real`, `.static` (any number, any
/// order) and without the Nix wrapper form `.name-wrapped`. No version handling.
fn clean_name(path: &str) -> String {
    let file = path.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase();
    let mut s: &str = &file;
    loop {
        let before = s.len();
        for suf in NAME_SUFFIXES {
            if let Some(x) = s.strip_suffix(suf).filter(|x| !x.is_empty()) {
                s = x;
            }
        }
        if let Some(x) = s
            .strip_prefix('.')
            .and_then(|x| x.strip_suffix("-wrapped"))
            .filter(|x| !x.is_empty())
        {
            s = x;
        }
        if s.len() == before {
            return s.to_owned();
        }
    }
}

/// The name used by the tables: [`clean_name`], then version and release tails removed
/// (`python3.12` → `python`, `ksh93` → `ksh`, `zsh-5.9` → `zsh`, `pwsh-preview` → `pwsh`,
/// `pwsh-7-rc1` → `pwsh`).
pub fn table_name(path: &str) -> String {
    let mut s = clean_name(path);
    loop {
        let before = s.len();
        let trimmed = s.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        if trimmed.len() < s.len() {
            s = trimmed.strip_suffix('-').unwrap_or(trimmed).to_owned();
        }
        for w in NAME_TAIL_WORDS {
            if let Some(x) = s.strip_suffix(w).and_then(|x| x.strip_suffix('-')) {
                s = x.trim_end_matches('-').to_owned();
            }
        }
        if s.len() == before {
            return s;
        }
    }
}

/// `rest` follows a `python` or `node` prefix and only looks like a version: digits, dots,
/// hyphens and the build letters of the family (`python3.12m`, `pythonw3`, `node-v18.0.0`).
fn version_like_tail(rest: &str, letters: &str) -> bool {
    rest.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-') || letters.contains(c))
}

/// Table lookup of [`table_name`], plus the prefix rule: `python*` and `node*` followed by a
/// version-like tail are interpreters. Copies and renames are not recognised (T55).
pub fn name_kind(path: &str) -> NameKind {
    let name = table_name(path);
    let n = name.as_str();
    let cleaned = clean_name(path);
    let prefixed = cleaned
        .strip_prefix("python")
        .is_some_and(|r| version_like_tail(r, "wdmt"))
        || cleaned
            .strip_prefix("node")
            .is_some_and(|r| version_like_tail(r, "v"));
    if ELEVATION_NAMES.contains(&n) {
        NameKind::Elevation
    } else if SHELL_NAMES.contains(&n) {
        NameKind::Shell
    } else if INTERPRETER_NAMES.contains(&n) || prefixed {
        NameKind::Interpreter
    } else {
        NameKind::Other
    }
}

/// The lowest class a spec may be registered as. Both the requested and the canonical name are
/// looked at (a link named `node` to a renamed shell is still a shell). Elevation tools are
/// refused (`profile.forbidden_target`). An interpreter is a shell (REPL) unless it has entry
/// files and its first argument (and the first resume argument, if any) is exactly the path of
/// one of them.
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
        // Strict: the entry file must be the **first** argument, as a whole element. Any option
        // before it (`-i`, `-c`, `-e`, `-m`, `-r`, `--eval`, `--interactive`, `--require`,
        // `--import`, `-`, ...) could make the interpreter run something else or open a REPL, and
        // the list of such options is open-ended, so none is accepted.
        let names_entry = |argv: &[String]| {
            argv.first()
                .is_some_and(|a| spec.entry_files.iter().any(|e| e.path == *a))
        };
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

/// Names a profile may not declare in `env.set` or `env.pass` (compared without case, as Windows
/// does): they change how a program or its interpreter loads code or runs commands, so a value
/// there is code execution outside the approved executable. `PATH` is refused too: it is in the
/// base environment and keeps the Bridge's value (it can neither be overwritten by `env.set` nor
/// listed in `env.pass`). Prefixes `LD_` and `DYLD_` (dynamic loader) are refused as well.
pub const DENIED_ENV_NAMES: [&str; 19] = [
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PATHEXT",
    "COMSPEC",
    "IFS",
    "PS4",
    "PATH",
    "LD_",
    "DYLD_",
];

/// [`DENIED_ENV_NAMES`] applied to a name that already passed [`check_env_name`]. The last two
/// entries of the table are prefixes.
pub fn check_env_name_allowed(name: &str) -> Result<(), RoomError> {
    let up = name.to_ascii_uppercase();
    let (exact, prefixes) = DENIED_ENV_NAMES.split_at(DENIED_ENV_NAMES.len() - 2);
    if exact.contains(&up.as_str()) || prefixes.iter().any(|p| up.starts_with(p)) {
        return Err(RoomError::Invalid);
    }
    Ok(())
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
    // 0 to 16 folders; each one still follows the rules below (old stored profiles keep theirs).
    if spec.cwd_choices.len() > MAX_CWD_CHOICES {
        return Err(RoomError::Invalid);
    }
    // Caller contract (S5/S6): every `cwdChoices` entry must be the value of
    // `HeldDir::open(..).canonical_path()` (bridge-os `exe_identity`), because the start compares
    // the canonical path of the opened folder with the stored string exactly. This function only
    // checks the shape of the string; it cannot tell whether it is canonical.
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
        check_env_name_allowed(&v.name)?;
        if v.value.len() > MAX_ENV_VALUE_BYTES
            || v.value.contains('\0')
            || !names.insert(v.name.to_ascii_uppercase())
        {
            return Err(RoomError::Invalid);
        }
    }
    for n in &spec.env_pass {
        check_env_name(n)?;
        check_env_name_allowed(n)?;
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
    Ok(sha256(&digest_input(id, spec)?))
}

/// The bytes that [`exec_profile_digest`] hashes.
fn digest_input(id: &str, spec: &ExecProfileSpec) -> Result<Vec<u8>, RoomError> {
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
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// AI talk group agent content (docs/design/ai-talk-group.md §1.2, owner 2026-12-08)

str_enum! {
    /// Where an agent may run. `choices`: the profile's `cwdChoices` (the default). `root`: the
    /// PC owner's root folder or one of its direct subfolders. Content: inside the digest.
    CwdPolicy {
        Choices => "choices",
        Root => "root",
    }
}

#[allow(clippy::derivable_impls)]
impl Default for CwdPolicy {
    fn default() -> Self {
        Self::Choices
    }
}

/// Longest model name, in bytes.
pub const MAX_MODEL_BYTES: usize = 64;
/// Most elements of a `modelArgs` template.
pub const MAX_MODEL_ARGS: usize = 4;
/// Longest element of a `modelArgs` template, in bytes (before substitution).
pub const MAX_MODEL_ARG_BYTES: usize = 64;
/// The placeholder that [`effective_argv`] replaces with the model name.
pub const MODEL_PLACEHOLDER: &str = "{model}";
const AGENT_CONTENT_DOMAIN: &[u8] = b"agettalk-exec-agent-v1";
const MCP_CONTENT_DOMAIN: &[u8] = b"agettalk-exec-mcp-v1";
const BROWSER_CONTENT_DOMAIN: &[u8] = b"agettalk-exec-browser-v1";
const DESKTOP_CONTENT_DOMAIN: &[u8] = b"agettalk-exec-desktop-v1";

/// A model name (the rule shared with bridge-storage, bridge-admin and admin-view): 1 to
/// [`MAX_MODEL_BYTES`] bytes, the first an ASCII letter or digit, the rest
/// `[A-Za-z0-9._:/@-]`, and no `..` anywhere. So it can never look like an option (`-x`), a
/// path step up, or carry a space, quote, shell or control character (the argv is never given
/// to a shell anyway).
pub fn validate_model(model: &str) -> Result<(), RoomError> {
    let b = model.as_bytes();
    let ok = (1..=MAX_MODEL_BYTES).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
        && !model.contains("..");
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

/// A `modelArgs` template (the rule shared with bridge-storage, bridge-admin and admin-view):
/// - 1 to [`MAX_MODEL_ARGS`] elements, each non-empty, at most [`MAX_MODEL_ARG_BYTES`] bytes,
///   no control character;
/// - [`MODEL_PLACEHOLDER`] exactly once in all of them together;
/// - the first element is a literal (no placeholder) that starts with `-`;
/// - no element is exactly `--` (the end of the options: a model after it would be an
///   operand, such as a prompt or a file);
/// - the placeholder is either (a) the tail of an element that starts with `-` and has `=`
///   before the placeholder (`--model={model}`), or (b) a whole element whose element right
///   before it is a literal that starts with `-` and has no `=` (`--model`, `{model}`).
///
/// So the model always lands as the value of an option, never as an option or operand itself.
pub fn check_model_args(template: &[String]) -> Result<(), RoomError> {
    let shape = (1..=MAX_MODEL_ARGS).contains(&template.len())
        && template.iter().all(|a| {
            !a.is_empty() && a.len() <= MAX_MODEL_ARG_BYTES && !a.chars().any(char::is_control)
        });
    if !shape {
        return Err(RoomError::Invalid);
    }
    let placeholders: usize = template
        .iter()
        .map(|a| a.matches(MODEL_PLACEHOLDER).count())
        .sum();
    if placeholders != 1 {
        return Err(RoomError::Invalid);
    }
    let first = &template[0];
    if !first.starts_with('-') || first.contains(MODEL_PLACEHOLDER) {
        return Err(RoomError::Invalid);
    }
    if template.iter().any(|a| a == "--") {
        return Err(RoomError::Invalid);
    }
    let Some(at) = template.iter().position(|a| a.contains(MODEL_PLACEHOLDER)) else {
        return Err(RoomError::Invalid);
    };
    let el = &template[at];
    let ok = if el == MODEL_PLACEHOLDER {
        // (b) a whole element after a flag without `=` (`at` is at least 1: element 0 is a
        // literal).
        let flag = &template[at - 1];
        flag.starts_with('-') && !flag.contains('=')
    } else {
        // (a) `-…=…{model}`: the tail, after an `=`.
        el.strip_suffix(MODEL_PLACEHOLDER)
            .is_some_and(|head| head.starts_with('-') && head.contains('='))
    };
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

/// An agent's MCP permission (design `ai-talk-orchestration.md` §7, SEC-MCP-08; owner
/// 2026-12-08). **Content: inside the digest.** `on`: a lane session of the agent may get an MCP
/// run token, and the agent may delegate and be delegated to; its tokens and tasks may write to
/// its project. `rw` **has no effect any more** (owner decision 2026-12-10: the read-only mode is
/// gone): the Bridge writes `rw: true` with every `on` ([`McpAccess::RW`]), and a stored
/// `rw: false` (from before) still reads, keeps its digest and means the same as `on`.
///
/// One form only: "off" is `ExecAgentContent::mcp == None`, never `Some` with `on: false`; `rw`
/// needs `on` ([`check_agent_content`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpAccess {
    pub on: bool,
    pub rw: bool,
    /// `mcp.browser` (design `agent-browser.md`, owner approval 2026-12-15): the agent's lane
    /// tokens may also get the browser tools (while the `mcp_browser` feature is in effect).
    /// Needs `on`. Inside the digest only when set, so every profile without it keeps its digest.
    pub browser: bool,
    /// `mcp.desktop` (design `agent-desktop-vm.md`, owner 2026-12-17): the agent's lane tokens
    /// may also get the desktop VM tools (while `mcp_desktop` is in effect). Needs `on`. Inside
    /// the digest only when set, like `browser`.
    pub desktop: bool,
}

impl McpAccess {
    /// On: the form the Bridge writes.
    pub const RW: McpAccess = McpAccess {
        on: true,
        rw: true,
        browser: false,
        desktop: false,
    };
    /// On, with the browser tools.
    pub const RW_BROWSER: McpAccess = McpAccess {
        on: true,
        rw: true,
        browser: true,
        desktop: false,
    };
}

/// How much an MCP permission allows: off 0, on 1, on with the browser 2 (a change to a higher
/// level loosens, so switching the browser on is reviewed with `재승인`). `rw` does not count (see
/// [`McpAccess`]).
pub fn mcp_level(mcp: Option<McpAccess>) -> u8 {
    match mcp {
        None => 0,
        Some(m) if m.on && m.browser => 2,
        Some(m) if m.on => 1,
        // Not a valid form ([`check_agent_content`]); counted as off.
        Some(_) => 0,
    }
}

/// `after` allows nothing that `before` did not: MCP not switched on, and neither the browser
/// nor the desktop added (a change that keeps or lowers these is tightening; anything else is
/// reviewed with `재승인`). `rw` does not count (see [`McpAccess`]).
pub fn mcp_within(after: Option<McpAccess>, before: Option<McpAccess>) -> bool {
    let flags = |m: Option<McpAccess>| match m {
        Some(m) if m.on => (true, m.browser, m.desktop),
        _ => (false, false, false),
    };
    let (a, b) = (flags(after), flags(before));
    (!a.0 || b.0) && (!a.1 || b.1) && (!a.2 || b.2)
}

/// The MCP permission as one audit word: `off`, `on`, `browser`, `desktop`, `browser-desktop`.
pub fn mcp_word(mcp: Option<McpAccess>) -> &'static str {
    match mcp {
        Some(m) if m.on => match (m.browser, m.desktop) {
            (false, false) => "on",
            (true, false) => "browser",
            (false, true) => "desktop",
            (true, true) => "browser-desktop",
        },
        _ => "off",
    }
}

/// The content an AI group agent adds to its profile. **Inside the digest**
/// ([`exec_profile_digest_ext`]): `cwdPolicy` decides where it runs, `model` and `modelArgs`
/// change the executed argv, `mcp` decides whether it gets an MCP token, so changing any
/// of them needs the PC owner's approval again. (`handle`, `adapterKind` and `icon` are outside:
/// display and routing only.)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecAgentContent {
    pub cwd_policy: CwdPolicy,
    /// `None`: the CLI's own default model.
    pub model: Option<String>,
    /// The template that passes `model`. Required when `model` is set: the PC fills it from
    /// [`default_model_args`] for the adapter kind (or the owner types one), and the digest binds
    /// the concrete template, so a later change of the adapter kind (outside the digest) can never
    /// change the argv.
    pub model_args: Option<Vec<String>>,
    /// The MCP permission. `None` (the default): off, no token, no delegation.
    pub mcp: Option<McpAccess>,
}

impl ExecAgentContent {
    /// `mcp:on`.
    pub fn mcp_on(&self) -> bool {
        mcp_level(self.mcp) >= 1
    }

    /// `mcp:on` with `browser` (the browser tools may be given to its lane tokens).
    pub fn browser_on(&self) -> bool {
        mcp_level(self.mcp) >= 2
    }

    /// `mcp:on` with `desktop` (the desktop VM tools may be given to its lane tokens).
    pub fn desktop_on(&self) -> bool {
        self.mcp.is_some_and(|m| m.on && m.desktop)
    }
}

/// [`validate_model`], [`check_model_args`], a template whenever a model is set, and an `mcp`
/// that is on when it is set (off is `None`; so `rw` needs `on`).
pub fn check_agent_content(c: &ExecAgentContent) -> Result<(), RoomError> {
    if let Some(m) = &c.model {
        validate_model(m)?;
    }
    if let Some(t) = &c.model_args {
        check_model_args(t)?;
    }
    if c.model.is_some() && c.model_args.is_none() {
        return Err(RoomError::Invalid);
    }
    if c.mcp.is_some_and(|m| !m.on) {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// [`exec_profile_digest`] with the agent content. With the default content (`choices`, no
/// model, no template, MCP off) it **is** [`exec_profile_digest`], byte for byte, so every
/// profile made before keeps its digest. Otherwise the input goes on with
/// `LP("agettalk-exec-agent-v1") ‖ LP(cwdPolicy) ‖ model: LP(0x00), or LP(0x01) ‖ LP(model) ‖
/// modelArgs: LP(0x00), or LP(0x01) ‖ LP(u32be(count)) ‖ LP(arg)…`, and, **only when `mcp` is
/// set**, `‖ LP("agettalk-exec-mcp-v1") ‖ LP(on? 1 : 0) ‖ LP(rw? 1 : 0)`, then, **only when
/// `browser` is set**, `‖ LP("agettalk-exec-browser-v1") ‖ LP(1)`. So content without `mcp` keeps
/// the digest it had before `mcp` existed, and `mcp` without `browser` the one before `browser`. Then, **only when `desktop` is set**,
/// `‖ LP("agettalk-exec-desktop-v1") ‖ LP(1)`.
pub fn exec_profile_digest_ext(
    id: &str,
    spec: &ExecProfileSpec,
    content: &ExecAgentContent,
) -> Result<[u8; 32], RoomError> {
    check_agent_content(content)?;
    let mut out = digest_input(id, spec)?;
    if *content == ExecAgentContent::default() {
        return Ok(sha256(&out));
    }
    push_lp(&mut out, AGENT_CONTENT_DOMAIN)?;
    push_lp(&mut out, content.cwd_policy.as_str().as_bytes())?;
    match &content.model {
        None => push_lp(&mut out, &[0])?,
        Some(m) => {
            push_lp(&mut out, &[1])?;
            push_lp(&mut out, m.as_bytes())?;
        }
    }
    match &content.model_args {
        None => push_lp(&mut out, &[0])?,
        Some(t) => {
            push_lp(&mut out, &[1])?;
            push_list(&mut out, t.iter().map(String::as_str))?;
        }
    }
    // A piece of its own, only when set: content without it keeps its digest.
    if let Some(m) = content.mcp {
        push_lp(&mut out, MCP_CONTENT_DOMAIN)?;
        push_lp(&mut out, &[u8::from(m.on)])?;
        push_lp(&mut out, &[u8::from(m.rw)])?;
        // Only when on: a profile without the browser keeps its digest.
        if m.browser {
            push_lp(&mut out, BROWSER_CONTENT_DOMAIN)?;
            push_lp(&mut out, &[1])?;
        }
        // Likewise the desktop VM: a profile without it keeps its digest.
        if m.desktop {
            push_lp(&mut out, DESKTOP_CONTENT_DOMAIN)?;
            push_lp(&mut out, &[1])?;
        }
    }
    Ok(sha256(&out))
}

/// The argv after the program: `base` (the profile's `args`, or `resumeArgs` for "이어서 시작"),
/// then, only when a model is set, its template with [`MODEL_PLACEHOLDER`] replaced by the
/// model, appended at the end. Pure: the caller passes the result as an argv array, **never
/// through a shell**.
///
/// Refused ([`RoomError::Invalid`], fail closed: the start must not run, and never without the
/// model): `content` breaks [`check_agent_content`] (checked again here, whatever was stored),
/// or a model is set and `base` contains `--` (the template after it would be operands, not
/// options). Without a model, `base` is returned as it is, `--` or not.
pub fn effective_argv(
    base: &[String],
    content: &ExecAgentContent,
) -> Result<Vec<String>, RoomError> {
    check_agent_content(content)?;
    let mut argv = base.to_vec();
    if let (Some(model), Some(template)) = (&content.model, &content.model_args) {
        if base.iter().any(|a| a == "--") {
            return Err(RoomError::Invalid);
        }
        argv.extend(template.iter().map(|a| a.replace(MODEL_PLACEHOLDER, model)));
    }
    Ok(argv)
}

/// What the PC program knows about choosing a model for one adapter kind.
///
/// **UNVERIFIED (2026-12-08):** none of these values was checked against the real CLIs. The
/// owner edits [`ADAPTER_MODEL_TABLE`] once a CLI's flags are confirmed. Nothing here ever runs a
/// CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterModelInfo {
    pub adapter: crate::talk::AdapterKind,
    /// The `modelArgs` template the PC fills in when the owner picks a model. `None`: none is
    /// known (generic), so the owner must type one or no model can be set.
    pub default_model_args: Option<&'static [&'static str]>,
    /// Model names the PC offers as suggestions. **Empty on purpose:** the real model names are
    /// not known here, and none may be shipped as if verified. The owner types the name.
    pub suggested_models: &'static [&'static str],
    /// `modelCatalogRefresh`: whether the PC may ask the CLI itself for its model list. Off for
    /// every adapter until the owner marks that adapter's command verified; the binary is never
    /// run automatically.
    pub catalog_refresh: bool,
}

/// One row per adapter kind, in [`crate::talk::AdapterKind::ALL`] order. **UNVERIFIED** flags
/// (see [`AdapterModelInfo`]): the owner edits this one table.
pub const ADAPTER_MODEL_TABLE: [AdapterModelInfo; 4] = [
    AdapterModelInfo {
        adapter: crate::talk::AdapterKind::Generic,
        default_model_args: None,
        suggested_models: &[],
        catalog_refresh: false,
    },
    AdapterModelInfo {
        adapter: crate::talk::AdapterKind::Claude,
        default_model_args: Some(&["--model", "{model}"]),
        suggested_models: &[],
        catalog_refresh: false,
    },
    AdapterModelInfo {
        adapter: crate::talk::AdapterKind::Codex,
        default_model_args: Some(&["-m", "{model}"]),
        suggested_models: &[],
        catalog_refresh: false,
    },
    AdapterModelInfo {
        adapter: crate::talk::AdapterKind::Gemini,
        default_model_args: Some(&["-m", "{model}"]),
        suggested_models: &[],
        catalog_refresh: false,
    },
];

/// The row of `adapter` in [`ADAPTER_MODEL_TABLE`].
pub fn model_info(adapter: crate::talk::AdapterKind) -> &'static AdapterModelInfo {
    ADAPTER_MODEL_TABLE
        .iter()
        .find(|r| r.adapter == adapter)
        .unwrap_or(&ADAPTER_MODEL_TABLE[0])
}

/// The built-in `modelArgs` template of `adapter` (**unverified**), if it has one.
pub fn default_model_args(adapter: crate::talk::AdapterKind) -> Option<Vec<String>> {
    model_info(adapter)
        .default_model_args
        .map(|t| t.iter().map(|s| (*s).to_owned()).collect())
}

// ---------------------------------------------------------------------------------------------
// Change rule (§3.3)

str_enum! {
    /// One way an update does not only narrow the profile (see [`exec_loosenings`]). The strings
    /// are what the PC tools and the admin protocol show and send back as "confirmed".
    ExecLoosening {
        NameChanged => "name_changed",
        ClassChanged => "class_changed",
        /// Another requested or canonical path.
        PathChanged => "path_changed",
        /// Another hash, size or file identity of the executable.
        FileChanged => "file_changed",
        /// An entry file added, removed or with another hash.
        EntryFilesChanged => "entry_files_changed",
        ArgsChanged => "args_changed",
        /// Resume argv added, removed or changed.
        ResumeArgsChanged => "resume_args_changed",
        /// A folder that was not a choice before.
        CwdAdded => "cwd_added",
        /// The remaining folders are in another order (an index now names another folder).
        CwdReordered => "cwd_reordered",
        /// A folder was removed from the middle or the front: the folders after it keep their
        /// order, but their index now names another folder than the one a phone remembers.
        /// Removing only the last folders is a plain narrowing.
        CwdIndexShifted => "cwd_index_shifted",
        /// An `env.set` entry added, removed or with another value.
        EnvSetChanged => "env_set_changed",
        /// An `env.pass` name that was not passed before.
        EnvPassAdded => "env_pass_added",
        AccessChanged => "access_changed",
        ConverterChanged => "converter_changed",
        /// Allow answers no longer need a signature.
        SignAllowOff => "sign_allow_off",
        /// Detectors switched on.
        DetectorsOn => "detectors_on",
        InteractionTtlChanged => "interaction_ttl_changed",
        ReadinessChanged => "readiness_changed",
        PtyDefaultChanged => "pty_default_changed",
    }
}

/// **The one rule** of what an update loosens, shared by the daemon and the PC tools (which
/// show each item and ask for a typed word). Empty exactly when the update only narrows:
/// everything as before, except that folders are removed **from the end** (every kept folder
/// keeps its index; a removal that shifts an index is [`ExecLoosening::CwdIndexShifted`]),
/// `env.pass` names are removed, `signAllow` goes on, or detectors go off. Anything else that
/// differs is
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
        } else if positions.iter().enumerate().any(|(i, p)| i != *p) {
            // Order kept, but something before a kept folder was removed: its index moved. Only
            // a removal at the end leaves every kept folder at its old index.
            out.push(L::CwdIndexShifted);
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
// Vendor self-update (SEC-PROF-11, owner decision 2026-12-10)

/// The reasons a vendor's own update explains: the file at the approved path is another one now.
/// Never [`ReapprovalReason::SetIdBit`] or [`ReapprovalReason::StoredDigestMismatch`].
pub const VENDOR_UPDATE_REASONS: [ReapprovalReason; 4] = [
    ReapprovalReason::FileHashMismatch,
    ReapprovalReason::CanonicalPathChanged,
    ReapprovalReason::EntryFileHashMismatch,
    ReapprovalReason::FileIdChanged,
];

/// Why a changed profile is **not** re-approved by itself ([`vendor_update_check`]): it stays
/// `needs_reapproval` for the PC owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorUpdateRefusal {
    /// A shell (before or after): never.
    Shell,
    /// Disabled, or needing the PC for a reason an update does not explain.
    State,
    /// Something but the measured file identity differs (requested path, arguments, folders,
    /// environment, policies, the number of entry files, ...).
    Content,
    /// A file is not below the owner's home folder, before or after.
    OutsideHome,
    /// The file is somewhere else than an update of the same install puts it.
    Moved,
    /// The home folder is not one: fewer than two components below the root or drive
    /// (`C:\`, `C:\Users`, `/`, `/home`). The rule is off.
    Home,
    /// A file is below `AppData\LocalLow` (any case), which low-integrity processes can write.
    LowIntegrity,
}

/// Components of a path of either form (`\` and `/`), without empty ones.
fn path_parts(p: &str) -> Vec<&str> {
    p.split(['\\', '/']).filter(|c| !c.is_empty()).collect()
}

/// How many components `home` has below its root: without a `\\?\` or `\\.\` prefix, a drive
/// (`C:`), or the server and share of a UNC path (`\\server\share`, `\\?\UNC\server\share`).
fn home_depth(home: &str) -> usize {
    let mut parts = path_parts(home);
    let verbatim = matches!(parts.first(), Some(&"?" | &"."))
        && (home.starts_with(r"\\") || home.starts_with("//"));
    if verbatim {
        parts.remove(0);
    }
    let unc = if verbatim {
        parts.first().is_some_and(|c| c.eq_ignore_ascii_case("UNC"))
    } else {
        home.starts_with(r"\\") || home.starts_with("//")
    };
    let skip = if unc {
        // `UNC` (verbatim only), server, share.
        usize::from(verbatim) + 2
    } else {
        let drive = parts.first().is_some_and(|c| c.len() == 2 && c.ends_with(':'));
        usize::from(drive)
    };
    parts.len().saturating_sub(skip)
}

/// A path below `AppData\LocalLow` (components, any case).
fn in_local_low(parts: &[&str]) -> bool {
    parts
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("AppData") && w[1].eq_ignore_ascii_case("LocalLow"))
}

/// A folder name that a vendor's release layout uses: a digit first, after an optional `v`
/// (`0.175.0-x86_64-pc-windows-msvc`, `2.1.341`, `v1.2.3`).
fn version_like(name: &str) -> bool {
    let n = name
        .strip_prefix('v')
        .or_else(|| name.strip_prefix('V'))
        .unwrap_or(name);
    n.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// The extension of a file name, lowercase (`""`: none). A suffix without an ASCII letter is
/// part of a version, not an extension (`2.1.341`: none).
fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .filter(|(_, e)| e.bytes().any(|b| b.is_ascii_alphabetic()))
        .map_or(String::new(), |(_, e)| e.to_ascii_lowercase())
}

/// `new` is where an update of the install at `old` puts the file: both below `home`, the same
/// depth, and at most one component different, which is either
/// - the file name (an update in place, in the same folder), with the same extension, or
/// - one version folder below a vendor folder that is itself below `home`, both names
///   [`version_like`], every other component (the file name too) the same
///   (`…\.codex\packages\standalone\releases\<version>\bin\codex.exe`).
///
/// The paths are canonical (links resolved by `bridge_os::exe_identity`), so a link that points
/// elsewhere shows as a path that fails this rule.
fn same_install(old: &str, new: &str, home: &[&str]) -> Result<(), VendorUpdateRefusal> {
    let (o, n) = (path_parts(old), path_parts(new));
    let below = |c: &[&str]| {
        c.len() > home.len()
            && c[..home.len()] == *home
            && c.iter().all(|x| *x != "." && *x != "..")
    };
    if home.is_empty() || !below(&o) || !below(&n) {
        return Err(VendorUpdateRefusal::OutsideHome);
    }
    if in_local_low(&o) || in_local_low(&n) {
        return Err(VendorUpdateRefusal::LowIntegrity);
    }
    if o.len() != n.len() {
        return Err(VendorUpdateRefusal::Moved);
    }
    let diffs: Vec<usize> = (home.len()..o.len()).filter(|&i| o[i] != n[i]).collect();
    let last = o.len() - 1;
    match diffs.as_slice() {
        [] => Ok(()),
        [i] if *i == last && extension(o[last]) == extension(n[last]) => Ok(()),
        [i] if *i != last && *i > home.len() && version_like(o[*i]) && version_like(n[*i]) => {
            Ok(())
        }
        _ => Err(VendorUpdateRefusal::Moved),
    }
}

/// Whether `new` (the profile's stored paths measured again) is `old` changed **only** by the
/// vendor's own updater (owner decision 2026-12-10, SEC-PROF-11), so that it may be approved
/// again without the owner's word:
/// - a CLI profile, before and after (a shell never);
/// - `approved`, or `needs_reapproval` only for [`VENDOR_UPDATE_REASONS`];
/// - everything but the measured identity the same: the requested path, arguments, folders,
///   environment, policies and the number of entry files;
/// - `home` (the owner's home folder in the same canonical form as the stored paths) has at
///   least two components below its root or drive (`C:\Users\me`, `/home/me`);
/// - the executable's canonical path and each entry file's path pass [`same_install`] below
///   `home`, none of them below `AppData\LocalLow`.
///
/// Pure: the caller measured `new` on open handles (regular file, not setuid, the Unix owner and
/// mode rules) and re-checks this under its change lock.
pub fn vendor_update_check(
    old: &ExecProfileSpec,
    state: &ExecProfileState,
    new: &ExecProfileSpec,
    home: &str,
) -> Result<(), VendorUpdateRefusal> {
    if old.class != ExecClass::Cli || new.class != ExecClass::Cli {
        return Err(VendorUpdateRefusal::Shell);
    }
    match state {
        ExecProfileState::Approved => {}
        ExecProfileState::NeedsReapproval(r)
            if r.iter().all(|x| VENDOR_UPDATE_REASONS.contains(x)) => {}
        _ => return Err(VendorUpdateRefusal::State),
    }
    if old.entry_files.len() != new.entry_files.len() {
        return Err(VendorUpdateRefusal::Content);
    }
    // `new` with the old identity values must be `old` exactly.
    let mut same = new.clone();
    same.canonical_path.clone_from(&old.canonical_path);
    same.file_sha256 = old.file_sha256;
    same.file_size = old.file_size;
    same.file_id = old.file_id;
    for (s, o) in same.entry_files.iter_mut().zip(&old.entry_files) {
        s.path.clone_from(&o.path);
        s.sha256 = o.sha256;
    }
    if same != *old {
        return Err(VendorUpdateRefusal::Content);
    }
    // A drive, `/` or `C:\Users` alone is no home folder (an odd `USERPROFILE`/`HOME`).
    if home_depth(home) < 2 {
        return Err(VendorUpdateRefusal::Home);
    }
    let home = path_parts(home);
    same_install(&old.canonical_path, &new.canonical_path, &home)?;
    for (o, n) in old.entry_files.iter().zip(&new.entry_files) {
        same_install(&o.path, &n.path, &home)?;
    }
    Ok(())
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
            cwd_labels: Vec::new(),
        })
    }

    /// Profiles that are not disabled (the ones [`MAX_EXEC_PROFILES`] limits).
    fn active_count(&self) -> usize {
        self.profiles
            .values()
            .filter(|p| p.state != ExecProfileState::Disabled)
            .count()
    }

    /// PC only. Register a new, approved profile; returns its new stable `profileId`.
    /// `id_in_use` must answer whether a connection profile already has an id.
    pub fn create(
        &mut self,
        spec: ExecProfileSpec,
        id_in_use: impl Fn(&str) -> bool,
    ) -> Result<String, RoomError> {
        // Disabled profiles are final and cannot start anything: they do not count.
        if self.active_count() >= MAX_EXEC_PROFILES {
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
        if state != ExecProfileState::Disabled && self.active_count() >= MAX_EXEC_PROFILES {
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
    /// it). Every item of [`exec_loosenings`] must be listed in `confirmed_loosenings` (the PC
    /// tool showed it and the owner confirmed it); otherwise nothing changes and the result is
    /// `profile.confirmation_required`. A change that only narrows needs no confirmation. The
    /// digest changes, so outstanding challenges become stale.
    pub fn update(
        &mut self,
        id: &str,
        spec: ExecProfileSpec,
        confirmed_loosenings: &[ExecLoosening],
    ) -> Result<(), RoomError> {
        let old = self.not_disabled(id)?;
        let state = old.state.clone();
        let loosened = exec_loosenings(&old.spec, &spec);
        let labels = carry_labels(old, &spec);
        let mut p = Self::build(id, spec, state)?;
        if loosened.iter().any(|l| !confirmed_loosenings.contains(l)) {
            return Err(RoomError::ProfileConfirmationRequired);
        }
        p.cwd_labels = labels;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. The owner approved this spec (typically with newly measured identity values,
    /// after seeing old and new): replace the content and set `approved`.
    pub fn reapprove(&mut self, id: &str, spec: ExecProfileSpec) -> Result<(), RoomError> {
        let labels = carry_labels(self.not_disabled(id)?, &spec);
        let mut p = Self::build(id, spec, ExecProfileState::Approved)?;
        p.cwd_labels = labels;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. Replace the folder labels of a profile that is not disabled ([`check_cwd_labels`];
    /// trailing `""` are dropped). Display only: the spec, the digest and the state stay as they
    /// are, so no approval is needed and no challenge becomes stale. Also used to restore stored
    /// labels at start.
    pub fn set_cwd_labels(&mut self, id: &str, labels: Vec<String>) -> Result<(), RoomError> {
        let slots = self.not_disabled(id)?.spec.cwd_choices.len();
        check_cwd_labels(&labels, slots)?;
        let p = self
            .profiles
            .get_mut(id)
            .ok_or(RoomError::ProfileNotFound)?;
        p.cwd_labels = trim_labels(labels);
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
    ///
    /// **S6 required:** (a) `exec_apply` must end running AI sessions on disable, update,
    /// reapprove and mark; (b) an `Approved` profile that was restored at start must still be
    /// checked right before the start (`open_and_hash`, `open_entry_file`, `snapshot_of`: size and
    /// file ID); passing `startable` alone is never enough to run it.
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
pub(crate) mod tests {
    use super::*;

    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];

    pub(crate) fn win_spec() -> ExecProfileSpec {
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
            // Release tails, more shells, launchers, script hosts.
            ("/usr/bin/pwsh-preview", NameKind::Shell),
            (r"C:\p\pwsh-preview.exe", NameKind::Shell),
            ("/opt/microsoft/powershell/7-preview/pwsh", NameKind::Shell),
            ("/usr/bin/pwsh-7-rc1", NameKind::Shell),
            ("/bin/rbash", NameKind::Shell),
            ("/bin/ash", NameKind::Shell),
            ("/bin/mksh", NameKind::Shell),
            ("/bin/oksh", NameKind::Shell),
            ("/bin/yash", NameKind::Shell),
            ("/usr/bin/elvish", NameKind::Shell),
            ("/usr/bin/xonsh", NameKind::Shell),
            (
                r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\wt.exe",
                NameKind::Shell,
            ),
            (r"C:\x\ubuntu.exe", NameKind::Shell),
            (r"C:\x\ubuntu2204.exe", NameKind::Shell),
            (r"C:\x\Ubuntu-22.04.exe", NameKind::Shell),
            (r"C:\x\debian.exe", NameKind::Shell),
            (r"C:\x\kali.exe", NameKind::Shell),
            (r"C:\x\opensuse.exe", NameKind::Shell),
            (r"C:\x\sles.exe", NameKind::Shell),
            (r"C:\x\oracle.exe", NameKind::Shell),
            (r"C:\Windows\System32\mshta.exe", NameKind::Shell),
            (r"C:\Windows\System32\wscript.exe", NameKind::Shell),
            (r"C:\Windows\System32\cscript.exe", NameKind::Shell),
            // Command wrappers count as shells.
            ("/usr/bin/env", NameKind::Shell),
            ("/usr/bin/xargs", NameKind::Shell),
            ("/usr/bin/ssh", NameKind::Shell),
            ("/usr/bin/nsenter", NameKind::Shell),
            ("/usr/bin/script", NameKind::Shell),
            ("/usr/bin/expect", NameKind::Shell),
            ("/usr/bin/nohup", NameKind::Shell),
            ("/usr/bin/timeout", NameKind::Shell),
            ("/usr/bin/setsid", NameKind::Shell),
            ("/usr/sbin/runuser", NameKind::Shell),
            // Interpreters, prefix rule, suffix and wrapper forms.
            (r"C:\Py\pythonw.exe", NameKind::Interpreter),
            (r"C:\Windows\py.exe", NameKind::Interpreter),
            ("/usr/bin/pypy3", NameKind::Interpreter),
            ("/usr/bin/nodejs", NameKind::Interpreter),
            ("/usr/bin/nodejs20", NameKind::Interpreter),
            ("/usr/bin/ipython", NameKind::Interpreter),
            ("/usr/bin/ipython3", NameKind::Interpreter),
            ("/usr/bin/lua5.4", NameKind::Interpreter),
            ("/usr/bin/tclsh8.6", NameKind::Interpreter),
            ("/usr/bin/osascript", NameKind::Interpreter),
            ("/usr/bin/python3.12m", NameKind::Interpreter),
            ("/usr/bin/pythonw3", NameKind::Interpreter),
            ("/usr/bin/node18", NameKind::Interpreter),
            ("/opt/n/node-v18.0.0", NameKind::Interpreter),
            ("/usr/bin/python-3.12", NameKind::Interpreter),
            ("/usr/bin/python3-config", NameKind::Other),
            ("/usr/bin/nodemon", NameKind::Other),
            ("/usr/bin/pythonista", NameKind::Other),
            ("/opt/x/node.bin", NameKind::Interpreter),
            ("/opt/x/node.real", NameKind::Interpreter),
            ("/opt/x/bash.static", NameKind::Shell),
            ("/opt/x/bash.real.bin", NameKind::Shell),
            (
                "/nix/store/h-nodejs/bin/.node-wrapped",
                NameKind::Interpreter,
            ),
            ("/nix/store/h-bash/bin/.bash-wrapped", NameKind::Shell),
            ("/nix/store/h-sudo/bin/.sudo-wrapped", NameKind::Elevation),
            ("/usr/bin/sudo.bin", NameKind::Elevation),
            ("/usr/bin/environ", NameKind::Other),
            ("/usr/bin/.hidden", NameKind::Other),
        ];
        for (p, kind) in table {
            assert_eq!(name_kind(p), kind, "{p}");
        }
        assert_eq!(table_name("/usr/bin/pwsh-preview"), "pwsh");
        assert_eq!(table_name("/x/.node-wrapped"), "node");
    }

    /// Interpreter + entry file: the entry file must be the first argument.
    #[test]
    fn interpreter_entry_file_must_be_first_argument() {
        let node = |args: &[&str]| {
            with(&unix_node_spec(), |s| {
                s.args = args.iter().map(|a| (*a).to_owned()).collect();
                s.resume_args = None;
            })
        };
        let python = |args: &[&str]| {
            with(&unix_node_spec(), |s| {
                s.requested_path = "/usr/bin/python3".into();
                s.canonical_path = "/usr/bin/python3.12".into();
                s.entry_files[0].path = "/opt/x.py".into();
                s.args = args.iter().map(|a| (*a).to_owned()).collect();
                s.resume_args = None;
            })
        };
        let js = "/opt/codex/cli.js";
        let table = [
            (node(&[js]), ExecClass::Cli),
            (node(&[js, "--flag"]), ExecClass::Cli),
            (node(&["-i", js]), ExecClass::Shell),
            (node(&["-e", "code", js]), ExecClass::Shell),
            (node(&["--eval", "x", js]), ExecClass::Shell),
            (node(&["--interactive", js]), ExecClass::Shell),
            (node(&["-r", "m", js]), ExecClass::Shell),
            (node(&["--require", "m", js]), ExecClass::Shell),
            (node(&["--import", "m", js]), ExecClass::Shell),
            (node(&["-", js]), ExecClass::Shell),
            (node(&["--inspect", js]), ExecClass::Shell),
            (node(&[]), ExecClass::Shell),
            (node(&["x", js]), ExecClass::Shell),
            (python(&["/opt/x.py"]), ExecClass::Cli),
            (python(&["/opt/x.py", "-i"]), ExecClass::Cli),
            (python(&["-m", "mod"]), ExecClass::Shell),
            (python(&["-c", "print(1)"]), ExecClass::Shell),
            (python(&["-i", "/opt/x.py"]), ExecClass::Shell),
            (python(&["-m", "mod", "/opt/x.py"]), ExecClass::Shell),
        ];
        for (spec, class) in &table {
            assert_eq!(classify(spec), Ok(*class), "{:?}", spec.args);
        }
        // Resume argv follows the same rule.
        let resume = |r: &[&str]| {
            with(&unix_node_spec(), |s| {
                s.resume_args = Some(r.iter().map(|a| (*a).to_owned()).collect());
            })
        };
        assert_eq!(classify(&resume(&[js, "resume"])), Ok(ExecClass::Cli));
        assert_eq!(classify(&resume(&["-i", js])), Ok(ExecClass::Shell));
        assert_eq!(classify(&resume(&["-e", "c", js])), Ok(ExecClass::Shell));
        assert_eq!(classify(&resume(&[])), Ok(ExecClass::Shell));
        // Registering the REPL form as `cli` is refused; as `shell` it is accepted.
        let repl = node(&["-i", js]);
        assert_eq!(validate_exec_spec(&repl), Err(RoomError::Invalid));
        validate_exec_spec(&with(&repl, |s| s.class = ExecClass::Shell)).unwrap();
        validate_exec_spec(&python(&["/opt/x.py"])).unwrap();
        assert_eq!(
            validate_exec_spec(&python(&["-m", "mod"])),
            Err(RoomError::Invalid)
        );
    }

    #[test]
    fn env_deny_list() {
        let denied = [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "ld_preload",
            "LD_",
            "DYLD_INSERT_LIBRARIES",
            "dyld_library_path",
            "NODE_OPTIONS",
            "node_options",
            "NODE_PATH",
            "PYTHONPATH",
            "PythonStartup",
            "PYTHONHOME",
            "PERL5OPT",
            "PERL5LIB",
            "RUBYOPT",
            "RUBYLIB",
            "BASH_ENV",
            "ENV",
            "env",
            "PROMPT_COMMAND",
            "PATHEXT",
            "PathExt",
            "COMSPEC",
            "ComSpec",
            "IFS",
            "PS4",
            "PATH",
            "Path",
        ];
        let w = win_spec();
        for n in denied {
            let set = with(&w, |x| {
                x.env_pass.clear();
                x.env_set = vec![EnvVar {
                    name: n.to_owned(),
                    value: "1".into(),
                }];
            });
            assert_eq!(validate_exec_spec(&set), Err(RoomError::Invalid), "set {n}");
            let pass = with(&w, |x| x.env_pass = vec![n.to_owned()]);
            assert_eq!(
                validate_exec_spec(&pass),
                Err(RoomError::Invalid),
                "pass {n}"
            );
        }
        // Near misses are fine.
        for n in [
            "LDX",
            "LD",
            "DYLD",
            "NODE_ENV",
            "PYTHONUNBUFFERED",
            "ENVIRON",
            "PS1",
            "MYPATH",
        ] {
            let pass = with(&w, |x| x.env_pass = vec![n.to_owned()]);
            validate_exec_spec(&pass).unwrap_or_else(|e| panic!("{n}: {e}"));
        }
        // `check_env_name` itself still accepts base-environment names (PATH, ComSpec, ...).
        for n in DEFAULT_ENV_WINDOWS.iter().chain(DEFAULT_ENV_UNIX.iter()) {
            assert!(check_env_name(n).is_ok(), "{n}");
        }
        assert_eq!(DENIED_ENV_NAMES.last(), Some(&"DYLD_"));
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

    /// A profile without working folders (the group chat needs none) validates, and its digest
    /// is the count 0 with no entries: deterministic, and not the digest of any folder list.
    #[test]
    fn profile_without_folders_validates_and_digests_stably() {
        for base in [win_spec(), unix_node_spec()] {
            let bare = with(&base, |s| s.cwd_choices.clear());
            validate_exec_spec(&bare).unwrap();
            let d = exec_profile_digest("exec-1", &bare).unwrap();
            assert_eq!(d, exec_profile_digest("exec-1", &bare.clone()).unwrap());
            assert_ne!(d, exec_profile_digest("exec-1", &base).unwrap());
        }
        let bare = with(&unix_node_spec(), |s| s.cwd_choices.clear());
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
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, &0u32.to_be_bytes());
        lp(&mut m, b"workdir");
        lp(&mut m, b"universal");
        lp(&mut m, &[1]);
        lp(&mut m, b"basic");
        lp(&mut m, &300u32.to_be_bytes());
        lp(&mut m, b"first_output");
        assert_eq!(exec_profile_digest("exec-2", &bare).unwrap(), sha256(&m));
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

    /// SEC-TALK-12: the default agent content leaves the digest exactly as it was (the fixed
    /// vectors hold); `cwdPolicy`, `model` and `modelArgs` are each inside it; the extension is
    /// the bytes written out by hand.
    #[test]
    fn sec_talk_12_digest_membership() {
        let spec = win_spec();
        let plain = exec_profile_digest("exec-1", &spec).unwrap();
        let ext = |c: &ExecAgentContent| exec_profile_digest_ext("exec-1", &spec, c).unwrap();
        assert_eq!(ext(&ExecAgentContent::default()), plain);
        let root = ExecAgentContent {
            cwd_policy: CwdPolicy::Root,
            ..ExecAgentContent::default()
        };
        let model = |m: &str, t: &[&str]| ExecAgentContent {
            model: Some(m.into()),
            model_args: Some(t.iter().map(|s| (*s).to_owned()).collect()),
            ..ExecAgentContent::default()
        };
        let all = [
            plain,
            ext(&root),
            ext(&model("m-1", &["--model", "{model}"])),
            ext(&model("m-2", &["--model", "{model}"])),
            ext(&model("m-1", &["--quiet", "--model={model}"])),
            ext(&ExecAgentContent {
                model_args: Some(vec!["-m".into(), "{model}".into()]),
                ..ExecAgentContent::default()
            }),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[..i] {
                assert_ne!(a, b, "{i}");
            }
        }
        let mut m = digest_input("exec-1", &spec).unwrap();
        lp(&mut m, b"agettalk-exec-agent-v1");
        lp(&mut m, b"root");
        lp(&mut m, &[1]);
        lp(&mut m, b"m-1");
        lp(&mut m, &[1]);
        lp(&mut m, &2u32.to_be_bytes());
        lp(&mut m, b"--model");
        lp(&mut m, b"{model}");
        let c = ExecAgentContent {
            cwd_policy: CwdPolicy::Root,
            ..model("m-1", &["--model", "{model}"])
        };
        assert_eq!(ext(&c), sha256(&m));
        // A model without a template can't be bound.
        let bare = ExecAgentContent {
            model: Some("m-1".into()),
            ..ExecAgentContent::default()
        };
        assert!(exec_profile_digest_ext("exec-1", &spec, &bare).is_err());
        assert_eq!(CwdPolicy::default(), CwdPolicy::Choices);
        assert_eq!(CwdPolicy::parse("root"), Ok(CwdPolicy::Root));
        assert!(CwdPolicy::parse("Root").is_err());
    }

    /// The MCP permission: off by default (the default content keeps the plain digest and the
    /// fixed vectors); set, it is inside the digest as a piece of its own after the agent part
    /// (content without it keeps its digest); a stored legacy `rw: false` keeps its own digest but
    /// means the same as `on`; `rw` without `on` (or `on: false` at all: off is `None`) is
    /// refused.
    #[test]
    fn mcp_access_is_inside_the_digest_only_when_set() {
        let spec = win_spec();
        let plain = exec_profile_digest("exec-1", &spec).unwrap();
        let ext = |c: &ExecAgentContent| exec_profile_digest_ext("exec-1", &spec, c).unwrap();
        assert_eq!(ExecAgentContent::default().mcp, None);
        assert_eq!(ext(&ExecAgentContent::default()), plain);
        // Stored before 2026-12-10 (the read-only mode is gone).
        let ro = ExecAgentContent {
            mcp: Some(McpAccess {
                on: true,
                rw: false,
                browser: false,
                desktop: false,
            }),
            ..ExecAgentContent::default()
        };
        let rw = ExecAgentContent {
            mcp: Some(McpAccess::RW),
            ..ExecAgentContent::default()
        };
        assert_ne!(ext(&ro), plain);
        assert_ne!(ext(&rw), plain);
        assert_ne!(ext(&ro), ext(&rw));
        assert!(ro.mcp_on() && rw.mcp_on());
        assert_eq!(mcp_level(ro.mcp), mcp_level(rw.mcp), "rw does not count");
        assert!(!ExecAgentContent::default().mcp_on());

        // The bytes by hand: the agent part as before, then the MCP piece.
        let root_model = ExecAgentContent {
            cwd_policy: CwdPolicy::Root,
            model: Some("m-1".into()),
            model_args: Some(vec!["--model".into(), "{model}".into()]),
            mcp: None,
        };
        let mut m = digest_input("exec-1", &spec).unwrap();
        lp(&mut m, b"agettalk-exec-agent-v1");
        lp(&mut m, b"root");
        lp(&mut m, &[1]);
        lp(&mut m, b"m-1");
        lp(&mut m, &[1]);
        lp(&mut m, &2u32.to_be_bytes());
        lp(&mut m, b"--model");
        lp(&mut m, b"{model}");
        // Without `mcp`: exactly the digest it had before `mcp` existed.
        assert_eq!(ext(&root_model), sha256(&m));
        lp(&mut m, b"agettalk-exec-mcp-v1");
        lp(&mut m, &[1]);
        lp(&mut m, &[1]);
        let with_rw = ExecAgentContent {
            mcp: Some(McpAccess::RW),
            ..root_model.clone()
        };
        assert_eq!(ext(&with_rw), sha256(&m));

        // Only MCP set: the agent part with its defaults, then the piece.
        let mut m = digest_input("exec-1", &spec).unwrap();
        lp(&mut m, b"agettalk-exec-agent-v1");
        lp(&mut m, b"choices");
        lp(&mut m, &[0]);
        lp(&mut m, &[0]);
        lp(&mut m, b"agettalk-exec-mcp-v1");
        lp(&mut m, &[1]);
        lp(&mut m, &[0]);
        assert_eq!(ext(&ro), sha256(&m));

        // One form: off is `None`; rw needs on.
        for bad in [
            McpAccess {
                on: false,
                rw: true,
                browser: false,
                desktop: false,
            },
            McpAccess {
                on: false,
                rw: false,
                browser: false,
                desktop: false,
            },
        ] {
            let c = ExecAgentContent {
                mcp: Some(bad),
                ..ExecAgentContent::default()
            };
            assert_eq!(check_agent_content(&c), Err(RoomError::Invalid), "{bad:?}");
            assert!(exec_profile_digest_ext("exec-1", &spec, &c).is_err());
            assert!(effective_argv(&[], &c).is_err());
        }
        assert_eq!(mcp_level(None), 0);
        assert_eq!(mcp_level(ro.mcp), 1);
        assert_eq!(mcp_level(Some(McpAccess::RW)), 1);
        assert_eq!(
            mcp_level(Some(McpAccess {
                on: false,
                rw: true,
                browser: false,
                desktop: false,
            })),
            0
        );
    }

    /// `mcp.browser`: inside the digest only when set (a profile with MCP but no browser keeps
    /// its digest), level 2 (switching it on loosens: reapproval), needs `on`.
    #[test]
    fn mcp_browser_is_inside_the_digest_only_when_set() {
        let spec = win_spec();
        let ext = |c: &ExecAgentContent| exec_profile_digest_ext("exec-1", &spec, c).unwrap();
        let rw = ExecAgentContent {
            mcp: Some(McpAccess::RW),
            ..ExecAgentContent::default()
        };
        let br = ExecAgentContent {
            mcp: Some(McpAccess::RW_BROWSER),
            ..ExecAgentContent::default()
        };
        // Without the browser: exactly the bytes from before it existed.
        let mut m = digest_input("exec-1", &spec).unwrap();
        lp(&mut m, b"agettalk-exec-agent-v1");
        lp(&mut m, b"choices");
        lp(&mut m, &[0]);
        lp(&mut m, &[0]);
        lp(&mut m, b"agettalk-exec-mcp-v1");
        lp(&mut m, &[1]);
        lp(&mut m, &[1]);
        assert_eq!(ext(&rw), sha256(&m));
        lp(&mut m, b"agettalk-exec-browser-v1");
        lp(&mut m, &[1]);
        assert_eq!(ext(&br), sha256(&m));
        assert!(br.browser_on() && br.mcp_on());
        assert!(!rw.browser_on());
        assert_eq!(mcp_level(br.mcp), 2);
        assert!(mcp_level(br.mcp) > mcp_level(rw.mcp));
        let bad = ExecAgentContent {
            mcp: Some(McpAccess {
                on: false,
                rw: false,
                browser: true,
                desktop: false,
            }),
            ..ExecAgentContent::default()
        };
        assert_eq!(check_agent_content(&bad), Err(RoomError::Invalid));
        assert_eq!(mcp_level(bad.mcp), 0);
    }

    /// `mcp.desktop`: inside the digest after the browser's piece, only when set; adding it is
    /// never tightening.
    #[test]
    fn mcp_desktop_is_inside_the_digest_only_when_set() {
        let spec = win_spec();
        let ext = |c: &ExecAgentContent| exec_profile_digest_ext("exec-1", &spec, c).unwrap();
        let with = |browser, desktop| ExecAgentContent {
            mcp: Some(McpAccess {
                on: true,
                rw: true,
                browser,
                desktop,
            }),
            ..ExecAgentContent::default()
        };
        let mut m = digest_input("exec-1", &spec).unwrap();
        lp(&mut m, b"agettalk-exec-agent-v1");
        lp(&mut m, b"choices");
        lp(&mut m, &[0]);
        lp(&mut m, &[0]);
        lp(&mut m, b"agettalk-exec-mcp-v1");
        lp(&mut m, &[1]);
        lp(&mut m, &[1]);
        let mut d = m.clone();
        lp(&mut d, b"agettalk-exec-desktop-v1");
        lp(&mut d, &[1]);
        assert_eq!(ext(&with(false, true)), sha256(&d));
        lp(&mut m, b"agettalk-exec-browser-v1");
        lp(&mut m, &[1]);
        lp(&mut m, b"agettalk-exec-desktop-v1");
        lp(&mut m, &[1]);
        assert_eq!(ext(&with(true, true)), sha256(&m));
        assert!(with(false, true).desktop_on() && !with(true, false).desktop_on());
        // Tightening only when nothing is added.
        let (b, dk, both) = (with(true, false).mcp, with(false, true).mcp, with(true, true).mcp);
        assert!(!mcp_within(dk, b) && !mcp_within(b, dk));
        assert!(mcp_within(b, both) && mcp_within(dk, both) && mcp_within(None, dk));
        assert!(!mcp_within(dk, None));
        assert_eq!(
            [mcp_word(None), mcp_word(b), mcp_word(dk), mcp_word(both)],
            ["off", "browser", "desktop", "browser-desktop"]
        );
    }

    #[test]
    fn model_names_and_templates_are_checked() {
        let longest = "m".repeat(64);
        let too_long = "m".repeat(65);
        for ok in [
            "a",
            "1",
            "model-1.5",
            "vendor/model:tag",
            "x@latest",
            "gpt-5.1",
            "a.b.c",
            longest.as_str(),
        ] {
            assert_eq!(validate_model(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "a b",
            "a;b",
            "a$b",
            "'a'",
            "a\nb",
            "모델",
            // B4: never an option, a dot or path start, or a step up.
            "-m",
            "--model",
            ".hidden",
            "/abs",
            "_x",
            "@x",
            ":x",
            "a..b",
            "a/../b",
            "..",
            too_long.as_str(),
        ] {
            assert!(validate_model(bad).is_err(), "{bad:?}");
        }
        let t = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for ok in [
            t(&["--model", "{model}"]),
            t(&["-m", "{model}"]),
            t(&["-m", "{model}", "--x", "y"]),
            t(&["--quiet", "--model={model}"]),
            t(&["-q", "-m={model}"]),
            t(&["--x", "y", "--model", "{model}"]),
        ] {
            assert_eq!(check_model_args(&ok), Ok(()), "{ok:?}");
        }
        for bad in [
            t(&[]),
            t(&["--model"]),
            t(&["{model}", "{model}"]),
            t(&["--m={model}{model}"]),
            t(&["a", "b", "c", "d", "{model}"]),
            t(&["", "{model}"]),
            t(&["-m\t", "{model}"]),
            vec![format!("{{model}}{}", "x".repeat(58))],
            // B4: the placeholder alone, or first, or as an operand.
            t(&["{model}"]),
            t(&["--model={model}"]),
            t(&["{model}", "--x"]),
            t(&["run", "{model}"]),
            t(&["-m", "x", "{model}"]),
            // After a flag that already has its value.
            t(&["--model=x", "{model}"]),
            // Not after `=`, or not the tail.
            t(&["--x", "--model{model}"]),
            t(&["--x", "--model={model}x"]),
            t(&["--x", "m={model}"]),
            t(&["--x", "{model}=1"]),
            // The end of the options.
            t(&["--", "{model}"]),
            t(&["-m", "{model}", "--"]),
            t(&["--x", "--", "--model={model}"]),
        ] {
            assert!(check_model_args(&bad).is_err(), "{bad:?}");
        }
    }

    /// The model goes into the argv only when it is set, as array elements (no shell).
    #[test]
    fn effective_argv_adds_the_model_only_when_set() {
        let base = vec!["--verbose".to_string()];
        let none = ExecAgentContent {
            model_args: Some(vec!["--model".into(), "{model}".into()]),
            ..ExecAgentContent::default()
        };
        assert_eq!(effective_argv(&base, &none), Ok(base.clone()));
        assert_eq!(
            effective_argv(&base, &ExecAgentContent::default()),
            Ok(base.clone())
        );
        let set = ExecAgentContent {
            model: Some("m-1".into()),
            ..none.clone()
        };
        assert_eq!(
            effective_argv(&base, &set).unwrap(),
            ["--verbose", "--model", "m-1"]
        );
        let inline = ExecAgentContent {
            model: Some("m-1".into()),
            model_args: Some(vec!["-q".into(), "--model={model}".into()]),
            ..ExecAgentContent::default()
        };
        assert_eq!(effective_argv(&[], &inline).unwrap(), ["-q", "--model=m-1"]);
    }

    /// B4: refused, never built without the model: a name or template the rules refuse (checked
    /// again here, whatever was stored), and a model after a `--` in the base args.
    #[test]
    fn effective_argv_refuses_what_the_rules_refuse() {
        let base = vec!["--verbose".to_string()];
        let with = |m: &str, t: &[&str]| ExecAgentContent {
            model: Some(m.into()),
            model_args: Some(t.iter().map(|s| (*s).to_owned()).collect()),
            ..ExecAgentContent::default()
        };
        for bad in [
            with("m-1; rm -rf", &["--model", "{model}"]),
            with("-x", &["--model", "{model}"]),
            with("m-1", &["{model}"]),
            with("m-1", &["--model", "{model}", "--"]),
        ] {
            assert_eq!(
                effective_argv(&base, &bad),
                Err(RoomError::Invalid),
                "{bad:?}"
            );
        }
        let dashes = vec!["--verbose".to_string(), "--".into(), "prompt".into()];
        assert_eq!(
            effective_argv(&dashes, &with("m-1", &["--model", "{model}"])),
            Err(RoomError::Invalid)
        );
        // Without a model the base stays as it is, `--` included.
        assert_eq!(
            effective_argv(&dashes, &ExecAgentContent::default()),
            Ok(dashes.clone())
        );
    }

    /// The table has one row per adapter kind, in order; its values are the owner's unverified
    /// defaults; no model name is shipped, and no adapter may refresh its list by running a CLI.
    #[test]
    fn the_adapter_model_table_defaults() {
        use crate::talk::AdapterKind;
        for (row, kind) in ADAPTER_MODEL_TABLE.iter().zip(AdapterKind::ALL) {
            assert_eq!(row.adapter, kind);
            assert!(row.suggested_models.is_empty(), "{kind:?}");
            assert!(!row.catalog_refresh, "{kind:?}");
            if let Some(t) = default_model_args(kind) {
                assert_eq!(check_model_args(&t), Ok(()), "{kind:?}");
            }
        }
        assert_eq!(default_model_args(AdapterKind::Generic), None);
        assert_eq!(
            default_model_args(AdapterKind::Claude),
            Some(vec!["--model".to_string(), "{model}".to_string()])
        );
        for k in [AdapterKind::Codex, AdapterKind::Gemini] {
            assert_eq!(
                default_model_args(k),
                Some(vec!["-m".to_string(), "{model}".to_string()])
            );
        }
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
        // Folders may only be cut from the end: every kept folder keeps its index.
        let cwd_prefix = new.cwd_choices.len() <= old.cwd_choices.len()
            && old.cwd_choices[..new.cwd_choices.len()] == new.cwd_choices[..];
        rest_same
            && cwd_prefix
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
            // Narrowing only. Folders only from the end.
            (
                with(&base, |s| {
                    s.cwd_choices.pop();
                }),
                vec![],
            ),
            (with(&base, |s| s.cwd_choices.truncate(1)), vec![]),
            // A folder removed in the middle or at the front shifts the indexes after it.
            (
                with(&base, |s| {
                    s.cwd_choices.remove(1);
                }),
                vec![L::CwdIndexShifted],
            ),
            (
                with(&base, |s| {
                    s.cwd_choices.remove(0);
                }),
                vec![L::CwdIndexShifted],
            ),
            (
                with(&base, |s| {
                    s.cwd_choices.remove(0);
                    s.cwd_choices.remove(0);
                }),
                vec![L::CwdIndexShifted],
            ),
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
        // Several removals: from the end only is narrowing; any gap before a kept folder is not.
        let wide = with(&base, |s| s.cwd_choices.push(r"D:\work\d".into()));
        let tail2 = with(&wide, |s| s.cwd_choices.truncate(2));
        assert!(exec_loosenings(&wide, &tail2).is_empty());
        let gap = with(&wide, |s| {
            s.cwd_choices.remove(2);
        });
        assert_eq!(exec_loosenings(&wide, &gap), vec![L::CwdIndexShifted]);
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
        reg.update(&id, narrowed.clone(), &[]).unwrap();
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
        let bad = with(&win_spec(), |s| s.cwd_choices = vec!["work".into()]);
        assert_eq!(reg.update(&id, bad.clone(), &[]), Err(RoomError::Invalid));
        assert_eq!(reg.reapprove(&id, bad), Err(RoomError::Invalid));
        assert_eq!(reg.current_digest(&id), Some(d1));
        assert_eq!(reg.mark_needs_reapproval(&id, &[]), Err(RoomError::Invalid));
        assert_eq!(reg.get(&id).unwrap().state(), &ExecProfileState::Approved);

        // Disabled is final.
        reg.disable(&id).unwrap();
        assert_eq!(reg.startable(&id).unwrap_err(), RoomError::ProfileNotFound);
        assert_eq!(reg.current_digest(&id), None);
        assert_eq!(
            reg.update(&id, win_spec(), &[]),
            Err(RoomError::ProfileNotFound)
        );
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
    fn update_needs_confirmation_of_every_loosening() {
        use ExecLoosening as L;
        let mut reg = ExecProfileRegistry::new();
        let base = with(&win_spec(), |s| s.approval.sign_allow = false);
        let id = reg.create(base.clone(), none_in_use).unwrap();
        let d0 = reg.current_digest(&id).unwrap();
        assert_eq!(
            RoomError::ProfileConfirmationRequired.code(),
            "profile.confirmation_required"
        );

        // A loosening without confirmation changes nothing.
        let looser = with(&base, |s| s.args.push("--x".into()));
        for confirmed in [&[][..], &[L::EnvPassAdded][..], &[L::NameChanged][..]] {
            assert_eq!(
                reg.update(&id, looser.clone(), confirmed),
                Err(RoomError::ProfileConfirmationRequired),
                "{confirmed:?}"
            );
            assert_eq!(reg.get(&id).unwrap().spec(), &base);
            assert_eq!(reg.current_digest(&id), Some(d0));
        }
        // Confirmed: applied (extra confirmations do no harm).
        reg.update(&id, looser.clone(), &[L::ArgsChanged]).unwrap();
        assert_eq!(reg.get(&id).unwrap().spec(), &looser);
        assert_ne!(reg.current_digest(&id), Some(d0));

        // Several loosenings: all must be confirmed.
        let many = with(&looser, |s| {
            s.file_sha256 = H2;
            s.env_pass.push("Z".into());
        });
        assert_eq!(
            reg.update(&id, many.clone(), &[L::FileChanged]),
            Err(RoomError::ProfileConfirmationRequired)
        );
        reg.update(&id, many.clone(), &[L::EnvPassAdded, L::FileChanged])
            .unwrap();

        // Narrowing needs no confirmation: end removal, env.pass removal, signAllow on.
        let narrow = with(&many, |s| {
            s.cwd_choices.truncate(2);
            s.env_pass.pop();
            s.approval.sign_allow = true;
        });
        reg.update(&id, narrow.clone(), &[]).unwrap();
        assert_eq!(reg.get(&id).unwrap().spec(), &narrow);
        // A removal that shifts an index does.
        let shifted = with(&narrow, |s| {
            s.cwd_choices.remove(0);
        });
        assert_eq!(
            reg.update(&id, shifted.clone(), &[]),
            Err(RoomError::ProfileConfirmationRequired)
        );
        reg.update(&id, shifted, &[L::CwdIndexShifted]).unwrap();
        // An invalid spec is `invalid` even when everything is confirmed.
        let bad = with(&narrow, |s| s.cwd_choices = vec!["work".into()]);
        assert_eq!(
            reg.update(&id, bad, &[L::CwdIndexShifted, L::CwdAdded]),
            Err(RoomError::Invalid)
        );
    }

    #[test]
    fn disabled_profiles_do_not_count_toward_the_limit() {
        let mut reg = ExecProfileRegistry::new();
        let mut ids = Vec::new();
        for _ in 0..MAX_EXEC_PROFILES {
            ids.push(reg.create(win_spec(), none_in_use).unwrap());
        }
        assert_eq!(
            reg.create(win_spec(), none_in_use),
            Err(RoomError::RateLimited)
        );
        reg.disable(&ids[0]).unwrap();
        let fresh = reg.create(win_spec(), none_in_use).unwrap();
        assert!(reg.startable(&fresh).is_ok());
        assert_eq!(
            reg.create(win_spec(), none_in_use),
            Err(RoomError::RateLimited)
        );
        // Restoring a disabled profile is not limited either; an active one is.
        reg.restore(
            "exec-old",
            win_spec(),
            ExecProfileState::Disabled,
            none_in_use,
        )
        .unwrap();
        assert_eq!(
            reg.restore(
                "exec-new",
                win_spec(),
                ExecProfileState::Approved,
                none_in_use
            ),
            Err(RoomError::RateLimited)
        );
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
        let mut seen = BTreeSet::new();
        for l in ExecLoosening::ALL {
            assert_eq!(ExecLoosening::parse(l.as_str()), Ok(*l));
            assert!(seen.insert(l.as_str()), "{l:?}");
        }
        assert_eq!(ExecLoosening::ALL.len(), 19);
        assert_eq!(ExecLoosening::CwdIndexShifted.as_str(), "cwd_index_shifted");
        assert_eq!(
            ExecLoosening::parse("CwdIndexShifted"),
            Err(RoomError::Invalid)
        );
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

    /// Folder labels: the name rules, 64 bytes, nothing that looks like a path, at most one per
    /// folder.
    #[test]
    fn cwd_labels_are_checked() {
        let long_ko = "가".repeat(21);
        let long_a = "a".repeat(64);
        for ok in [
            "앱",
            "work app",
            long_ko.as_str(),
            long_a.as_str(),
            "v1.2_x-y",
        ] {
            assert_eq!(check_cwd_label(ok), Ok(()), "{ok}");
        }
        for bad in [
            String::new(),
            "  ".into(),
            "a".repeat(65),
            "가".repeat(22),
            "a/b".into(),
            r"a\b".into(),
            "C:".into(),
            "a\nb".into(),
            "a\tb".into(),
            "a\u{202E}b".into(),
            "a\u{200B}b".into(),
            "a\u{7F}".into(),
            "\u{1F600}".into(),
        ] {
            assert_eq!(check_cwd_label(&bad), Err(RoomError::Invalid), "{bad:?}");
        }
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(check_cwd_labels(&s(&["", "b", ""]), 3), Ok(()));
        assert_eq!(check_cwd_labels(&[], 1), Ok(()));
        assert_eq!(
            check_cwd_labels(&s(&["a", "b"]), 1),
            Err(RoomError::Invalid),
            "more labels than folders"
        );
        assert_eq!(
            check_cwd_labels(&s(&["", "x/y"]), 2),
            Err(RoomError::Invalid)
        );
        // No label on two folders; several "no label" are fine; nothing is normalized.
        assert_eq!(check_cwd_labels(&s(&["", "", ""]), 3), Ok(()));
        for dup in [&["앱", "앱"][..], &["앱", "", "앱"], &["", "x", "x"]] {
            assert_eq!(
                check_cwd_labels(&s(dup), 3),
                Err(RoomError::Invalid),
                "{dup:?}"
            );
        }
        assert_eq!(check_cwd_labels(&s(&["App", "app"]), 2), Ok(()));
    }

    /// Decided: the rule refuses only `/`, `\` and `:` and the name rules. Look-alikes of a path
    /// (full-width separators, `..`, a drive letter without the colon) are allowed and shown as
    /// typed; the rule is not widened to guess at them.
    #[test]
    fn cwd_labels_that_only_look_like_paths_are_allowed() {
        for ok in [
            "a／b",
            "a＼b",
            "C：",
            "C：＼Users",
            "..",
            "...",
            "D 드라이브",
            "C드라이브",
        ] {
            assert_eq!(check_cwd_label(ok), Ok(()), "{ok}");
        }
        // The ASCII forms stay refused.
        for bad in ["../", r"..\", "C:"] {
            assert_eq!(check_cwd_label(bad), Err(RoomError::Invalid), "{bad}");
        }
    }

    /// Setting labels changes neither the digest nor the state, and needs no confirmation; an
    /// update or a reapproval keeps each label with its folder.
    #[test]
    fn cwd_labels_are_display_only_and_follow_their_folder() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let mut reg = ExecProfileRegistry::new();
        let id = reg.create(win_spec(), none_in_use).unwrap();
        let digest = reg.current_digest(&id).unwrap();
        assert!(reg.get(&id).unwrap().cwd_labels().is_empty());
        assert_eq!(reg.get(&id).unwrap().cwd_label(0), None);

        // More labels than folders (three).
        assert_eq!(
            reg.set_cwd_labels(&id, s(&["앱", "", "문서", ""])),
            Err(RoomError::Invalid)
        );
        reg.set_cwd_labels(&id, s(&["앱", "", "문서"])).unwrap();
        let p = reg.get(&id).unwrap();
        assert_eq!(p.cwd_labels(), s(&["앱", "", "문서"]).as_slice());
        assert_eq!(p.cwd_label(0), Some("앱"));
        assert_eq!(p.cwd_label(1), None);
        assert_eq!(p.cwd_label(2), Some("문서"));
        assert_eq!(p.cwd_label(9), None);
        assert_eq!(*p.state(), ExecProfileState::Approved);
        assert_eq!(reg.current_digest(&id), Some(digest), "the digest stays");
        // Trailing empty labels are dropped (one form).
        reg.set_cwd_labels(&id, s(&["앱", "", ""])).unwrap();
        assert_eq!(reg.get(&id).unwrap().cwd_labels(), s(&["앱"]).as_slice());
        reg.set_cwd_labels(&id, s(&["", ""])).unwrap();
        assert!(reg.get(&id).unwrap().cwd_labels().is_empty());
        // A refused set changes nothing.
        reg.set_cwd_labels(&id, s(&["앱", "", "문서"])).unwrap();
        assert_eq!(
            reg.set_cwd_labels(&id, s(&["x:y"])),
            Err(RoomError::Invalid)
        );
        assert_eq!(reg.get(&id).unwrap().cwd_label(0), Some("앱"));

        // A profile that needs reapproval keeps that state; a reapproval keeps the labels.
        reg.mark_needs_reapproval(&id, &[ReapprovalReason::FileHashMismatch])
            .unwrap();
        reg.set_cwd_labels(&id, s(&["새 앱"])).unwrap();
        assert!(matches!(
            reg.get(&id).unwrap().state(),
            ExecProfileState::NeedsReapproval(_)
        ));
        reg.reapprove(&id, win_spec()).unwrap();
        assert_eq!(reg.get(&id).unwrap().cwd_labels(), s(&["새 앱"]).as_slice());

        // An update: the labels move with their folders (reordered, removed, added).
        reg.set_cwd_labels(&id, s(&["A", "B", "C"])).unwrap();
        let moved = with(&win_spec(), |x| {
            x.cwd_choices = vec![r"D:\work\c".into(), r"D:\new".into(), r"D:\work\a".into()];
        });
        reg.update(&id, moved, ExecLoosening::ALL).unwrap();
        assert_eq!(
            reg.get(&id).unwrap().cwd_labels(),
            s(&["C", "", "A"]).as_slice()
        );
        // Removing from the end drops the removed folder's label, and trailing "".
        let narrowed = with(reg.get(&id).unwrap().spec(), |x| x.cwd_choices.truncate(2));
        reg.update(&id, narrowed, &[]).unwrap();
        assert_eq!(reg.get(&id).unwrap().cwd_labels(), s(&["C"]).as_slice());
        assert_eq!(
            reg.get(&id).unwrap().spec().cwd_choices.len(),
            2,
            "never more labels than folders"
        );

        // A disabled or missing profile takes none.
        reg.disable(&id).unwrap();
        assert_eq!(
            reg.set_cwd_labels(&id, s(&["x"])),
            Err(RoomError::ProfileNotFound)
        );
        assert_eq!(
            reg.set_cwd_labels("exec-none", vec![]),
            Err(RoomError::ProfileNotFound)
        );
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

    // --------------------------------------------------------------- SEC-PROF-11 vendor update

    const HOME: &str = r"\\?\C:\Users\me";
    const RELEASES: &str = r"\\?\C:\Users\me\.codex\packages\standalone\releases";

    /// Codex's standalone install: the requested path in `Programs`, resolved into a release.
    fn codex(release: &str) -> ExecProfileSpec {
        ExecProfileSpec {
            name: "Codex".into(),
            requested_path: r"C:\Users\me\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe"
                .into(),
            canonical_path: format!(r"{RELEASES}\{release}\bin\codex.exe"),
            ..win_spec()
        }
    }

    /// What the updater left: another release, another file.
    fn updated(release: &str) -> ExecProfileSpec {
        ExecProfileSpec {
            file_sha256: H2,
            file_size: 4321,
            file_id: FileId::Windows {
                volume_serial: 7,
                file_id: [4; 16],
            },
            ..codex(release)
        }
    }

    const OLD: &str = "0.153.4-x86_64-pc-windows-msvc";
    const NEW: &str = "0.175.0-x86_64-pc-windows-msvc";

    fn needs(r: &[ReapprovalReason]) -> ExecProfileState {
        ExecProfileState::NeedsReapproval(r.to_vec())
    }

    #[test]
    fn sec_prof_11_vendor_update_is_accepted() {
        let old = codex(OLD);
        // A new release folder next to the old one, from `approved` or from a mark.
        for state in [
            ExecProfileState::Approved,
            needs(&[ReapprovalReason::CanonicalPathChanged]),
            needs(&VENDOR_UPDATE_REASONS),
        ] {
            assert_eq!(
                vendor_update_check(&old, &state, &updated(NEW), HOME),
                Ok(()),
                "{state:?}"
            );
        }
        // In place: the same path, another file.
        let in_place = ExecProfileSpec {
            canonical_path: old.canonical_path.clone(),
            ..updated(OLD)
        };
        let state = needs(&[ReapprovalReason::FileHashMismatch]);
        assert_eq!(vendor_update_check(&old, &state, &in_place, HOME), Ok(()));
        // In the same folder under another name (same extension), e.g. Claude's `versions\x`.
        let claude = ExecProfileSpec {
            canonical_path: r"\\?\C:\Users\me\.local\share\claude\versions\2.1.341.exe".into(),
            ..win_spec()
        };
        let next = ExecProfileSpec {
            canonical_path: r"\\?\C:\Users\me\.local\share\claude\versions\2.1.400.exe".into(),
            file_sha256: H2,
            ..claude.clone()
        };
        assert_eq!(
            vendor_update_check(&claude, &ExecProfileState::Approved, &next, HOME),
            Ok(())
        );
        // Unix form; an entry file updated in place.
        let node = ExecProfileSpec {
            canonical_path: "/home/me/.nvm/versions/node/v20.1.0/bin/node".into(),
            entry_files: vec![EntryFile {
                path: "/home/me/.npm/codex/cli.js".into(),
                sha256: H2,
            }],
            args: vec!["/home/me/.npm/codex/cli.js".into()],
            ..unix_node_spec()
        };
        let node_next = ExecProfileSpec {
            canonical_path: "/home/me/.nvm/versions/node/v22.0.0/bin/node".into(),
            entry_files: vec![EntryFile {
                path: "/home/me/.npm/codex/cli.js".into(),
                sha256: H1,
            }],
            ..node.clone()
        };
        let state = needs(&[
            ReapprovalReason::CanonicalPathChanged,
            ReapprovalReason::EntryFileHashMismatch,
        ]);
        assert_eq!(
            vendor_update_check(&node, &state, &node_next, "/home/me"),
            Ok(())
        );
    }

    #[test]
    fn sec_prof_11_anything_else_is_refused() {
        use VendorUpdateRefusal as R;
        let old = codex(OLD);
        let ok_state = needs(&[ReapprovalReason::CanonicalPathChanged]);
        let check = |new: &ExecProfileSpec| vendor_update_check(&old, &ok_state, new, HOME);
        let moved = |canonical: &str| ExecProfileSpec {
            canonical_path: canonical.to_owned(),
            ..updated(NEW)
        };
        // Another root, outside the home folder, another drive, a link to elsewhere.
        for (path, why) in [
            (
                r"\\?\C:\Users\me\.codex\packages\other\releases\0.175.0\bin\codex.exe",
                R::Moved,
            ),
            (r"\\?\C:\Users\me\Downloads\x\0.175.0\bin\codex.exe", R::Moved),
            (
                r"\\?\C:\Users\other\.codex\packages\standalone\releases\0.175.0\bin\codex.exe",
                R::OutsideHome,
            ),
            (
                r"\\?\D:\Users\me\.codex\packages\standalone\releases\0.175.0\bin\codex.exe",
                R::OutsideHome,
            ),
            (r"\\?\C:\Windows\System32\cmd.exe", R::OutsideHome),
            // Another file name in the release (`bin\evil.exe`): two components differ.
            (&format!(r"{RELEASES}\{NEW}\bin\evil.exe"), R::Moved),
            // Not a version folder.
            (&format!(r"{RELEASES}\latest-evil\bin\codex.exe"), R::Moved),
            // One level deeper or higher.
            (&format!(r"{RELEASES}\{NEW}\bin\x\codex.exe"), R::Moved),
            (&format!(r"{RELEASES}\{NEW}\codex.exe"), R::Moved),
            // In the same folder, another extension.
            (&format!(r"{RELEASES}\{OLD}\bin\codex.cmd"), R::Moved),
            (&format!(r"{RELEASES}\{NEW}\..\{OLD}\bin\codex.exe"), R::OutsideHome),
        ] {
            assert_eq!(check(&moved(path)), Err(why), "{path}");
        }
        // The requested path, an argument, a folder: not an update.
        for new in [
            with(&updated(NEW), |s| s.requested_path = r"C:\Users\me\codex.exe".into()),
            with(&updated(NEW), |s| s.args.push("--yolo".into())),
            with(&updated(NEW), |s| s.cwd_choices.push(r"D:\work\d".into())),
            with(&updated(NEW), |s| s.env_pass.push("OPENAI_API_KEY".into())),
            with(&updated(NEW), |s| {
                s.entry_files.push(EntryFile {
                    path: r"\\?\C:\Users\me\x.js".into(),
                    sha256: H1,
                })
            }),
        ] {
            assert_eq!(check(&new), Err(R::Content));
        }
        // A shell, before or after.
        let shell = with(&old, |s| s.class = ExecClass::Shell);
        assert_eq!(
            vendor_update_check(&shell, &ok_state, &updated(NEW), HOME),
            Err(R::Shell)
        );
        assert_eq!(
            check(&with(&updated(NEW), |s| s.class = ExecClass::Shell)),
            Err(R::Shell)
        );
        // A reason an update does not explain, or a disabled profile.
        for state in [
            needs(&[ReapprovalReason::SetIdBit]),
            needs(&[
                ReapprovalReason::CanonicalPathChanged,
                ReapprovalReason::StoredDigestMismatch,
            ]),
            ExecProfileState::Disabled,
        ] {
            assert_eq!(
                vendor_update_check(&old, &state, &updated(NEW), HOME),
                Err(R::State),
                "{state:?}"
            );
        }
        // A home folder that is not above the files, or none.
        for home in [r"\\?\C:\Users\other", "", r"\\?\C:\Users\me\.codex\packages\standalone\releases"] {
            assert!(vendor_update_check(&old, &ok_state, &updated(NEW), home).is_err(), "{home}");
        }
        // An entry file moved to another root.
        let node = ExecProfileSpec {
            canonical_path: "/home/me/bin/node".into(),
            entry_files: vec![EntryFile {
                path: "/home/me/.npm/codex/cli.js".into(),
                sha256: H2,
            }],
            args: vec![],
            ..unix_node_spec()
        };
        let elsewhere = with(&node, |s| s.entry_files[0].path = "/tmp/codex/cli.js".into());
        assert_eq!(
            vendor_update_check(&node, &ExecProfileState::Approved, &elsewhere, "/home/me"),
            Err(R::OutsideHome)
        );
    }

    /// Claude's Unix layout: `~/.local/share/claude/versions/<version>`, a file without an
    /// extension whose name is the version (`341` is no extension).
    #[test]
    fn sec_prof_11_unix_version_files_without_an_extension() {
        use VendorUpdateRefusal as R;
        let at = |name: &str| ExecProfileSpec {
            requested_path: "/home/me/.local/bin/claude".into(),
            canonical_path: format!("/home/me/.local/share/claude/versions/{name}"),
            entry_files: vec![],
            args: vec![],
            ..unix_node_spec()
        };
        let next = |name: &str| ExecProfileSpec {
            file_sha256: H2,
            file_size: 1234,
            file_id: FileId::Unix { dev: 1, ino: 3 },
            ..at(name)
        };
        let approved = ExecProfileState::Approved;
        let check = |old: &str, new: &str| {
            vendor_update_check(&at(old), &approved, &next(new), "/home/me")
        };
        assert_eq!(check("2.1.341", "2.1.400"), Ok(()));
        // A real extension: the same one (any case) or refused; none and one differ.
        assert_eq!(check("2.1.341.exe", "2.1.400.EXE"), Ok(()));
        assert_eq!(check("2.1.341", "2.1.400.sh"), Err(R::Moved));
        assert_eq!(check("2.1.341.exe", "2.1.400"), Err(R::Moved));
        assert_eq!(extension("2.1.341"), "");
        assert_eq!(extension("codex.EXE"), "exe");
        assert_eq!(extension("node"), "");
    }

    /// A home folder too short to be one turns the rule off; `AppData\LocalLow` never passes.
    #[test]
    fn sec_prof_11_short_home_and_local_low_are_refused() {
        use VendorUpdateRefusal as R;
        let old = codex(OLD);
        let ok_state = needs(&[ReapprovalReason::CanonicalPathChanged]);
        for home in [r"\\?\C:\", r"\\?\C:\Users", r"C:\", "/", "/home", r"\\server\share\me"] {
            assert_eq!(
                vendor_update_check(&old, &ok_state, &updated(NEW), home),
                Err(R::Home),
                "{home}"
            );
        }
        for home in [
            HOME,
            r"C:\Users\me",
            "/home/me",
            r"\\?\UNC\server\share\Users\me",
            r"\\server\share\Users\me",
        ] {
            assert_eq!(home_depth(home), 2, "{home}");
        }
        let low = |release: &str| ExecProfileSpec {
            canonical_path: format!(
                r"\\?\C:\Users\me\appdata\LOCALLOW\vendor\releases\{release}\bin\codex.exe"
            ),
            ..updated(release)
        };
        let old_low = ExecProfileSpec {
            canonical_path: low(OLD).canonical_path,
            ..codex(OLD)
        };
        assert_eq!(
            vendor_update_check(&old_low, &ok_state, &low(NEW), HOME),
            Err(R::LowIntegrity)
        );
        // Into it from a trusted place: refused too (moved as well, but never trusted).
        assert_eq!(
            vendor_update_check(&old, &ok_state, &low(NEW), HOME),
            Err(R::LowIntegrity)
        );
    }
}
