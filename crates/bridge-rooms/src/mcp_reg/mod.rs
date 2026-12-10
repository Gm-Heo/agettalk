//! CLI MCP registration, pure logic (design: docs/design/ai-talk-orchestration.md §9, slice
//! P3g1; docs/security/SECURITY_REQUIREMENTS.md SEC-REG-01..08; endpoint: docs/PROTOCOL.md §13.4).
//!
//! Callers pass already-read bytes and strings and receive new bytes and strings. Nothing here
//! opens, writes, links, hashes on disk or runs anything; the daemon's admin channel (slice P3g2)
//! does the file work (temp file + rename, link and size refusal, backups in `mcp-backups/`).
//!
//! Flow per adapter: `detect_version → capabilities → preview → (caller: backup) → apply_bytes →
//! (caller: write) → verify → remove_owned → (caller: restore via [`restore_decision`])`.
//!
//! Rules that hold everywhere here:
//! - **detect never executes** (SEC-REG-06, AGETTALK_CLAUDE_CODE_REQUEST.md: never run an
//!   arbitrary binary for detection). [`DetectInputs`] carries only text the caller already read
//!   from approved, hash-checked files: no path, no command. Unknown → [`DetectedVersion::Unknown`]
//!   and the adapter offers only the manual guide.
//! - **No token value in any config, preview or guide.** [`ServerEntry`] has no token field; the
//!   config refers to an environment variable ([`AuthMode::EnvRef`]). A CLI without env-reference
//!   support gets [`AuthMode::StaticReadOnly`], which is manual only ([`RegError::ManualOnly`]).
//! - **Writes need a config form Bridge knows for the version** ([`is_auto_apply_allowed`],
//!   SEC-REG-01, owner decision 2026-12-10): a version the owner did not verify is allowed (the
//!   PC shows a warning, [`is_owner_verified`]); an unknown version is taken to use the current
//!   form of its CLI; a known version below every [`COMPAT`] row is manual only. The feature
//!   switch `cli_reg.auto_apply`, the preview, CAS and the typed word are the caller's checks.
//! - **CAS** (SEC-REG-02): `apply_bytes` takes the hash the preview was made from.
//! - **Idempotent** (SEC-REG-04): applying the same entry twice yields the same bytes.
//! - **Owned-only removal** (SEC-REG-05): only an entry whose fingerprint we wrote.
//! - **Semantic proof** (SEC-REG-08): `verify` re-parses and proves only our entry changed.

pub mod claude;
pub mod codex;
pub mod gemini;
pub mod scan;

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::challenge::sha256;
use scan::{Change, Lit};

/// Name of our MCP server entry in every CLI config.
pub const SERVER_NAME: &str = "agettalk";
/// Environment variable the configs refer to (Bridge's `launch.rs` sets it, PROTOCOL §13.4).
pub const DEFAULT_TOKEN_VAR: &str = "AGETTALK_MCP_TOKEN";
pub const MAX_URL_BYTES: usize = 256;
pub const MAX_ENV_VAR_BYTES: usize = 64;
/// Longest preview diff text.
pub const MAX_PREVIEW_BYTES: usize = 4096;
/// Longest `package.json` accepted for detection.
pub const MAX_PACKAGE_JSON_BYTES: usize = 1024 * 1024;
/// Longest version string (also folder names are limited to twice this).
pub const MAX_VERSION_TEXT_BYTES: usize = 64;
/// Backup generations kept per CLI config (design §9.2).
pub const MAX_BACKUP_GENERATIONS: usize = 5;
/// Label on every manual snippet.
pub const UNVERIFIED_LABEL: &str = "unverified for your CLI version; Bridge does not run this";
const FINGERPRINT_DOMAIN: &[u8] = b"agettalk-mcp-reg-v1";

/// SHA-256 of file bytes.
pub type Hash = [u8; 32];

/// Registration failure. Every variant means "write nothing"; most lead to the manual guide.
/// Messages are static and never echo file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegError {
    #[error("config file too large")]
    TooLarge,
    #[error("config nesting too deep")]
    TooDeep,
    #[error("config file is corrupt")]
    Corrupt,
    /// Comments, trailing commas, duplicate keys, a non-object root, an unexpected layout.
    #[error("config file uses a form Bridge does not edit")]
    Unsupported,
    /// CAS: the file is not the one the preview was made from.
    #[error("config file changed since preview")]
    Changed,
    /// An `agettalk` entry exists that Bridge does not manage.
    #[error("an agettalk entry is owned by someone else")]
    Collision,
    /// Static token mode or no env-reference support: only the manual guide applies.
    #[error("manual registration only")]
    ManualOnly,
    #[error("verification failed")]
    VerifyFailed,
    #[error("invalid input")]
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdapterId {
    Claude,
    Codex,
    Gemini,
}

impl AdapterId {
    pub const ALL: [AdapterId; 3] = [AdapterId::Claude, AdapterId::Codex, AdapterId::Gemini];

    pub fn as_str(self) -> &'static str {
        match self {
            AdapterId::Claude => "claude",
            AdapterId::Codex => "codex",
            AdapterId::Gemini => "gemini",
        }
    }
}

/// The adapter for `id`.
pub fn adapter(id: AdapterId) -> &'static dyn CliAdapter {
    match id {
        AdapterId::Claude => &claude::ClaudeAdapter,
        AdapterId::Codex => &codex::CodexAdapter,
        AdapterId::Gemini => &gemini::GeminiAdapter,
    }
}

// ---------------------------------------------------------------------------------------------
// Versions

/// Semantic version `MAJOR.MINOR.PATCH[-pre]` (build metadata is dropped).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Pre-release identifiers; empty for a release.
    pub pre: Vec<String>,
}

fn parse_num(p: &str) -> Option<u64> {
    if p.is_empty() || p.len() > 19 || !p.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if p.len() > 1 && p.starts_with('0') {
        return None;
    }
    p.parse().ok()
}

fn is_ident(p: &str) -> bool {
    !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

impl Version {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: Vec::new(),
        }
    }

    /// Strict semver (an optional leading `v` is allowed). `None` for anything else.
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.strip_prefix('v').unwrap_or(s);
        if s.is_empty() || s.len() > MAX_VERSION_TEXT_BYTES {
            return None;
        }
        let without_build = match s.split_once('+') {
            Some((head, build)) => {
                if !build.split('.').all(is_ident) {
                    return None;
                }
                head
            }
            None => s,
        };
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parse_num(parts.next()?)?;
        let minor = parse_num(parts.next()?)?;
        let patch = parse_num(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        let mut ids = Vec::new();
        if let Some(p) = pre {
            for id in p.split('.') {
                if !is_ident(id) {
                    return None;
                }
                if id.bytes().all(|c| c.is_ascii_digit()) && parse_num(id).is_none() {
                    return None;
                }
                ids.push(id.to_owned());
            }
        }
        Some(Version {
            major,
            minor,
            patch,
            pre: ids,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

fn cmp_ident(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (parse_num(a), parse_num(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

impl Ord for Version {
    /// Semver precedence: a pre-release is lower than its release.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&other.pre) {
                        let o = cmp_ident(a, b);
                        if o != Ordering::Equal {
                            return o;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// ---------------------------------------------------------------------------------------------
// Detection (static, executes nothing)

/// Static data the caller already read from the approved execution profile's hash-checked
/// files (design §9.1). There is deliberately no path, command or callback here: detection can
/// not run a binary or ask for one to be run (SEC-REG-06).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectInputs {
    /// Text of the `package.json` next to the approved entry file.
    pub package_json: Option<String>,
    /// `ProductVersion` (or `FileVersion`) string of the VERSIONINFO resource of an approved
    /// Windows executable, read from the file's resources without running it.
    pub version_info: Option<String>,
    /// Name of the folder that holds the approved executable or entry file
    /// (e.g. `1.2.3`, `v1.2.3`, `codex-0.46.0`).
    pub folder_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectSource {
    PackageJson,
    VersionInfo,
    FolderName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedVersion {
    Known {
        version: Version,
        sources: Vec<DetectSource>,
    },
    /// No source, an unparsable source, a foreign package or sources that disagree.
    Unknown,
}

impl DetectedVersion {
    pub fn version(&self) -> Option<&Version> {
        match self {
            DetectedVersion::Known { version, .. } => Some(version),
            DetectedVersion::Unknown => None,
        }
    }
}

fn version_from_package_json(text: &str, package_names: &[&str]) -> Option<Version> {
    if text.len() > MAX_PACKAGE_JSON_BYTES {
        return None;
    }
    let v: Value = serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(text)).ok()?;
    let name = v.get("name")?.as_str()?;
    if !package_names.contains(&name) {
        return None;
    }
    Version::parse(v.get("version")?.as_str()?)
}

/// `1.2.3`, `1.2.3.0` or `1, 2, 3, 0`. A fourth part must be `0` (it is not compared).
fn version_from_version_info(text: &str) -> Option<Version> {
    let t = text.trim();
    if t.len() > MAX_VERSION_TEXT_BYTES {
        return None;
    }
    let sep = if t.contains(',') { ',' } else { '.' };
    let parts: Vec<&str> = t.split(sep).map(str::trim).collect();
    if parts.len() == 4 {
        let nums: Option<Vec<u64>> = parts.iter().map(|p| parse_num(p)).collect();
        let nums = nums?;
        if nums[3] != 0 {
            return None;
        }
        return Some(Version::new(nums[0], nums[1], nums[2]));
    }
    if sep == ',' {
        return None;
    }
    Version::parse(t)
}

fn version_from_folder(name: &str, prefixes: &[&str]) -> Option<Version> {
    if name.len() > 2 * MAX_VERSION_TEXT_BYTES || name.contains(['/', '\\']) {
        return None;
    }
    for p in prefixes {
        let parsed = name
            .strip_prefix(p)
            .and_then(|rest| rest.strip_prefix(['-', '@']))
            .and_then(Version::parse);
        if parsed.is_some() {
            return parsed;
        }
    }
    Version::parse(name)
}

/// Shared detection: every present source must parse and all must agree, else `Unknown`.
pub(crate) fn detect_common(
    inputs: &DetectInputs,
    package_names: &[&str],
    folder_prefixes: &[&str],
) -> DetectedVersion {
    let candidates = [
        (
            DetectSource::PackageJson,
            inputs
                .package_json
                .as_deref()
                .map(|t| version_from_package_json(t, package_names)),
        ),
        (
            DetectSource::VersionInfo,
            inputs
                .version_info
                .as_deref()
                .map(version_from_version_info),
        ),
        (
            DetectSource::FolderName,
            inputs
                .folder_name
                .as_deref()
                .map(|f| version_from_folder(f, folder_prefixes)),
        ),
    ];
    let mut agreed: Option<Version> = None;
    let mut sources = Vec::new();
    for (src, parsed) in candidates {
        let Some(parsed) = parsed else { continue };
        let Some(v) = parsed else {
            return DetectedVersion::Unknown;
        };
        match &agreed {
            Some(a) if *a != v => return DetectedVersion::Unknown,
            Some(_) => {}
            None => agreed = Some(v),
        }
        sources.push(src);
    }
    match agreed {
        Some(version) => DetectedVersion::Known { version, sources },
        None => DetectedVersion::Unknown,
    }
}

// ---------------------------------------------------------------------------------------------
// Capabilities and the compatibility table

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// JSON file with a top-level `mcpServers` object (Claude Code, Gemini CLI).
    JsonMcpServers,
    /// TOML file; Bridge manages only its marked block (Codex).
    TomlManagedBlock,
}

/// How a config can refer to the token's environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvRefStyle {
    /// Header value `Bearer ${VAR}` expanded by the CLI.
    HeaderDollarBrace,
    /// Header value `Bearer $VAR` expanded by the CLI.
    HeaderDollar,
    /// `bearer_token_env_var = "VAR"`.
    BearerTokenEnvVar,
    /// No reference support known: static read-only token, manual only.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub format: ConfigFormat,
    pub env_ref: EnvRefStyle,
    /// HTTP (streamable) transport to `http://127.0.0.1:<port>/mcp`.
    pub http: bool,
    /// A [`COMPAT`] row matched the detected version.
    pub known: bool,
    /// Always `false` in this build: see [`COMPAT`].
    pub verified: bool,
}

impl Capabilities {
    /// The config can refer to the token's variable: a [`COMPAT`] row's form, matched or (for an
    /// unknown version) assumed, see [`capabilities_for`].
    pub fn supports_env_ref(&self) -> bool {
        self.http && self.env_ref != EnvRefStyle::None
    }

    fn unknown(format: ConfigFormat) -> Self {
        Self {
            format,
            env_ref: EnvRefStyle::None,
            http: false,
            known: false,
            verified: false,
        }
    }
}

/// One compatibility row: `min <= version < below`.
#[derive(Debug, Clone)]
pub struct CompatRow {
    pub adapter: AdapterId,
    pub min: Version,
    pub below: Option<Version>,
    pub caps: Capabilities,
}

/// Compatibility table.
///
/// **Filled from documentation, NOT verified against real CLIs; owner marks versions verified on
/// the PC** (`cli_verified_version`, shown, no longer required). Every row is `verified: false`;
/// the version bounds are conservative guesses from public docs and decide which config form is
/// offered. Whether Bridge may write is decided by [`is_auto_apply_allowed`] alone.
pub static COMPAT: [CompatRow; 3] = [
    // Claude Code: `~/.claude.json` `mcpServers.<name>` with `"type": "http"`, `url`, and
    // `headers` whose values expand `${VAR}`.
    CompatRow {
        adapter: AdapterId::Claude,
        min: Version::new(1, 0, 0),
        below: None,
        caps: Capabilities {
            format: ConfigFormat::JsonMcpServers,
            env_ref: EnvRefStyle::HeaderDollarBrace,
            http: true,
            known: true,
            verified: false,
        },
    },
    // Codex CLI: `~/.codex/config.toml` `[mcp_servers.<name>]` with `url` and
    // `bearer_token_env_var`.
    CompatRow {
        adapter: AdapterId::Codex,
        min: Version::new(0, 40, 0),
        below: None,
        caps: Capabilities {
            format: ConfigFormat::TomlManagedBlock,
            env_ref: EnvRefStyle::BearerTokenEnvVar,
            http: true,
            known: true,
            verified: false,
        },
    },
    // Gemini CLI: `~/.gemini/settings.json` `mcpServers.<name>` with `httpUrl` and `headers`
    // whose values expand `$VAR`.
    CompatRow {
        adapter: AdapterId::Gemini,
        min: Version::new(0, 1, 0),
        below: None,
        caps: Capabilities {
            format: ConfigFormat::JsonMcpServers,
            env_ref: EnvRefStyle::HeaderDollar,
            http: true,
            known: true,
            verified: false,
        },
    },
];

/// The [`COMPAT`] row for `adapter` that covers `version` (a pre-release of `min` is below it).
pub fn compat_row(adapter: AdapterId, version: &Version) -> Option<&'static CompatRow> {
    COMPAT.iter().find(|r| {
        r.adapter == adapter
            && *version >= r.min
            && match &r.below {
                Some(b) => version < b,
                None => true,
            }
    })
}

pub(crate) fn config_format(adapter: AdapterId) -> ConfigFormat {
    match adapter {
        AdapterId::Codex => ConfigFormat::TomlManagedBlock,
        AdapterId::Claude | AdapterId::Gemini => ConfigFormat::JsonMcpServers,
    }
}

/// The adapter's current config form: its open-ended [`COMPAT`] row (no upper bound).
fn current_row(adapter: AdapterId) -> Option<&'static CompatRow> {
    COMPAT
        .iter()
        .filter(|r| r.adapter == adapter && r.below.is_none())
        .max_by(|a, b| a.min.cmp(&b.min))
}

/// Capabilities for a detected version. A known version gets its [`COMPAT`] row (none: manual
/// only). An **unknown** version (no static source, e.g. a vendor's standalone executable without
/// a version resource) is taken to use the adapter's current form, with `known: false`; the owner
/// still reviews the preview and types the word before anything is written (owner decision
/// 2026-12-10).
pub fn capabilities_for(adapter: AdapterId, detected: &DetectedVersion) -> Capabilities {
    match detected.version() {
        Some(v) => compat_row(adapter, v)
            .map_or_else(|| Capabilities::unknown(config_format(adapter)), |r| r.caps),
        None => current_row(adapter).map_or_else(
            || Capabilities::unknown(config_format(adapter)),
            |r| Capabilities {
                known: false,
                ..r.caps
            },
        ),
    }
}

/// A version the owner marked verified on the PC after the real checklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVersion {
    pub adapter: AdapterId,
    pub version: Version,
}

/// Whether Bridge may write the config for this version (SEC-REG-01, owner decision
/// 2026-12-10): the config can refer to the token's variable ([`capabilities_for`]). The owner's
/// verified list is **not** required any more ([`is_owner_verified`] is shown as a warning);
/// the build/runtime switch `cli_reg.auto_apply`, the preview, CAS and the typed word are the
/// caller's checks.
pub fn is_auto_apply_allowed(adapter: AdapterId, detected: &DetectedVersion) -> bool {
    capabilities_for(adapter, detected).supports_env_ref()
}

/// The owner's list holds exactly this adapter and (known) version.
pub fn is_owner_verified(
    adapter: AdapterId,
    detected: &DetectedVersion,
    owner_verified: &[VerifiedVersion],
) -> bool {
    detected.version().is_some_and(|v| {
        owner_verified
            .iter()
            .any(|o| o.adapter == adapter && o.version == *v)
    })
}

// ---------------------------------------------------------------------------------------------
// The desired entry

/// How the CLI authenticates to Bridge's MCP endpoint. Never a token value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMode {
    /// Config refers to this environment variable; the CLI reads the value at run time.
    EnvRef { var_name: String },
    /// The CLI can't refer to a variable: a static read-only token bound to the agent, shown
    /// once on the PC, entered by the owner by hand. Bridge never writes it (manual only).
    StaticReadOnly,
}

/// The `agettalk` server entry Bridge wants in a CLI config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEntry {
    /// Always [`SERVER_NAME`].
    pub name: String,
    /// `http://127.0.0.1:<port>/<path>` or `http://localhost:<port>/<path>` (PROTOCOL §13.4).
    pub url: String,
    pub auth: AuthMode,
}

impl ServerEntry {
    pub fn new(url: &str, auth: AuthMode) -> Self {
        Self {
            name: SERVER_NAME.to_owned(),
            url: url.to_owned(),
            auth,
        }
    }

    pub fn validate(&self) -> Result<(), RegError> {
        if self.name != SERVER_NAME {
            return Err(RegError::Invalid);
        }
        check_url(&self.url)?;
        if let AuthMode::EnvRef { var_name } = &self.auth {
            check_env_var(var_name)?;
        }
        Ok(())
    }

    /// The environment variable name; `ManualOnly` for a static token.
    fn env_var(&self) -> Result<&str, RegError> {
        self.validate()?;
        match &self.auth {
            AuthMode::EnvRef { var_name } => Ok(var_name),
            AuthMode::StaticReadOnly => Err(RegError::ManualOnly),
        }
    }
}

/// Loopback HTTP URL only; no quotes, spaces, `$`, `\`, query or fragment.
pub fn check_url(url: &str) -> Result<(), RegError> {
    if url.len() > MAX_URL_BYTES {
        return Err(RegError::Invalid);
    }
    let rest = url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| url.strip_prefix("http://localhost:"))
        .ok_or(RegError::Invalid)?;
    let port_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let port: u16 = rest[..port_len].parse().map_err(|_| RegError::Invalid)?;
    if port == 0 || port_len > 5 {
        return Err(RegError::Invalid);
    }
    let path = &rest[port_len..];
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'.' | b'-'))
    {
        return Err(RegError::Invalid);
    }
    Ok(())
}

/// `[A-Z_][A-Z0-9_]*`, at most [`MAX_ENV_VAR_BYTES`].
pub fn check_env_var(name: &str) -> Result<(), RegError> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_ENV_VAR_BYTES
        && (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_');
    if ok { Ok(()) } else { Err(RegError::Invalid) }
}

/// Auth mode the capabilities allow: an env reference when supported, else static read-only.
pub fn choose_auth(caps: &Capabilities, var_name: &str) -> AuthMode {
    if caps.supports_env_ref() {
        AuthMode::EnvRef {
            var_name: var_name.to_owned(),
        }
    } else {
        AuthMode::StaticReadOnly
    }
}

// ---------------------------------------------------------------------------------------------
// Results

/// Fingerprint of the canonical entry text we wrote (SHA-256, domain-separated per adapter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub Hash);

pub(crate) fn fingerprint_of(adapter: AdapterId, canonical: &str) -> Fingerprint {
    let mut input = Vec::with_capacity(FINGERPRINT_DOMAIN.len() + canonical.len() + 16);
    input.extend_from_slice(FINGERPRINT_DOMAIN);
    input.push(0);
    input.extend_from_slice(adapter.as_str().as_bytes());
    input.push(0);
    input.extend_from_slice(canonical.as_bytes());
    Fingerprint(sha256(&input))
}

/// SHA-256 of the current file bytes; an absent file hashes as empty.
pub fn content_hash(bytes: Option<&[u8]>) -> Hash {
    sha256(bytes.unwrap_or(b""))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetFile {
    pub path: PathBuf,
    pub format: ConfigFormat,
    /// Plain-language note for the PC screen.
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// Hash of the bytes the preview was made from; pass it to `apply_bytes` (CAS).
    pub before_hash: Hash,
    pub after_hash: Hash,
    pub change: Change,
    /// Plain text, at most [`MAX_PREVIEW_BYTES`]. Shows only our new entry; the previous
    /// content of the entry and every other part of the file are never shown (they may hold
    /// someone else's secret).
    pub diff_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed {
        bytes: Vec<u8>,
    },
    /// Nothing named `agettalk`; nothing to do.
    Absent,
    /// An `agettalk` entry exists but is not the one we wrote: manual guide (SEC-REG-05).
    Foreign,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuideStep {
    pub title: String,
    pub snippet: String,
    /// Always [`UNVERIFIED_LABEL`].
    pub label: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualGuide {
    pub adapter: AdapterId,
    /// Always [`UNVERIFIED_LABEL`].
    pub label: &'static str,
    pub steps: Vec<GuideStep>,
}

pub(crate) fn step(title: &str, snippet: String) -> GuideStep {
    GuideStep {
        title: title.to_owned(),
        snippet,
        label: UNVERIFIED_LABEL,
    }
}

/// Placeholder shown where the owner pastes a static token by hand.
pub const STATIC_TOKEN_PLACEHOLDER: &str = "<paste the read-only token shown once on the PC>";

// ---------------------------------------------------------------------------------------------
// Backup and restore (pure helpers)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    pub hash_before: Hash,
    pub hash_written: Hash,
    /// The file bytes before our write (empty when the file was absent).
    pub bytes: Vec<u8>,
}

impl BackupRecord {
    pub fn new(before: Option<&[u8]>, written: &[u8]) -> Self {
        Self {
            hash_before: content_hash(before),
            hash_written: sha256(written),
            bytes: before.unwrap_or(b"").to_vec(),
        }
    }
}

/// Append a generation, keeping the newest [`MAX_BACKUP_GENERATIONS`].
pub fn push_backup(generations: &mut Vec<BackupRecord>, record: BackupRecord) {
    generations.push(record);
    if generations.len() > MAX_BACKUP_GENERATIONS {
        let extra = generations.len() - MAX_BACKUP_GENERATIONS;
        generations.drain(..extra);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreDecision {
    /// The file is still what we wrote: restoring loses nothing.
    Restore,
    /// Someone changed it since: show a diff and ask the owner.
    NeedsDiffConfirm,
}

pub fn restore_decision(current_hash: &Hash, last_written_hash: &Hash) -> RestoreDecision {
    if current_hash == last_written_hash {
        RestoreDecision::Restore
    } else {
        RestoreDecision::NeedsDiffConfirm
    }
}

// ---------------------------------------------------------------------------------------------
// The adapter trait

pub trait CliAdapter: Sync {
    fn kind(&self) -> AdapterId;

    /// Static, read-only detection from already-read data. Executes nothing.
    fn detect_version(&self, inputs: &DetectInputs) -> DetectedVersion;

    fn capabilities(&self, v: &DetectedVersion) -> Capabilities {
        capabilities_for(self.kind(), v)
    }

    /// Config files under the given home folder (path computation only, no file access).
    fn target_files(&self, home: &Path) -> Vec<TargetFile>;

    /// Fingerprint of the entry this adapter writes for `desired`.
    fn fingerprint(&self, desired: &ServerEntry) -> Result<Fingerprint, RegError>;

    /// `current` is `None` when the file does not exist.
    fn preview(&self, current: Option<&[u8]>, desired: &ServerEntry) -> Result<Preview, RegError>;

    /// New file bytes. Fails with [`RegError::Changed`] when `current` does not hash to
    /// `expected_before_hash` (the preview's `before_hash`). The result is already verified.
    fn apply_bytes(
        &self,
        current: Option<&[u8]>,
        expected_before_hash: &Hash,
        desired: &ServerEntry,
    ) -> Result<Vec<u8>, RegError>;

    /// Prove that `written` holds exactly `desired` and that nothing else changed from
    /// `before` (the bytes `apply_bytes` started from).
    fn verify(
        &self,
        before: Option<&[u8]>,
        written: &[u8],
        desired: &ServerEntry,
    ) -> Result<(), RegError>;

    /// Remove our entry only when its fingerprint matches.
    fn remove_owned(
        &self,
        current: &[u8],
        fingerprint: &Fingerprint,
    ) -> Result<RemoveOutcome, RegError>;

    /// Copy-paste guide; never contains a token value.
    fn manual_guide(&self, desired: &ServerEntry, caps: &Capabilities) -> ManualGuide;
}

// ---------------------------------------------------------------------------------------------
// Shared JSON adapter logic (Claude, Gemini)

pub(crate) fn truncate_preview(mut t: String) -> String {
    if t.len() > MAX_PREVIEW_BYTES {
        const MARK: &str = "\n... (truncated)\n";
        let mut cut = MAX_PREVIEW_BYTES - MARK.len();
        while !t.is_char_boundary(cut) {
            cut -= 1;
        }
        t.truncate(cut);
        t.push_str(MARK);
    }
    t
}

/// Preview text: header, change, the hidden size of a replaced entry, our new entry lines.
pub(crate) fn preview_text(
    adapter: AdapterId,
    what: &str,
    change: Change,
    previous_len: Option<usize>,
    new_entry: &str,
    var: &str,
) -> String {
    let mut t = format!("Agettalk MCP registration preview ({})\n", adapter.as_str());
    match change {
        Change::Added => t.push_str(&format!("change: add {what}\n")),
        Change::Replaced => t.push_str(&format!("change: replace {what}\n")),
        Change::Unchanged => t.push_str(&format!("change: none ({what} is already up to date)\n")),
    }
    if change == Change::Replaced
        && let Some(n) = previous_len
    {
        t.push_str(&format!("- (current {what} hidden, {n} bytes)\n"));
    }
    if change != Change::Unchanged {
        for line in new_entry.lines() {
            t.push_str("+ ");
            t.push_str(line);
            t.push('\n');
        }
    }
    t.push_str(&format!(
        "note: no token value is written; the entry refers to the environment variable {var}\n"
    ));
    truncate_preview(t)
}

pub(crate) fn json_fingerprint(adapter: AdapterId, v: &Value) -> Fingerprint {
    let mut canon = String::new();
    scan::canonical_json(v, &mut canon);
    fingerprint_of(adapter, &canon)
}

pub(crate) fn json_preview(
    adapter: AdapterId,
    current: Option<&[u8]>,
    desired: &ServerEntry,
    lit: &Lit,
) -> Result<Preview, RegError> {
    let var = desired.env_var()?;
    let cur = current.unwrap_or(b"");
    let spliced = scan::splice_server(cur, SERVER_NAME, lit)?;
    let mut entry = String::from("\"agettalk\": ");
    scan::render_multi(lit, "", "\n", "  ", &mut entry);
    Ok(Preview {
        before_hash: sha256(cur),
        after_hash: sha256(&spliced.bytes),
        change: spliced.change,
        diff_text: preview_text(
            adapter,
            "mcpServers.agettalk",
            spliced.change,
            spliced.previous_len,
            &entry,
            var,
        ),
    })
}

pub(crate) fn json_apply(
    current: Option<&[u8]>,
    expected_before_hash: &Hash,
    desired: &ServerEntry,
    lit: &Lit,
) -> Result<Vec<u8>, RegError> {
    desired.env_var()?;
    let cur = current.unwrap_or(b"");
    if sha256(cur) != *expected_before_hash {
        return Err(RegError::Changed);
    }
    let spliced = scan::splice_server(cur, SERVER_NAME, lit)?;
    json_verify(cur, &spliced.bytes, lit)?;
    Ok(spliced.bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EolKind {
    None,
    Lf,
    Crlf,
    Mixed,
}

fn eol_kind(bytes: &[u8]) -> EolKind {
    let (mut lf, mut crlf) = (false, false);
    for (i, c) in bytes.iter().enumerate() {
        if *c == b'\n' {
            if i > 0 && bytes[i - 1] == b'\r' {
                crlf = true;
            } else {
                lf = true;
            }
        }
    }
    match (lf, crlf) {
        (false, false) => EolKind::None,
        (true, false) => EolKind::Lf,
        (false, true) => EolKind::Crlf,
        (true, true) => EolKind::Mixed,
    }
}

/// BOM kept and line-ending style kept (a file without line endings may gain LF or CRLF).
pub(crate) fn check_bom_eol(before: &[u8], written: &[u8]) -> Result<(), RegError> {
    if before.starts_with(scan::BOM) != written.starts_with(scan::BOM) {
        return Err(RegError::VerifyFailed);
    }
    let (b, w) = (eol_kind(before), eol_kind(written));
    let ok = match b {
        EolKind::None => w != EolKind::Mixed,
        _ => b == w,
    };
    if ok {
        Ok(())
    } else {
        Err(RegError::VerifyFailed)
    }
}

/// `written` is `before` with only `span` changed (`(start, end, len)`: `before[start..end]`
/// replaced by `len` bytes): the bytes before and after it are the same, byte for byte.
pub(crate) fn check_outside(
    before: &[u8],
    written: &[u8],
    span: (usize, usize, usize),
) -> Result<(), RegError> {
    let (start, end, len) = span;
    let same_len = start <= end
        && end <= before.len()
        && Some(written.len()) == (before.len() - (end - start)).checked_add(len);
    if same_len && written[..start] == before[..start] && written[start + len..] == before[end..] {
        Ok(())
    } else {
        Err(RegError::VerifyFailed)
    }
}

pub(crate) fn json_verify(before: &[u8], written: &[u8], lit: &Lit) -> Result<(), RegError> {
    // Both sides pass the strict scanner (duplicates can't hide in serde's map).
    let mut b = scan::document_value(before)?;
    let a = scan::document_value(written).map_err(|_| RegError::VerifyFailed)?;
    check_bom_eol(before, written)?;
    // Byte level, as for the Codex block: outside the span the splice of `before` changes,
    // `written` is `before` exactly (whitespace, formatting, key order and all).
    let spliced = scan::splice_server(before, SERVER_NAME, lit)?;
    check_outside(before, written, spliced.span)?;
    if let Value::Object(m) = &mut b {
        m.entry(scan::SERVERS_KEY.to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    // `semantic_diff` goes into objects present on both sides: replacing an existing entry
    // reports paths under `mcpServers.agettalk` (`…agettalk.url`). Every path must lie in it.
    let diff = scan::semantic_diff(&b, &a);
    let ours = [scan::SERVERS_KEY.to_owned(), SERVER_NAME.to_owned()];
    if !diff.iter().all(|p| p.starts_with(&ours)) {
        return Err(RegError::VerifyFailed);
    }
    let got = a
        .get(scan::SERVERS_KEY)
        .and_then(|s| s.get(SERVER_NAME))
        .ok_or(RegError::VerifyFailed)?;
    if *got != lit.to_value() {
        return Err(RegError::VerifyFailed);
    }
    Ok(())
}

pub(crate) fn json_remove(
    adapter: AdapterId,
    current: &[u8],
    fingerprint: &Fingerprint,
) -> Result<RemoveOutcome, RegError> {
    let Some(existing) = scan::server_value(current, SERVER_NAME)? else {
        return Ok(RemoveOutcome::Absent);
    };
    if json_fingerprint(adapter, &existing) != *fingerprint {
        return Ok(RemoveOutcome::Foreign);
    }
    match scan::remove_server(current, SERVER_NAME)? {
        Some(bytes) => Ok(RemoveOutcome::Removed { bytes }),
        None => Ok(RemoveOutcome::Absent),
    }
}

/// Pretty JSON of `{"agettalk": lit}` for guides.
pub(crate) fn json_snippet(lit: &Lit) -> String {
    let wrapped = Lit::Obj(vec![(
        scan::SERVERS_KEY.to_owned(),
        Lit::Obj(vec![(SERVER_NAME.to_owned(), lit.clone())]),
    )]);
    let mut s = String::new();
    scan::render_multi(&wrapped, "", "\n", "  ", &mut s);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://127.0.0.1:47123/mcp";
    /// A fake token value that must never appear anywhere we produce.
    const FAKE_TOKEN: &str = "tok_SECRET_0123456789abcdef";

    fn entry() -> ServerEntry {
        ServerEntry::new(
            URL,
            AuthMode::EnvRef {
                var_name: DEFAULT_TOKEN_VAR.to_owned(),
            },
        )
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn known(s: &str) -> DetectedVersion {
        DetectedVersion::Known {
            version: v(s),
            sources: vec![DetectSource::PackageJson],
        }
    }

    #[test]
    fn version_parsing_and_order() {
        assert_eq!(v("1.2.3"), Version::new(1, 2, 3));
        assert_eq!(v("v0.40.0+build.5"), Version::new(0, 40, 0));
        assert_eq!(v("1.0.0-beta.2").pre, vec!["beta", "2"]);
        for bad in [
            "", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.3-", "1.2.3-01", "1.2.x", "1.2.3 ",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.beta"));
        assert!(v("1.0.0-beta.2") < v("1.0.0-beta.11"));
        assert!(v("1.0.0-rc.1") < v("1.0.0"));
        assert!(v("1.9.9") < v("1.10.0"));
        assert_eq!(v("2.0.0").to_string(), "2.0.0");
        assert_eq!(v("2.0.0-rc.1").to_string(), "2.0.0-rc.1");
    }

    #[test]
    fn compat_range_matching() {
        assert!(compat_row(AdapterId::Claude, &v("1.0.0")).is_some());
        assert!(compat_row(AdapterId::Claude, &v("1.0.0-rc.1")).is_none());
        assert!(compat_row(AdapterId::Claude, &v("0.2.9")).is_none());
        assert!(compat_row(AdapterId::Codex, &v("0.39.9")).is_none());
        assert!(compat_row(AdapterId::Codex, &v("0.46.0")).is_some());
        assert!(compat_row(AdapterId::Gemini, &v("0.1.0")).is_some());
        for row in &COMPAT {
            assert!(!row.caps.verified, "COMPAT rows are documentation-only");
        }
        // An unknown version: the current form, not marked known.
        for id in AdapterId::ALL {
            let caps = capabilities_for(id, &DetectedVersion::Unknown);
            assert!(!caps.known && caps.supports_env_ref(), "{id:?}");
            assert!(matches!(
                choose_auth(&caps, DEFAULT_TOKEN_VAR),
                AuthMode::EnvRef { .. }
            ));
        }
        let codex = capabilities_for(AdapterId::Codex, &DetectedVersion::Unknown);
        assert_eq!(codex.env_ref, EnvRefStyle::BearerTokenEnvVar);
        // A known version below every row: manual only.
        let caps = capabilities_for(AdapterId::Claude, &known("0.2.9"));
        assert!(!caps.known && !caps.supports_env_ref());
        assert_eq!(
            choose_auth(&caps, DEFAULT_TOKEN_VAR),
            AuthMode::StaticReadOnly
        );
        let caps = capabilities_for(AdapterId::Gemini, &known("0.5.0"));
        assert_eq!(caps.env_ref, EnvRefStyle::HeaderDollar);
        assert!(matches!(
            choose_auth(&caps, DEFAULT_TOKEN_VAR),
            AuthMode::EnvRef { .. }
        ));
    }

    /// SEC-REG-01 (owner decision 2026-12-10): an unverified version may be written (with a
    /// warning); a known version outside every COMPAT row may not.
    #[test]
    fn sec_reg_01_unverified_version_allowed_with_warning() {
        let owner = vec![VerifiedVersion {
            adapter: AdapterId::Claude,
            version: v("1.0.50"),
        }];
        assert!(is_auto_apply_allowed(AdapterId::Claude, &known("1.0.50")));
        assert!(is_owner_verified(AdapterId::Claude, &known("1.0.50"), &owner));
        // Not on the owner's list: allowed, not verified.
        for (id, ver) in [
            (AdapterId::Claude, "2.1.341"),
            (AdapterId::Codex, "0.175.0"),
            (AdapterId::Gemini, "1.0.50"),
        ] {
            assert!(is_auto_apply_allowed(id, &known(ver)), "{id:?} {ver}");
            assert!(!is_owner_verified(id, &known(ver), &owner), "{id:?} {ver}");
        }
        // Unknown: allowed (the current form), never verified.
        assert!(is_auto_apply_allowed(AdapterId::Codex, &DetectedVersion::Unknown));
        assert!(!is_owner_verified(
            AdapterId::Claude,
            &DetectedVersion::Unknown,
            &owner
        ));
        // Known but below every COMPAT row: no, even if the owner listed it.
        let odd = vec![VerifiedVersion {
            adapter: AdapterId::Codex,
            version: v("0.1.0"),
        }];
        assert!(!is_auto_apply_allowed(AdapterId::Codex, &known("0.1.0")));
        assert!(is_owner_verified(AdapterId::Codex, &known("0.1.0"), &odd));
        assert!(!is_auto_apply_allowed(AdapterId::Claude, &known("1.0.0-rc.1")));
    }

    #[test]
    fn sec_reg_06_detect_uses_only_static_text() {
        // Every field of DetectInputs is listed here: adding a path or command field breaks
        // this literal and must be reviewed against SEC-REG-06.
        let inputs = DetectInputs {
            package_json: Some(
                r#"{"name": "@anthropic-ai/claude-code", "version": "1.0.50"}"#.to_owned(),
            ),
            version_info: None,
            folder_name: Some("1.0.50".to_owned()),
        };
        let a = adapter(AdapterId::Claude);
        assert_eq!(
            a.detect_version(&inputs),
            DetectedVersion::Known {
                version: v("1.0.50"),
                sources: vec![DetectSource::PackageJson, DetectSource::FolderName],
            }
        );
        // Nothing given: Unknown (no fallback that would need a binary).
        assert_eq!(
            a.detect_version(&DetectInputs::default()),
            DetectedVersion::Unknown
        );
        // Foreign package, disagreement, garbage: Unknown.
        let foreign = DetectInputs {
            package_json: Some(r#"{"name": "evil", "version": "1.0.50"}"#.to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(a.detect_version(&foreign), DetectedVersion::Unknown);
        let disagree = DetectInputs {
            folder_name: Some("1.0.49".to_owned()),
            ..inputs.clone()
        };
        assert_eq!(a.detect_version(&disagree), DetectedVersion::Unknown);
        let garbage = DetectInputs {
            version_info: Some("latest".to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(a.detect_version(&garbage), DetectedVersion::Unknown);
    }

    #[test]
    fn detect_version_info_and_folder_forms() {
        let codex = adapter(AdapterId::Codex);
        let vi = DetectInputs {
            version_info: Some("0, 46, 0, 0".to_owned()),
            folder_name: Some("codex-0.46.0".to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(codex.detect_version(&vi).version(), Some(&v("0.46.0")));
        let fourth = DetectInputs {
            version_info: Some("0.46.0.7".to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(codex.detect_version(&fourth), DetectedVersion::Unknown);
        let gem = adapter(AdapterId::Gemini);
        let f = DetectInputs {
            folder_name: Some("gemini-cli@0.5.1".to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(gem.detect_version(&f).version(), Some(&v("0.5.1")));
        let sneaky = DetectInputs {
            folder_name: Some("../1.0.0".to_owned()),
            ..DetectInputs::default()
        };
        assert_eq!(gem.detect_version(&sneaky), DetectedVersion::Unknown);
    }

    #[test]
    fn entry_validation() {
        assert!(entry().validate().is_ok());
        for bad in [
            "https://127.0.0.1:1/mcp",
            "http://10.0.0.1:80/mcp",
            "http://127.0.0.1:0/mcp",
            "http://127.0.0.1:99999/mcp",
            "http://127.0.0.1:80",
            "http://127.0.0.1:80/mcp?x=1",
            "http://127.0.0.1:80/m\"cp",
            "http://127.0.0.1:80/$x",
        ] {
            assert_eq!(check_url(bad), Err(RegError::Invalid), "{bad}");
        }
        for bad in ["", "lower", "1ABC", "A-B", "A B", "${X}"] {
            assert_eq!(check_env_var(bad), Err(RegError::Invalid), "{bad}");
        }
        let mut e = entry();
        e.name = "other".to_owned();
        assert_eq!(e.validate(), Err(RegError::Invalid));
    }

    #[test]
    fn static_read_only_is_manual_only() {
        let e = ServerEntry::new(URL, AuthMode::StaticReadOnly);
        for id in AdapterId::ALL {
            let a = adapter(id);
            assert_eq!(a.preview(None, &e).unwrap_err(), RegError::ManualOnly);
            let h = content_hash(None);
            assert_eq!(
                a.apply_bytes(None, &h, &e).unwrap_err(),
                RegError::ManualOnly
            );
            let caps = a.capabilities(&DetectedVersion::Unknown);
            let g = a.manual_guide(&e, &caps);
            let all: String = g.steps.iter().map(|s| s.snippet.as_str()).collect();
            assert!(all.contains(STATIC_TOKEN_PLACEHOLDER), "{id:?}");
        }
    }

    #[test]
    fn sec_reg_02_cas_conflict_refused() {
        for id in AdapterId::ALL {
            let a = adapter(id);
            let p = a.preview(None, &entry()).unwrap();
            let changed: &[u8] = if id == AdapterId::Codex {
                b"model = \"x\"\n"
            } else {
                b"{\"x\": 1}"
            };
            assert_eq!(
                a.apply_bytes(Some(changed), &p.before_hash, &entry())
                    .unwrap_err(),
                RegError::Changed,
                "{id:?}"
            );
            assert!(a.apply_bytes(None, &p.before_hash, &entry()).is_ok());
        }
    }

    #[test]
    fn sec_reg_04_apply_idempotent_and_verified() {
        for id in AdapterId::ALL {
            let a = adapter(id);
            let start: &[u8] = if id == AdapterId::Codex {
                b"model = \"o3\"\r\n\r\n[mcp_servers.other]\r\ncommand = \"x\"\r\n"
            } else {
                b"\xEF\xBB\xBF{\r\n  \"mcpServers\": {\r\n    \"other\": {\"command\": \"x\"}\r\n  }\r\n}\r\n"
            };
            let once = a
                .apply_bytes(Some(start), &content_hash(Some(start)), &entry())
                .unwrap();
            a.verify(Some(start), &once, &entry()).unwrap();
            let twice = a
                .apply_bytes(
                    Some(once.as_slice()),
                    &content_hash(Some(once.as_slice())),
                    &entry(),
                )
                .unwrap();
            assert_eq!(once, twice, "{id:?}");
            let p = a.preview(Some(&once), &entry()).unwrap();
            assert_eq!(p.change, Change::Unchanged);
            assert_eq!(p.before_hash, p.after_hash);
        }
    }

    #[test]
    fn sec_reg_05_owned_only_removal() {
        for id in [AdapterId::Claude, AdapterId::Gemini] {
            let a = adapter(id);
            let fp = a.fingerprint(&entry()).unwrap();
            let start: &[u8] = b"{\"mcpServers\": {\"keep\": {\"url\": \"k\"}}}";
            let ours = a
                .apply_bytes(Some(start), &content_hash(Some(start)), &entry())
                .unwrap();
            match a.remove_owned(&ours, &fp).unwrap() {
                RemoveOutcome::Removed { bytes } => assert_eq!(bytes, start.to_vec()),
                other => panic!("{other:?}"),
            }
            // A foreign `agettalk` entry is not removed.
            let foreign = b"{\"mcpServers\": {\"agettalk\": {\"url\": \"theirs\"}}}";
            assert_eq!(
                a.remove_owned(foreign, &fp).unwrap(),
                RemoveOutcome::Foreign
            );
            assert_eq!(a.remove_owned(start, &fp).unwrap(), RemoveOutcome::Absent);
        }
    }

    #[test]
    fn sec_reg_08_no_token_anywhere() {
        for id in AdapterId::ALL {
            let a = adapter(id);
            let start: &[u8] = if id == AdapterId::Codex {
                b""
            } else {
                b"{\"mcpServers\": {\"other\": {\"headers\": {\"Authorization\": \"Bearer tok_SECRET_0123456789abcdef\"}}}}"
            };
            let p = a.preview(Some(start), &entry()).unwrap();
            assert!(
                !p.diff_text.contains(FAKE_TOKEN),
                "{id:?}: preview leaks file content"
            );
            assert!(p.diff_text.contains(DEFAULT_TOKEN_VAR));
            assert!(p.diff_text.len() <= MAX_PREVIEW_BYTES);
            let out = a
                .apply_bytes(Some(start), &p.before_hash, &entry())
                .unwrap();
            // Our part of the output names the variable, not a value.
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(DEFAULT_TOKEN_VAR));
            let caps = a.capabilities(&known("9.9.9"));
            let g = a.manual_guide(&entry(), &caps);
            assert_eq!(g.label, UNVERIFIED_LABEL);
            assert!(!g.steps.is_empty());
            for s in &g.steps {
                assert_eq!(s.label, UNVERIFIED_LABEL);
                assert!(!s.snippet.contains(FAKE_TOKEN));
                assert!(s.snippet.contains(DEFAULT_TOKEN_VAR) || !s.snippet.contains("Bearer"));
            }
        }
    }

    #[test]
    fn preview_hides_replaced_value() {
        let a = adapter(AdapterId::Claude);
        let start: &[u8] = b"{\"mcpServers\": {\"agettalk\": {\"url\": \"x\", \"headers\": {\"Authorization\": \"Bearer tok_SECRET_0123456789abcdef\"}}}}";
        let p = a.preview(Some(start), &entry()).unwrap();
        assert_eq!(p.change, Change::Replaced);
        assert!(!p.diff_text.contains(FAKE_TOKEN));
        assert!(p.diff_text.contains("hidden"));
    }

    /// Replacing an entry that is already there (another port, an older form) verifies: the
    /// differences lie under `mcpServers.agettalk` only. Any other change is still refused.
    #[test]
    fn apply_replaces_an_existing_entry_and_verifies() {
        let a = adapter(AdapterId::Claude);
        let start: &[u8] = b"{\"mcpServers\": {\"agettalk\": {\"url\": \"old\"}, \"b\": {}}}";
        let out = a
            .apply_bytes(Some(start), &content_hash(Some(start)), &entry())
            .unwrap();
        assert_eq!(a.verify(Some(start), &out, &entry()), Ok(()));
        let tampered = String::from_utf8(out)
            .unwrap()
            .replace("\"b\": {}", "\"b\": 1");
        assert_eq!(
            a.verify(Some(start), tampered.as_bytes(), &entry()),
            Err(RegError::VerifyFailed)
        );
    }

    #[test]
    fn preview_truncates() {
        let long = "x".repeat(MAX_PREVIEW_BYTES * 2);
        let t = truncate_preview(long);
        assert!(t.len() <= MAX_PREVIEW_BYTES);
        assert!(t.ends_with("(truncated)\n"));
    }

    #[test]
    fn sec_reg_03_backup_restore_decision() {
        let before: &[u8] = b"{\"a\": 1}";
        let a = adapter(AdapterId::Claude);
        let written = a
            .apply_bytes(Some(before), &content_hash(Some(before)), &entry())
            .unwrap();
        let rec = BackupRecord::new(Some(before), &written);
        assert_eq!(rec.bytes, before);
        assert_eq!(
            restore_decision(&sha256(&written), &rec.hash_written),
            RestoreDecision::Restore
        );
        assert_eq!(
            restore_decision(&sha256(b"{\"a\": 2}"), &rec.hash_written),
            RestoreDecision::NeedsDiffConfirm
        );
        let mut gens = Vec::new();
        for i in 0..7u8 {
            let one: &[u8] = &[i];
            push_backup(&mut gens, BackupRecord::new(Some(one), one));
        }
        assert_eq!(gens.len(), MAX_BACKUP_GENERATIONS);
        assert_eq!(gens[0].bytes, vec![2u8]);
    }

    /// Outside the replaced span the bytes must be the old ones exactly: a change that keeps
    /// the meaning (whitespace, number spelling) is refused too.
    #[test]
    fn verify_compares_the_bytes_around_the_span() {
        for id in [AdapterId::Claude, AdapterId::Gemini] {
            let a = adapter(id);
            for before in [
                &b"{\"x\": 1, \"mcpServers\": {\"b\": {}}}"[..],
                b"{\"x\": 1}",
                b"{\"mcpServers\": {\"agettalk\": {\"url\": \"old\"}}, \"x\": 1}",
                b"",
                b"  \n",
            ] {
                let good = a
                    .apply_bytes(Some(before), &content_hash(Some(before)), &entry())
                    .unwrap();
                assert_eq!(
                    a.verify(Some(before), &good, &entry()),
                    Ok(()),
                    "{before:?}"
                );
                // One more space after the agettalk entry, or before the document.
                let mut spaced = good.clone();
                spaced.push(b' ');
                assert_eq!(
                    a.verify(Some(before), &spaced, &entry()),
                    Err(RegError::VerifyFailed),
                    "{before:?}"
                );
                let mut lead = b" ".to_vec();
                lead.extend_from_slice(&good);
                assert_eq!(
                    a.verify(Some(before), &lead, &entry()),
                    Err(RegError::VerifyFailed),
                    "{before:?}"
                );
            }
            // The same meaning, other bytes: a space dropped outside our entry.
            let before: &[u8] = b"{\"x\": 1}";
            let good = String::from_utf8(
                a.apply_bytes(Some(before), &content_hash(Some(before)), &entry())
                    .unwrap(),
            )
            .unwrap();
            let tampered = good.replace("\"x\": 1", "\"x\":1");
            assert_ne!(tampered, good);
            assert_eq!(
                a.verify(Some(before), tampered.as_bytes(), &entry()),
                Err(RegError::VerifyFailed)
            );
        }
        // The span rule itself.
        assert_eq!(check_outside(b"abcdef", b"abXYZef", (2, 4, 3)), Ok(()));
        assert_eq!(check_outside(b"abc", b"abc", (0, 0, 0)), Ok(()));
        assert_eq!(check_outside(b"abc", b"abcde", (3, 3, 2)), Ok(()));
        #[allow(clippy::type_complexity)]
        let bad: [(&[u8], (usize, usize, usize)); 6] = [
            (b"aXYZef", (2, 4, 3)),
            (b"abXYZeg", (2, 4, 3)),
            (b"abXYZef", (2, 4, 2)),
            (b"abXYZef", (4, 2, 3)),
            (b"abXYZef", (2, 9, 3)),
            (b"abXYZef", (2, 4, usize::MAX)),
        ];
        for (written, span) in bad {
            assert_eq!(
                check_outside(b"abcdef", written, span),
                Err(RegError::VerifyFailed),
                "{written:?} {span:?}"
            );
        }
    }

    #[test]
    fn verify_rejects_extra_change() {
        let a = adapter(AdapterId::Claude);
        let before: &[u8] = b"{\"x\": 1}";
        let good = a
            .apply_bytes(Some(before), &content_hash(Some(before)), &entry())
            .unwrap();
        let tampered = String::from_utf8(good)
            .unwrap()
            .replace("\"x\": 1", "\"x\": 2");
        assert_eq!(
            a.verify(Some(before), tampered.as_bytes(), &entry()),
            Err(RegError::VerifyFailed)
        );
    }

    #[test]
    fn target_files_are_under_home() {
        let home = Path::new("home");
        for id in AdapterId::ALL {
            let files = adapter(id).target_files(home);
            assert!(!files.is_empty());
            for f in files {
                assert!(f.path.starts_with(home));
                assert_eq!(f.format, config_format(id));
            }
        }
    }
}
