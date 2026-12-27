//! Execution profiles of AI CLI rooms (schema 5, design `ai-cli-rooms.md` §3 and §5.1).
//!
//! One **sealed record** per profile in the `exec_profile` table, exactly like a connection
//! profile (`rooms.rs`): sealed under the store, schema, table and row id, covered by the root
//! hash (`db.rs`), no plain column. The record holds the whole spec, the state and the digest.
//!
//! This crate only keeps the data. It does not depend on `bridge-rooms`: the daemon maps
//! `bridge_rooms::exec_profile::{ExecProfileSpec, ExecProfileState}` to [`ExecProfileRecord`],
//! validates everything with `bridge-rooms` before it writes and again when it loads, and
//! computes the digest with `bridge_rooms::exec_profile::exec_profile_digest`. Here the digest is
//! opaque bytes: stored, and compared with the one the caller expects before a change
//! ([`update`], [`set_state`]), never computed. What is checked here is the shape: every field
//! present (`null` where it may be empty), nothing unknown, sizes bounded as in `bridge-rooms`,
//! and a row stored under the id that its content gives. The checks are never stricter than
//! `bridge-rooms` for paths, arguments and environment values, so a profile it accepts can always
//! be saved.
//!
//! Records are never removed: disabling is final (as in `bridge-rooms`), and an id is never
//! reused. The profile ids share one space with the connection profiles: [`create`] refuses an id
//! that either table has, and `Store::save_rooms` refuses a connection profile with the id of an
//! execution profile.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::rooms::{present, text_loadable, text_ok};

/// Profiles that are not disabled (as `bridge_rooms::exec_profile::MAX_EXEC_PROFILES`; disabled
/// ones do not count there either).
pub const MAX_EXEC_PROFILES: usize = 256;
/// Longest executable, entry-file or folder path in UTF-8 bytes (as `MAX_EXEC_PATH_BYTES`).
pub const MAX_PATH: usize = 4096;
const MAX_ARGS: usize = 64;
const MAX_ARG: usize = 4096;
/// As `bridge_rooms::exec_profile::MAX_CWD_CHOICES`; also bounds a room's `cwd_index`.
pub const MAX_CWD_CHOICES: usize = 16;
/// As `bridge_rooms::exec_profile::MAX_CWD_LABEL_BYTES`.
const MAX_CWD_LABEL: usize = 64;
const MAX_ENTRY_FILES: usize = 8;
const MAX_ENV_SET: usize = 64;
const MAX_ENV_PASS: usize = 64;
const MAX_ENV_NAME: usize = 256;
const MAX_ENV_VALUE: usize = 4096;
/// Reapproval reasons of one profile (`bridge-rooms` has six kinds).
const MAX_REASONS: usize = 16;

/// Fixed-size bytes as lowercase hex (one form only, so one record has one encoding).
pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::rooms::hex(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let text = String::deserialize(d)?;
        super::unhex(&text).ok_or_else(|| D::Error::custom("bad hex"))
    }
}

pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// An absolute path as stored: not empty, bounded, no control character. The path rules
/// themselves (absolute, form, `.exe`, device names, ...) are `bridge-rooms`'.
pub(crate) fn path_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= MAX_PATH && !p.chars().any(char::is_control)
}

/// An argument or environment value: bounded, no NUL (it may be empty, and `bridge-rooms`
/// allows any other character).
fn value_ok(v: &str, max: usize) -> bool {
    v.len() <= max && !v.contains('\0')
}

/// `cwd_labels` is written only when it has a label, and never as `[]`: one record, one form.
/// A record without it (every record written before labels) reads as no label.
fn non_empty_labels<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let v = Vec::<String>::deserialize(d)?;
    if v.is_empty() {
        return Err(serde::de::Error::custom(
            "cwd_labels is left out when empty",
        ));
    }
    Ok(v)
}

/// An optional text field that, when present, holds a value: `null` is not a second form of
/// "none" (the field is left out instead).
fn some_text<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// An optional list that, when present, is a list (never `null`).
fn some_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(d).map(Some)
}

fn generic() -> String {
    crate::ai_group::ADAPTER_GENERIC.to_owned()
}

fn is_generic(s: &str) -> bool {
    s == crate::ai_group::ADAPTER_GENERIC
}

fn choices() -> String {
    crate::ai_group::CWD_POLICY_CHOICES.to_owned()
}

fn is_choices(s: &str) -> bool {
    s == crate::ai_group::CWD_POLICY_CHOICES
}

/// `adapter_kind` is left out when it is `generic`: written, it is another kind.
fn not_generic<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if is_generic(&s) {
        return Err(serde::de::Error::custom(
            "adapter_kind is left out when generic",
        ));
    }
    Ok(s)
}

/// `cwd_policy` is left out when it is `choices`: written, it is `root`.
fn not_choices<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if is_choices(&s) {
        return Err(serde::de::Error::custom(
            "cwd_policy is left out when choices",
        ));
    }
    Ok(s)
}

/// An agent's MCP permission (`bridge_rooms::exec_profile::McpAccess`). **Content:** inside the
/// digest. Stored only when on: off is the field left out, so `on` is always `true` in a
/// well-formed record (one form). `rw` has no effect since 2026-12-10 (the read-only mode is
/// gone): the Bridge writes `true`, and a stored `false` still reads with its digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAccessRecord {
    pub on: bool,
    pub rw: bool,
    /// `mcp.browser` (agent browser tools, 2026-12-15). Left out when `false`, so every record
    /// written before it existed is written back byte for byte the same.
    #[serde(default, skip_serializing_if = "is_false")]
    pub browser: bool,
    /// `mcp.desktop` (agent desktop VM tools, 2026-12-17). Left out when `false`, like `browser`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub desktop: bool,
}

// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// `mcp` is left out when off: written, it is an object (never `null`).
fn some_mcp<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<McpAccessRecord>, D::Error> {
    McpAccessRecord::deserialize(d).map(Some)
}

/// Longest model name (as `bridge_rooms::exec_profile::MAX_MODEL_BYTES`).
pub const MAX_MODEL_BYTES: usize = 64;
/// Most elements of a `model_args` template (as `bridge_rooms::exec_profile::MAX_MODEL_ARGS`).
pub const MAX_MODEL_ARGS: usize = 4;
/// Longest element of a `model_args` template.
pub const MAX_MODEL_ARG_BYTES: usize = 64;
/// The placeholder in a `model_args` element.
pub const MODEL_PLACEHOLDER: &str = "{model}";

/// The rule shared with `bridge_rooms::exec_profile::validate_model` (keep them equal): 1 to 64
/// bytes, the first an ASCII letter or digit (never `-`, so a model can't become an option), the
/// rest `[A-Za-z0-9._:/@-]`, and no `..`.
pub fn model_ok(m: &str) -> bool {
    (1..=MAX_MODEL_BYTES).contains(&m.len())
        && m.as_bytes()[0].is_ascii_alphanumeric()
        && m.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
        && !m.contains("..")
}

/// The rule shared with `bridge_rooms::exec_profile::check_model_args` (keep them equal):
///
/// * 1 to 4 non-empty elements of at most 64 bytes, no control character, none is `--`;
/// * `{model}` exactly once in all of them together;
/// * the first element is a literal (no placeholder) that starts with `-`;
/// * the placeholder is either (a) the tail of one element that starts with `-` and has `=`
///   before it (`--model={model}`), or (b) a whole element right after a literal that starts
///   with `-` and has no `=` (`--model`, `{model}`).
pub fn model_args_ok(t: &[String]) -> bool {
    let shape = (1..=MAX_MODEL_ARGS).contains(&t.len())
        && t.iter().all(|a| {
            !a.is_empty()
                && a.len() <= MAX_MODEL_ARG_BYTES
                && !a.chars().any(char::is_control)
                && a != "--"
        })
        && t.iter()
            .map(|a| a.matches(MODEL_PLACEHOLDER).count())
            .sum::<usize>()
            == 1
        && t[0].starts_with('-')
        && !t[0].contains(MODEL_PLACEHOLDER);
    if !shape {
        return false;
    }
    let Some(i) = t.iter().position(|a| a.contains(MODEL_PLACEHOLDER)) else {
        return false;
    };
    if t[i] == MODEL_PLACEHOLDER {
        // `i >= 1`: the first element has no placeholder.
        let flag = &t[i - 1];
        flag.starts_with('-') && !flag.contains('=')
    } else {
        t[i].strip_suffix(MODEL_PLACEHOLDER)
            .is_some_and(|head| head.starts_with('-') && head.contains('='))
    }
}

/// The agent metadata of a profile (design `ai-talk-group.md` §1.2): **outside** the digest, set
/// by `Store::set_exec_profile_agent` under the digest the caller saw, which it does not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecAgentRecord {
    /// [`crate::ai_group::handle_ok`]; unique among the profiles that are not disabled.
    pub handle: Option<String>,
    /// One of [`crate::ai_group::ADAPTER_KINDS`].
    pub adapter_kind: String,
    /// [`crate::ai_group::icon_ref_ok`]; a `custom:` icon must be stored.
    pub icon: Option<String>,
}

impl Default for ExecAgentRecord {
    fn default() -> Self {
        Self {
            handle: None,
            adapter_kind: generic(),
            icon: None,
        }
    }
}

/// An environment variable name as stored (`bridge-rooms` checks the exact rule).
fn env_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_ENV_NAME && !n.chars().any(char::is_control)
}

/// Identity of the executable file when it was approved (`bridge_rooms::exec_profile::FileId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FileIdRecord {
    /// Volume serial number and 128-bit file ID.
    Windows {
        volume_serial: u64,
        #[serde(with = "hex_bytes")]
        file_id: [u8; 16],
    },
    Unix {
        dev: u64,
        ino: u64,
    },
}

/// One interpreter entry file: absolute path and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryFileRecord {
    pub path: String,
    #[serde(with = "hex_bytes")]
    pub sha256: [u8; 32],
}

/// One non-secret `env.set` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvVarRecord {
    pub name: String,
    pub value: String,
}

/// `bridge_rooms::exec_profile::ApprovalPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicyRecord {
    pub sign_allow: bool,
    /// `off` or `basic`.
    pub detectors: String,
    pub interaction_ttl_sec: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtySizeRecord {
    pub rows: u16,
    pub cols: u16,
}

/// `bridge_rooms::exec_profile::ExecProfileState` without its reasons, which are
/// [`ExecProfileRecord::reapproval_reasons`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecStateRecord {
    Approved,
    NeedsReapproval,
    /// Final: never changed again, and not counted in [`MAX_EXEC_PROFILES`].
    Disabled,
}

/// Every field of an execution profile (`bridge_rooms::exec_profile::ExecProfileSpec`), its
/// state and its digest. No secret: `env_pass` holds names only. Enumerations are kept as their
/// `as_str` text, like the connection profile's `kind`; `bridge-rooms` parses them at load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecProfileRecord {
    pub profile_id: String,
    pub name: String,
    /// AI group agent metadata (`ai-talk-group.md` §1.2, [`ExecAgentRecord`]): outside the
    /// digest, changed only by [`set_agent`] ([`update`] keeps the stored values). Each is left
    /// out when it has its default (none, `generic`, none), so a profile without them is the same
    /// bytes as before they existed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_text"
    )]
    pub handle: Option<String>,
    #[serde(
        default = "generic",
        skip_serializing_if = "is_generic",
        deserialize_with = "not_generic"
    )]
    pub adapter_kind: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_text"
    )]
    pub icon: Option<String>,
    /// `cli` or `shell`.
    pub class: String,
    pub requested_path: String,
    pub canonical_path: String,
    #[serde(with = "hex_bytes")]
    pub file_sha256: [u8; 32],
    pub file_size: u64,
    pub file_id: FileIdRecord,
    pub entry_files: Vec<EntryFileRecord>,
    pub args: Vec<String>,
    #[serde(deserialize_with = "present")]
    pub resume_args: Option<Vec<String>>,
    /// In registered order: a room names a folder by its index.
    pub cwd_choices: Vec<String>,
    /// The owner's display labels of `cwd_choices`, by index: `""` is no label, at most one per
    /// folder. Not content: outside the digest (`bridge-rooms` checks the label rule). Optional
    /// in the record (added after schema 5 without a migration): left out when empty, and a
    /// record without it has no label.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "non_empty_labels"
    )]
    pub cwd_labels: Vec<String>,
    /// `choices` (the default, left out) or `root`. **Content:** inside the digest
    /// (`bridge_rooms::exec_profile::exec_profile_digest_ext`), so only [`update`] changes it,
    /// with a new digest.
    #[serde(
        default = "choices",
        skip_serializing_if = "is_choices",
        deserialize_with = "not_choices"
    )]
    pub cwd_policy: String,
    /// The agent's default model ([`model_ok`]); `None`: the CLI's own default. **Content:**
    /// inside the digest (it changes the argv). Left out when `None`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_text"
    )]
    pub model: Option<String>,
    /// The argv template that passes `model` ([`model_args_ok`]); `None`: the adapter kind's
    /// built-in one (`bridge_rooms::exec_profile::MODEL_ARGS_DEFAULTS`). Inside the digest. Left
    /// out when `None`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_list"
    )]
    pub model_args: Option<Vec<String>>,
    /// The agent's MCP permission ([`McpAccessRecord`]); `None`: off. **Content:** inside the
    /// digest, changed only by [`update`] with a new digest. Left out when `None` (every record
    /// written before it existed reads as off and is written back byte for byte the same); when
    /// present, `on` is `true` (off has one form).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_mcp"
    )]
    pub mcp: Option<McpAccessRecord>,
    pub env_set: Vec<EnvVarRecord>,
    pub env_pass: Vec<String>,
    /// `workdir`.
    pub access: String,
    /// `universal`.
    pub converter: String,
    pub approval: ApprovalPolicyRecord,
    /// `user_confirm` or `first_output`.
    pub readiness: String,
    pub pty_default: PtySizeRecord,
    pub state: ExecStateRecord,
    /// `ReapprovalReason::as_str` texts, in the order `bridge-rooms` keeps them (not text order),
    /// without duplicates. Not empty exactly when `state` is `needs_reapproval`.
    pub reapproval_reasons: Vec<String>,
    /// `exec_profile_digest` of the content, as computed by `bridge-rooms` when it was written.
    /// The daemon recomputes it at load and refuses a profile whose digest differs.
    #[serde(with = "hex_bytes")]
    pub digest: [u8; 32],
    /// SEC-PROF-11: the digests this profile had before each vendor auto-approval since the
    /// owner last wrote its content (oldest first, at most [`MAX_VENDOR_FROM`], without
    /// duplicates, never `digest` itself). Outside the digest. Only the Bridge's vendor
    /// re-approval adds one; every owner write of the content (create, update, reapprove, a
    /// changed agent content) leaves it empty. A schedule approved under one of them follows
    /// the profile to `digest` (`ScheduleOp::FollowVendor`); any other digest needs the owner
    /// again. Left out when empty (a record without it has none).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "hex_list"
    )]
    pub vendor_from: Vec<[u8; 32]>,
}

/// At most this many digests in [`ExecProfileRecord::vendor_from`] (the oldest go first).
pub const MAX_VENDOR_FROM: usize = 32;

/// A list of digests as lowercase hex; when present, not empty (left out instead).
mod hex_list {
    use serde::{Deserialize, Deserializer, Serializer, de::Error, ser::SerializeSeq};

    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for d in v {
            seq.serialize_element(&crate::rooms::hex(d))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        if v.is_empty() {
            return Err(D::Error::custom("vendor_from is left out when empty"));
        }
        v.iter()
            .map(|t| super::unhex(t).ok_or_else(|| D::Error::custom("bad hex")))
            .collect()
    }
}

impl ExecProfileRecord {
    pub fn row_id(&self) -> String {
        self.profile_id.clone()
    }

    /// As read from the store (the more lenient text rule of `rooms.rs`).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now.
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    /// No label on two folders (`""` aside), as `bridge-rooms` requires. Checked only where a
    /// whole record is written (create, update): a record stored before this rule still loads
    /// (the daemon drops its labels) and its state can still be set (disable, mark).
    pub(crate) fn labels_distinct(&self) -> bool {
        let l = &self.cwd_labels;
        l.iter()
            .enumerate()
            .all(|(i, x)| x.is_empty() || !l[..i].contains(x))
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        let argv_ok =
            |argv: &[String]| argv.len() <= MAX_ARGS && argv.iter().all(|a| value_ok(a, MAX_ARG));
        let reasons = &self.reapproval_reasons;
        let reasons_ok = reasons.len() <= MAX_REASONS
            && reasons.iter().all(|r| text_ok(r))
            && reasons
                .iter()
                .enumerate()
                .all(|(i, r)| !reasons[..i].contains(r))
            && (self.state == ExecStateRecord::NeedsReapproval) == !reasons.is_empty();
        [
            &self.profile_id,
            &self.name,
            &self.class,
            &self.access,
            &self.converter,
            &self.readiness,
            &self.approval.detectors,
        ]
        .into_iter()
        .all(|s| text_ok(s))
            && path_ok(&self.requested_path)
            && path_ok(&self.canonical_path)
            && self.entry_files.len() <= MAX_ENTRY_FILES
            && self.entry_files.iter().all(|e| path_ok(&e.path))
            && argv_ok(&self.args)
            && self.resume_args.as_deref().is_none_or(argv_ok)
            // 0 to 16: a profile for the group chat has no folders.
            && self.cwd_choices.len() <= MAX_CWD_CHOICES
            && self.cwd_choices.iter().all(|c| path_ok(c))
            && self.cwd_labels.len() <= self.cwd_choices.len()
            && self
                .cwd_labels
                .iter()
                .all(|l| l.is_empty() || (l.len() <= MAX_CWD_LABEL && text_ok(l)))
            && self.env_set.len() <= MAX_ENV_SET
            && self
                .env_set
                .iter()
                .all(|v| env_name_ok(&v.name) && value_ok(&v.value, MAX_ENV_VALUE))
            && self.env_pass.len() <= MAX_ENV_PASS
            && self.env_pass.iter().all(|n| env_name_ok(n))
            && reasons_ok
            && self.agent_ok()
            && crate::ai_group::cwd_policy_ok(&self.cwd_policy)
            && self.model.as_deref().is_none_or(model_ok)
            && self.model_args.as_deref().is_none_or(model_args_ok)
            // As `bridge_rooms::exec_profile::check_agent_content`: the digest binds the concrete
            // template of a model, never the adapter kind's default.
            && (self.model.is_none() || self.model_args.is_some())
            // As `check_agent_content`: off is the field left out, so a stored one is on (and
            // `rw` never without `on`).
            && self.mcp.is_none_or(|m| m.on)
            && self.vendor_from.len() <= MAX_VENDOR_FROM
            && !self.vendor_from.contains(&self.digest)
            && self
                .vendor_from
                .iter()
                .enumerate()
                .all(|(i, d)| !self.vendor_from[..i].contains(d))
    }

    /// Whether a schedule approved under `from` may follow this profile to its digest: it is
    /// approved and `from` is one of the digests it had before vendor auto-approvals since the
    /// owner last wrote it (SEC-PROF-11).
    pub fn vendor_followable(&self, from: &[u8; 32]) -> bool {
        self.state == ExecStateRecord::Approved && self.vendor_from.contains(from)
    }

    fn agent_ok(&self) -> bool {
        use crate::ai_group::{adapter_kind_ok, handle_ok, icon_ref_ok};
        self.handle.as_deref().is_none_or(handle_ok)
            && adapter_kind_ok(&self.adapter_kind)
            && self.icon.as_deref().is_none_or(icon_ref_ok)
    }

    /// Its agent metadata.
    pub fn agent(&self) -> ExecAgentRecord {
        ExecAgentRecord {
            handle: self.handle.clone(),
            adapter_kind: self.adapter_kind.clone(),
            icon: self.icon.clone(),
        }
    }

    fn set_agent_fields(&mut self, agent: ExecAgentRecord) {
        self.handle = agent.handle;
        self.adapter_kind = agent.adapter_kind;
        self.icon = agent.icon;
    }
}

/// Every execution profile of the store, by profile id.
pub type ExecProfiles = BTreeMap<String, ExecProfileRecord>;

fn active_count(profiles: &ExecProfiles) -> usize {
    profiles
        .values()
        .filter(|p| p.state != ExecStateRecord::Disabled)
        .count()
}

/// Add a new profile. Refused (nothing changed) for a malformed record, an id that is already
/// an execution profile or (`connection_id_in_use`) a connection profile, or one active profile
/// more than [`MAX_EXEC_PROFILES`].
pub(crate) fn create(
    profiles: &mut ExecProfiles,
    record: ExecProfileRecord,
    connection_id_in_use: bool,
) -> Result<(), &'static str> {
    if !record.well_formed_strict() || !record.labels_distinct() {
        return Err("an execution profile record is malformed");
    }
    if profiles.contains_key(&record.profile_id) || connection_id_in_use {
        return Err("the profile id is already in use");
    }
    if record.state != ExecStateRecord::Disabled && active_count(profiles) >= MAX_EXEC_PROFILES {
        return Err("too many execution profiles");
    }
    profiles.insert(record.row_id(), record);
    Ok(())
}

/// The profile `id`, if it is still the one the caller saw (`expected_digest`) and not disabled.
fn current<'a>(
    profiles: &'a mut ExecProfiles,
    id: &str,
    expected_digest: &[u8; 32],
) -> Result<&'a mut ExecProfileRecord, &'static str> {
    let p = profiles.get_mut(id).ok_or("no such execution profile")?;
    if p.digest != *expected_digest {
        return Err("the execution profile has changed");
    }
    Ok(p)
}

/// Replace the content (spec, state and digest) of a profile that is not disabled, if its digest
/// is still `expected_digest`. Refused (nothing changed) otherwise, or for a malformed record.
///
/// The agent metadata ([`ExecAgentRecord`]: handle, adapter kind, icon) of `record` is ignored and
/// the stored values are kept: only [`set_agent`] changes them, so a caller that does not know
/// them (the `bridge-rooms` registry does not hold them) can never wipe them.
pub(crate) fn update(
    profiles: &mut ExecProfiles,
    expected_digest: &[u8; 32],
    mut record: ExecProfileRecord,
) -> Result<(), &'static str> {
    if let Some(stored) = profiles.get(&record.profile_id) {
        record.set_agent_fields(stored.agent());
    }
    if !record.well_formed_strict() || !record.labels_distinct() {
        return Err("an execution profile record is malformed");
    }
    let p = current(profiles, &record.profile_id, expected_digest)?;
    if p.state == ExecStateRecord::Disabled {
        return Err("the execution profile is disabled");
    }
    *p = record;
    Ok(())
}

/// Set the agent metadata of a profile that is not disabled, if its digest is still
/// `expected_digest` (`execProfileAgentSet`). The digest, the content and the state stay as they
/// are: no new approval. Refused (nothing changed) for a malformed value. The uniqueness of the
/// handle and the existence of a `custom:` icon span records: the store checks them in the same
/// commit (`ai_group::check`).
pub(crate) fn set_agent(
    profiles: &mut ExecProfiles,
    id: &str,
    expected_digest: &[u8; 32],
    agent: ExecAgentRecord,
) -> Result<(), &'static str> {
    let p = current(profiles, id, expected_digest)?;
    if p.state == ExecStateRecord::Disabled {
        return Err("the execution profile is disabled");
    }
    let mut next = p.clone();
    next.set_agent_fields(agent);
    if !next.agent_ok() {
        return Err("the agent metadata is malformed");
    }
    *p = next;
    Ok(())
}

/// Set the state of a profile whose digest is still `expected_digest`. A disabled profile stays
/// disabled: disabling it again changes nothing and is not an error (a write whose outcome was
/// unknown can simply be repeated); any other state for it is refused.
pub(crate) fn set_state(
    profiles: &mut ExecProfiles,
    id: &str,
    expected_digest: &[u8; 32],
    state: ExecStateRecord,
    reasons: Vec<String>,
) -> Result<(), &'static str> {
    let p = current(profiles, id, expected_digest)?;
    if p.state == ExecStateRecord::Disabled {
        return if state == ExecStateRecord::Disabled && reasons.is_empty() {
            Ok(())
        } else {
            Err("the execution profile is disabled")
        };
    }
    let next = ExecProfileRecord {
        state,
        reapproval_reasons: reasons,
        ..p.clone()
    };
    if !next.well_formed_strict() {
        return Err("an execution profile record is malformed");
    }
    *p = next;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid Windows CLI profile, approved.
    pub(crate) fn exec_profile(id: &str) -> ExecProfileRecord {
        ExecProfileRecord {
            profile_id: id.into(),
            name: "codex".into(),
            handle: None,
            adapter_kind: "generic".into(),
            icon: None,
            class: "cli".into(),
            requested_path: r"C:\Tools\codex.exe".into(),
            canonical_path: r"C:\Tools\codex\bin\codex.exe".into(),
            file_sha256: [0xab; 32],
            file_size: 123_456,
            file_id: FileIdRecord::Windows {
                volume_serial: 0x1234_5678_9abc,
                file_id: [7; 16],
            },
            entry_files: vec![],
            args: vec!["--no-color".into(), String::new()],
            resume_args: Some(vec!["resume".into()]),
            cwd_choices: vec![r"D:\work\app".into(), r"D:\work\lib".into()],
            cwd_labels: vec![],
            cwd_policy: "choices".into(),
            model: None,
            model_args: None,
            mcp: None,
            env_set: vec![EnvVarRecord {
                name: "LANG".into(),
                value: "ko_KR.UTF-8".into(),
            }],
            env_pass: vec!["OPENAI_API_KEY".into()],
            access: "workdir".into(),
            converter: "universal".into(),
            approval: ApprovalPolicyRecord {
                sign_allow: true,
                detectors: "basic".into(),
                interaction_ttl_sec: 300,
            },
            readiness: "user_confirm".into(),
            pty_default: PtySizeRecord {
                rows: 40,
                cols: 100,
            },
            state: ExecStateRecord::Approved,
            reapproval_reasons: vec![],
            digest: [0x11; 32],
            vendor_from: vec![],
        }
    }

    #[test]
    fn vendor_digests_have_one_form_and_bounds() {
        let p = exec_profile("exec-1");
        // None: left out, as every record written before it existed.
        assert!(!serde_json::to_string(&p).unwrap().contains("vendor_from"));
        let with = ExecProfileRecord {
            vendor_from: vec![[1; 32], [2; 32]],
            ..p.clone()
        };
        assert!(with.well_formed_strict());
        let json = serde_json::to_string(&with).unwrap();
        assert!(json.contains(&format!(
            r#""vendor_from":["{}","{}"]"#,
            "01".repeat(32),
            "02".repeat(32)
        )));
        let back: ExecProfileRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back, with);
        assert!(with.vendor_followable(&[1; 32]));
        assert!(!with.vendor_followable(&[3; 32]));
        // Only an approved profile is followed.
        let marked = ExecProfileRecord {
            state: ExecStateRecord::NeedsReapproval,
            reapproval_reasons: vec!["file_hash_mismatch".into()],
            ..with.clone()
        };
        assert!(!marked.vendor_followable(&[1; 32]));
        // `[]` is not a second form of none.
        let empty = json.replace(
            &format!(r#""vendor_from":["{}","{}"]"#, "01".repeat(32), "02".repeat(32)),
            r#""vendor_from":[]"#,
        );
        assert!(serde_json::from_str::<ExecProfileRecord>(&empty).is_err());
        // No duplicate, never its own digest, at most MAX_VENDOR_FROM.
        for bad in [
            vec![[1; 32], [1; 32]],
            vec![p.digest],
            (0..=MAX_VENDOR_FROM).map(|i| [i as u8 + 0x40; 32]).collect(),
        ] {
            let r = ExecProfileRecord {
                vendor_from: bad,
                ..p.clone()
            };
            assert!(!r.well_formed_strict());
        }
        let max = ExecProfileRecord {
            vendor_from: (0..MAX_VENDOR_FROM).map(|i| [i as u8 + 0x40; 32]).collect(),
            ..p
        };
        assert!(max.well_formed_strict());
    }

    #[test]
    fn the_record_has_one_strict_form() {
        let p = exec_profile("exec-1");
        let json = serde_json::to_string(&p).unwrap();
        // Hex in lowercase, the state in snake case, the file id tagged by its OS.
        assert!(json.contains(&format!(r#""file_sha256":"{}""#, "ab".repeat(32))));
        assert!(json.contains(r#""state":"approved""#));
        assert!(json.contains(r#""file_id":{"windows":{"volume_serial":"#));
        assert_eq!(serde_json::from_str::<ExecProfileRecord>(&json).unwrap(), p);
        let unix = ExecProfileRecord {
            file_id: FileIdRecord::Unix { dev: 1, ino: 2 },
            resume_args: None,
            ..p.clone()
        };
        let json = serde_json::to_string(&unix).unwrap();
        assert!(json.contains(r#""resume_args":null"#));
        assert_eq!(
            serde_json::from_str::<ExecProfileRecord>(&json).unwrap(),
            unix
        );
        // An unknown field (also inside the file id), a missing nullable field, uppercase hex
        // and a wrong hex length are refused.
        let base = serde_json::to_string(&p).unwrap();
        let bad = [
            base.replacen('{', r#"{"extra":1,"#, 1),
            base.replace(r#""volume_serial":"#, r#""x":1,"volume_serial":"#),
            serde_json::to_string(&unix)
                .unwrap()
                .replace(r#""resume_args":null,"#, ""),
            base.replace(&"ab".repeat(32), &"AB".repeat(32)),
            base.replace(&"ab".repeat(32), &"ab".repeat(31)),
            base.replace(r#""state":"approved""#, r#""state":"enabled""#),
        ];
        for b in bad {
            assert!(
                serde_json::from_str::<ExecProfileRecord>(&b).is_err(),
                "{b}"
            );
        }
    }

    #[test]
    fn the_shape_is_checked_but_never_more_strictly_than_bridge_rooms() {
        assert!(exec_profile("exec-1").well_formed_strict());
        let max = ExecProfileRecord {
            args: vec!["x".repeat(MAX_ARG); MAX_ARGS],
            cwd_choices: (0..MAX_CWD_CHOICES).map(|i| format!("/w/{i}")).collect(),
            canonical_path: format!("/{}", "a".repeat(MAX_PATH - 1)),
            // Any character but NUL in a value; controls too.
            env_set: vec![EnvVarRecord {
                name: "A".into(),
                value: "tab\there".into(),
            }],
            ..exec_profile("exec-1")
        };
        assert!(max.well_formed_strict());
        // No working folder: a group-chat profile.
        let bare = ExecProfileRecord {
            cwd_choices: vec![],
            ..exec_profile("exec-1")
        };
        assert!(bare.well_formed_strict());
        let bad =|f: fn(&mut ExecProfileRecord)| {
            let mut p = exec_profile("exec-1");
            f(&mut p);
            p
        };
        for p in [
            bad(|p| p.profile_id = String::new()),
            bad(|p| p.name = "a\u{202E}b".into()),
            bad(|p| p.canonical_path = format!("/{}", "a".repeat(MAX_PATH))),
            bad(|p| p.requested_path = "C:\\a\nb.exe".into()),
            bad(|p| p.args = vec![String::new(); MAX_ARGS + 1]),
            bad(|p| p.args = vec!["a\0b".into()]),
            bad(|p| p.resume_args = Some(vec!["x".repeat(MAX_ARG + 1)])),
            bad(|p| p.cwd_choices = vec![String::new()]),
            bad(|p| p.cwd_choices = vec!["/w".into(); MAX_CWD_CHOICES + 1]),
            bad(|p| {
                p.entry_files = vec![
                    EntryFileRecord {
                        path: "/e".into(),
                        sha256: [0; 32]
                    };
                    MAX_ENTRY_FILES + 1
                ]
            }),
            bad(|p| p.env_set[0].value = "x".repeat(MAX_ENV_VALUE + 1)),
            bad(|p| p.env_pass = vec![String::new()]),
            bad(|p| p.env_pass = vec!["A".into(); MAX_ENV_PASS + 1]),
            bad(|p| p.state = ExecStateRecord::NeedsReapproval),
            bad(|p| p.reapproval_reasons = vec!["file_hash".into()]),
            bad(|p| {
                p.state = ExecStateRecord::NeedsReapproval;
                p.reapproval_reasons = vec!["file_hash".into(), "file_hash".into()];
            }),
        ] {
            assert!(!p.well_formed_strict(), "{p:?}");
            // Only the invisible character still loads (the lenient read rule of `rooms.rs`).
            let invisible = p.name.contains('\u{202E}');
            assert_eq!(p.well_formed(), invisible, "{p:?}");
        }
        // Reasons in the order bridge-rooms keeps them, which is not text order.
        let p = bad(|p| {
            p.state = ExecStateRecord::NeedsReapproval;
            p.reapproval_reasons = vec!["file_hash".into(), "canonical_path".into()];
        });
        assert!(p.well_formed_strict());
    }

    /// Folder labels: added without a migration. A record without them (every record written
    /// before) reads as no label and is written back byte for byte the same; labels round-trip;
    /// `[]` is not a second form of "none"; more labels than folders, or a bad label, is
    /// malformed.
    #[test]
    fn cwd_labels_are_optional_and_bounded() {
        let p = exec_profile("exec-1");
        let old_form = serde_json::to_string(&p).unwrap();
        assert!(!old_form.contains("cwd_labels"), "left out when empty");
        let read: ExecProfileRecord = serde_json::from_str(&old_form).unwrap();
        assert!(read.cwd_labels.is_empty());
        assert_eq!(serde_json::to_string(&read).unwrap(), old_form);

        let labelled = ExecProfileRecord {
            cwd_labels: vec![String::new(), "라이브러리".into()],
            ..exec_profile("exec-1")
        };
        assert!(labelled.well_formed_strict());
        let json = serde_json::to_string(&labelled).unwrap();
        assert!(json.contains(r#""cwd_labels":["","라이브러리"]"#));
        assert_eq!(
            serde_json::from_str::<ExecProfileRecord>(&json).unwrap(),
            labelled
        );
        let empty_list =
            old_form.replacen(r#""cwd_choices":"#, r#""cwd_labels":[],"cwd_choices":"#, 1);
        assert!(serde_json::from_str::<ExecProfileRecord>(&empty_list).is_err());

        let max = ExecProfileRecord {
            cwd_labels: vec!["a".repeat(MAX_CWD_LABEL); 2],
            ..exec_profile("exec-1")
        };
        assert!(max.well_formed_strict());
        for bad in [
            vec!["a".into(), "b".into(), "c".into()],
            vec!["a".repeat(MAX_CWD_LABEL + 1)],
            vec!["a\nb".into()],
            vec!["a\u{202E}b".into()],
        ] {
            let p = ExecProfileRecord {
                cwd_labels: bad.clone(),
                ..exec_profile("exec-1")
            };
            assert!(!p.well_formed_strict(), "{bad:?}");
        }
    }

    /// The same label on two folders is never written (create, update), but a record that has
    /// one still loads and its state can still be set: the daemon drops such labels at start.
    #[test]
    fn duplicate_cwd_labels_are_not_written_but_still_load() {
        let dup = ExecProfileRecord {
            cwd_labels: vec!["앱".into(), "앱".into()],
            ..exec_profile("exec-1")
        };
        assert!(!dup.labels_distinct());
        assert!(dup.well_formed() && dup.well_formed_strict(), "still loads");
        let ok = ExecProfileRecord {
            cwd_labels: vec![String::new(), String::new(), "앱".into()],
            cwd_choices: vec![r"D:\a".into(), r"D:\b".into(), r"D:\c".into()],
            ..exec_profile("exec-1")
        };
        assert!(ok.labels_distinct());

        let mut profiles = ExecProfiles::new();
        assert!(create(&mut profiles, dup.clone(), false).is_err());
        assert!(profiles.is_empty());
        let plain = exec_profile("exec-1");
        create(&mut profiles, plain.clone(), false).unwrap();
        assert!(update(&mut profiles, &plain.digest, dup.clone()).is_err());
        assert_eq!(profiles["exec-1"], plain);
        // A record stored before the rule: its state can still be set.
        profiles.insert("exec-1".into(), dup.clone());
        set_state(
            &mut profiles,
            "exec-1",
            &dup.digest,
            ExecStateRecord::Disabled,
            vec![],
        )
        .unwrap();
        assert_eq!(profiles["exec-1"].state, ExecStateRecord::Disabled);
    }

    #[test]
    fn ids_are_unique_across_both_kinds_of_profile() {
        let mut all = ExecProfiles::new();
        create(&mut all, exec_profile("exec-1"), false).unwrap();
        let again = create(&mut all, exec_profile("exec-1"), false);
        assert_eq!(again, Err("the profile id is already in use"));
        let taken = create(&mut all, exec_profile("prof-1"), true);
        assert_eq!(taken, Err("the profile id is already in use"));
        let mut malformed = exec_profile("exec-2");
        malformed.cwd_choices = vec![String::new()];
        assert!(create(&mut all, malformed, false).is_err());
        assert_eq!(all.len(), 1);
    }

    #[test]
    fn at_most_256_active_profiles_and_disabled_ones_do_not_count() {
        let mut all = ExecProfiles::new();
        for i in 0..MAX_EXEC_PROFILES {
            create(&mut all, exec_profile(&format!("exec-{i}")), false).unwrap();
        }
        let more = create(&mut all, exec_profile("exec-x"), false);
        assert_eq!(more, Err("too many execution profiles"));
        // A disabled profile can always be added (`restore` of bridge-rooms does the same).
        let disabled = ExecProfileRecord {
            state: ExecStateRecord::Disabled,
            ..exec_profile("exec-d")
        };
        create(&mut all, disabled, false).unwrap();
        // Disabling one makes room for one more.
        let digest = all["exec-0"].digest;
        set_state(
            &mut all,
            "exec-0",
            &digest,
            ExecStateRecord::Disabled,
            vec![],
        )
        .unwrap();
        create(&mut all, exec_profile("exec-x"), false).unwrap();
        assert_eq!(all.len(), MAX_EXEC_PROFILES + 2);
    }

    #[test]
    fn changes_need_the_digest_the_caller_saw_and_disabled_is_final() {
        let mut all = ExecProfiles::new();
        create(&mut all, exec_profile("exec-1"), false).unwrap();
        let old = [0x11; 32];
        let changed = ExecProfileRecord {
            args: vec!["--other".into()],
            digest: [0x22; 32],
            ..exec_profile("exec-1")
        };
        assert_eq!(
            update(&mut all, &[0x99; 32], changed.clone()),
            Err("the execution profile has changed")
        );
        update(&mut all, &old, changed.clone()).unwrap();
        assert_eq!(all["exec-1"], changed);
        // The old digest no longer matches.
        let stale = set_state(&mut all, "exec-1", &old, ExecStateRecord::Disabled, vec![]);
        assert_eq!(stale, Err("the execution profile has changed"));
        let new = [0x22; 32];
        let reasons = vec!["file_hash".to_string()];
        let needs = ExecStateRecord::NeedsReapproval;
        assert!(set_state(&mut all, "exec-1", &new, needs, vec![]).is_err());
        set_state(&mut all, "exec-1", &new, needs, reasons.clone()).unwrap();
        assert_eq!(all["exec-1"].reapproval_reasons, reasons);
        let approved = ExecStateRecord::Approved;
        assert!(set_state(&mut all, "exec-1", &new, approved, reasons.clone()).is_err());
        set_state(&mut all, "exec-1", &new, approved, vec![]).unwrap();
        set_state(&mut all, "exec-1", &new, ExecStateRecord::Disabled, vec![]).unwrap();
        // Final: disabling again is fine, nothing else is.
        set_state(&mut all, "exec-1", &new, ExecStateRecord::Disabled, vec![]).unwrap();
        assert_eq!(
            set_state(&mut all, "exec-1", &new, approved, vec![]),
            Err("the execution profile is disabled")
        );
        assert_eq!(
            update(&mut all, &new, changed),
            Err("the execution profile is disabled")
        );
        assert_eq!(
            set_state(&mut all, "exec-x", &new, approved, vec![]),
            Err("no such execution profile")
        );
    }

    /// The agent fields, `cwd_policy` and the model are optional in the record: left out with
    /// their default, so a profile without them is written exactly as before; written, they have
    /// one form (no `null`, no explicit default) and their own rule.
    #[test]
    fn agent_fields_policy_and_model_are_optional_and_checked() {
        let plain = exec_profile("exec-1");
        let json = serde_json::to_string(&plain).unwrap();
        for key in ["handle", "adapter_kind", "icon", "cwd_policy", "model"] {
            assert!(!json.contains(&format!("\"{key}")), "{key} left out");
        }
        let full = ExecProfileRecord {
            handle: Some("codex".into()),
            adapter_kind: "codex".into(),
            icon: Some(format!("custom:{}", "ab".repeat(32))),
            cwd_policy: "root".into(),
            model: Some("vendor/model-1.5@latest".into()),
            model_args: Some(vec!["-q".into(), "--model={model}".into()]),
            ..plain.clone()
        };
        assert!(full.well_formed_strict());
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(
            serde_json::from_str::<ExecProfileRecord>(&json).unwrap(),
            full
        );
        for bad in [
            json.replace(r#""handle":"codex""#, r#""handle":null"#),
            json.replace(r#""adapter_kind":"codex""#, r#""adapter_kind":"generic""#),
            json.replace(r#""cwd_policy":"root""#, r#""cwd_policy":"choices""#),
            json.replace(r#""model":"vendor/model-1.5@latest""#, r#""model":null"#),
            json.replace(
                r#""model_args":["-q","--model={model}"]"#,
                r#""model_args":null"#,
            ),
        ] {
            assert_ne!(bad, json);
            assert!(
                serde_json::from_str::<ExecProfileRecord>(&bad).is_err(),
                "{bad}"
            );
        }
        let with = |f: fn(&mut ExecProfileRecord)| {
            let mut p = full.clone();
            f(&mut p);
            p
        };
        for p in [
            with(|p| p.handle = Some("all".into())),
            with(|p| p.handle = Some("Codex".into())),
            with(|p| p.adapter_kind = "gpt".into()),
            with(|p| p.icon = Some(r"C:\Users\me\a.png".into())),
            with(|p| p.cwd_policy = "anywhere".into()),
            with(|p| p.model = Some(String::new())),
            with(|p| p.model = Some("a b".into())),
            with(|p| p.model = Some("m;rm".into())),
            with(|p| p.model = Some("m".repeat(MAX_MODEL_BYTES + 1))),
            with(|p| p.model_args = None),
            with(|p| p.model_args = Some(vec![])),
            with(|p| p.model_args = Some(vec!["--model".into()])),
            with(|p| p.model_args = Some(vec!["{model}".into(), "{model}".into()])),
            with(|p| p.model_args = Some(vec!["{model}{model}".into()])),
            with(|p| p.model_args = Some(vec!["a".into(); MAX_MODEL_ARGS + 1])),
            with(|p| p.model_args = Some(vec![format!("{{model}}{}", "x".repeat(58))])),
            with(|p| p.model_args = Some(vec!["--m\n".into(), "{model}".into()])),
        ] {
            assert!(!p.well_formed_strict(), "{p:?}");
        }
        assert!(model_ok(&"m".repeat(MAX_MODEL_BYTES)));
        assert!(model_args_ok(&["-m".into(), "{model}".into()]));
    }

    /// `mcp.browser` is written only when on (records from before it stay byte for byte the same).
    #[test]
    fn mcp_browser_is_written_only_when_on() {
        let plain = exec_profile("exec-1");
        let with = |browser| ExecProfileRecord {
            mcp: Some(McpAccessRecord {
                on: true,
                rw: true,
                browser,
                desktop: false,
            }),
            ..plain.clone()
        };
        let off = serde_json::to_string(&with(false)).unwrap();
        assert!(off.contains(r#""mcp":{"on":true,"rw":true}"#), "{off}");
        let on = serde_json::to_string(&with(true)).unwrap();
        let want = r#""mcp":{"on":true,"rw":true,"browser":true}"#;
        assert!(on.contains(want), "{on}");
        let back = |s: &str| serde_json::from_str::<ExecProfileRecord>(s).unwrap();
        assert_eq!(back(&on), with(true));
        assert_eq!(back(&off), with(false));
        assert!(with(true).well_formed_strict());
    }

    /// The MCP permission: added without a migration. A record without it (every record written
    /// before) reads as off and is written back byte for byte the same; ro and rw round-trip;
    /// `null`, an unknown key inside, or `on: false` (off has one form: left out) is refused.
    #[test]
    fn mcp_is_optional_one_form_and_round_trips() {
        let plain = exec_profile("exec-1");
        let old_form = serde_json::to_string(&plain).unwrap();
        assert!(!old_form.contains("\"mcp\""), "left out when off");
        let read: ExecProfileRecord = serde_json::from_str(&old_form).unwrap();
        assert_eq!(read.mcp, None);
        assert_eq!(serde_json::to_string(&read).unwrap(), old_form);

        for rw in [false, true] {
            let on = ExecProfileRecord {
                mcp: Some(McpAccessRecord {
                    on: true,
                    rw,
                    browser: false,
                    desktop: false,
                }),
                ..plain.clone()
            };
            assert!(on.well_formed_strict());
            let json = serde_json::to_string(&on).unwrap();
            assert!(
                json.contains(&format!(r#""mcp":{{"on":true,"rw":{rw}}}"#)),
                "{json}"
            );
            assert_eq!(
                serde_json::from_str::<ExecProfileRecord>(&json).unwrap(),
                on
            );
        }
        let json = serde_json::to_string(&ExecProfileRecord {
            mcp: Some(McpAccessRecord {
                on: true,
                rw: true,
                browser: false,
                desktop: false,
            }),
            ..plain.clone()
        })
        .unwrap();
        for bad in [
            json.replace(r#""mcp":{"on":true,"rw":true}"#, r#""mcp":null"#),
            json.replace(
                r#""mcp":{"on":true,"rw":true}"#,
                r#""mcp":{"on":true,"rw":true,"x":1}"#,
            ),
            json.replace(r#""mcp":{"on":true,"rw":true}"#, r#""mcp":{"on":true}"#),
            json.replace(r#""mcp":{"on":true,"rw":true}"#, r#""mcp":true"#),
        ] {
            assert_ne!(bad, json);
            assert!(
                serde_json::from_str::<ExecProfileRecord>(&bad).is_err(),
                "{bad}"
            );
        }
        // Parses, but is not a stored form: off is left out, and rw needs on.
        for m in [
            McpAccessRecord {
                on: false,
                rw: false,
                browser: false,
                desktop: false,
            },
            McpAccessRecord {
                on: false,
                rw: true,
                browser: false,
                desktop: false,
            },
            McpAccessRecord {
                on: false,
                rw: false,
                browser: true,
                desktop: false,
            },
        ] {
            let p = ExecProfileRecord {
                mcp: Some(m),
                ..plain.clone()
            };
            assert!(!p.well_formed_strict(), "{m:?}");
            assert!(!p.well_formed(), "{m:?}");
        }
        // An update carries it with the new digest; the agent metadata stays as stored.
        let mut all = ExecProfiles::new();
        create(&mut all, plain.clone(), false).unwrap();
        let rw = ExecProfileRecord {
            mcp: Some(McpAccessRecord {
                on: true,
                rw: true,
                browser: false,
                desktop: false,
            }),
            digest: [0x44; 32],
            ..plain.clone()
        };
        update(&mut all, &plain.digest, rw.clone()).unwrap();
        assert_eq!(all["exec-1"], rw);
    }

    /// The model rule shared with `bridge-rooms`: a model is never an option or a path walk,
    /// and the placeholder only ever fills the value of a flag.
    #[test]
    fn model_and_model_args_follow_the_shared_rule() {
        for ok in [
            "gpt-5",
            "o3",
            "claude-opus-4.1",
            "vendor/model-1.5@latest",
            "7b:q4",
        ] {
            assert!(model_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "-m",
            "--model=x",
            ".hidden",
            "_x",
            "/abs",
            "a/../b",
            "a..b",
            "a b",
            "m;rm",
            "모델",
        ] {
            assert!(!model_ok(bad), "{bad}");
        }
        assert!(!model_ok(&"m".repeat(MAX_MODEL_BYTES + 1)));

        fn v(t: &[&str]) -> Vec<String> {
            t.iter().map(|s| s.to_string()).collect()
        }
        for ok in [
            v(&["-q", "--model={model}"]),
            v(&["-m", "{model}"]),
            v(&["--model", "{model}"]),
            v(&["--quiet", "--model={model}"]),
            v(&["--quiet", "-c", "--model", "{model}"]),
            v(&["--model", "{model}", "--quiet"]),
        ] {
            assert!(model_args_ok(&ok), "{ok:?}");
        }
        for bad in [
            // The placeholder alone, or first: no flag in front of it.
            v(&["{model}"]),
            v(&["{model}", "--model"]),
            // The first element must be a literal flag.
            v(&["run", "--model", "{model}"]),
            v(&["--model{model}"]),
            // `--` ends the options: the model would become a positional argument.
            v(&["--", "{model}"]),
            v(&["--model", "--", "{model}"]),
            // The flag in front has `=`, or is not a flag.
            v(&["--a=b", "{model}"]),
            v(&["-c", "x", "{model}"]),
            // The first element holds the placeholder (it must be a literal).
            v(&["--model={model}"]),
            // The placeholder inside an element but not its tail, or without `=`.
            v(&["-q", "--model={model}x"]),
            v(&["-c", "model={model}"]),
            v(&["-c", "x{model}"]),
            // Twice, or not at all.
            v(&["-q", "--model={model}", "--alt={model}"]),
            v(&["--model"]),
            // Too many, too long, empty, control characters.
            v(&["-a", "-b", "-c", "-d", "{model}"]),
            vec!["--model=".to_string() + &"x".repeat(MAX_MODEL_ARG_BYTES) + "{model}"],
            v(&["-m", ""]),
            v(&["--m\n", "{model}"]),
            v(&[]),
        ] {
            assert!(!model_args_ok(&bad), "{bad:?}");
        }
    }

    /// `execProfileAgentSet`: under the digest the caller saw, which stays; never on a disabled
    /// profile; a whole-record update keeps the stored agent fields.
    #[test]
    fn agent_fields_are_set_apart_and_kept_by_updates() {
        let mut all = ExecProfiles::new();
        create(&mut all, exec_profile("exec-1"), false).unwrap();
        let digest = all["exec-1"].digest;
        let agent = ExecAgentRecord {
            handle: Some("codex".into()),
            adapter_kind: "codex".into(),
            icon: Some("preset:robot".into()),
        };
        assert_eq!(
            set_agent(&mut all, "exec-1", &[0x99; 32], agent.clone()),
            Err("the execution profile has changed")
        );
        let bad = ExecAgentRecord {
            handle: Some("all".into()),
            ..agent.clone()
        };
        assert_eq!(
            set_agent(&mut all, "exec-1", &digest, bad),
            Err("the agent metadata is malformed")
        );
        set_agent(&mut all, "exec-1", &digest, agent.clone()).unwrap();
        assert_eq!(all["exec-1"].agent(), agent);
        assert_eq!(all["exec-1"].digest, digest, "outside the digest");
        // An update that does not know them keeps them; the policy goes with the new digest.
        let changed = ExecProfileRecord {
            cwd_policy: "root".into(),
            digest: [0x33; 32],
            ..exec_profile("exec-1")
        };
        update(&mut all, &digest, changed).unwrap();
        assert_eq!(all["exec-1"].agent(), agent);
        assert_eq!(all["exec-1"].cwd_policy, "root");
        let d = all["exec-1"].digest;
        set_state(&mut all, "exec-1", &d, ExecStateRecord::Disabled, vec![]).unwrap();
        assert_eq!(
            set_agent(&mut all, "exec-1", &d, ExecAgentRecord::default()),
            Err("the execution profile is disabled")
        );
    }
}
