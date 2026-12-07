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
const MIN_CWD_CHOICES: usize = 1;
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
mod hex_bytes {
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

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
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
            && (MIN_CWD_CHOICES..=MAX_CWD_CHOICES).contains(&self.cwd_choices.len())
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
pub(crate) fn update(
    profiles: &mut ExecProfiles,
    expected_digest: &[u8; 32],
    record: ExecProfileRecord,
) -> Result<(), &'static str> {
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
        }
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
        let bad = |f: fn(&mut ExecProfileRecord)| {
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
            bad(|p| p.cwd_choices = vec![]),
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
        malformed.cwd_choices.clear();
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
}
