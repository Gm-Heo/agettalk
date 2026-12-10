//! Codex CLI adapter (design: docs/design/ai-talk-orchestration.md §9).
//!
//! Target: `<home>/.codex/config.toml` (a `CODEX_HOME` override is the caller's concern).
//! Without a TOML editing library, Bridge manages **only** one marked block:
//!
//! ```text
//! # BEGIN agettalk (managed by Agettalk, do not edit)
//! [mcp_servers.agettalk]
//! url = "http://127.0.0.1:<port>/mcp"
//! bearer_token_env_var = "AGETTALK_MCP_TOKEN"
//! # END agettalk
//! ```
//!
//! The block is appended at the end of the file or replaced in place; every byte outside it is
//! kept (BOM, CRLF/LF) and `verify` proves that byte for byte. The table form and
//! `bearer_token_env_var` match `codex mcp add --url <URL> --bearer-token-env-var <VAR>`
//! (codex-cli 0.175.0's help, checked 2026-12-10); the TOML key itself is from documentation and
//! not verified against a real CLI (see [`super::COMPAT`]).
//!
//! Writing is byte level (above); reading and proof use `toml_edit`:
//! - the whole file must parse (`toml_edit::DocumentMut`), else [`RegError::Corrupt`]
//!   (`VerifyFailed` in `verify`);
//! - damaged, repeated or unbalanced markers, a block whose markers sit inside a string or
//!   whose table differs from what the block says (a stray key after it), or an append that
//!   would not parse / not leave the rest of the document identical (e.g. `mcp_servers` is an
//!   inline table) → [`RegError::Unsupported`];
//! - a table `mcp_servers.agettalk` outside our block in ANY TOML form (header, dotted key,
//!   inline table) → [`RegError::Collision`] for apply, [`RemoveOutcome::Foreign`] for remove.
//!   A mere mention of the word in a value or comment is not a collision;
//! - `verify` proves that, with `mcp_servers.agettalk` removed from both (an `mcp_servers`
//!   table left empty is dropped too), the parsed BEFORE and AFTER documents are equal, and
//!   that our table holds exactly `url` and `bearer_token_env_var`. Comments and whitespace are
//!   not part of the parsed comparison; the byte comparison outside the block covers them.

use std::collections::BTreeMap;
use std::path::Path;

use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::scan::{BOM, Change, MAX_CONFIG_BYTES, detect_eol};
use super::{
    AdapterId, AuthMode, Capabilities, CliAdapter, ConfigFormat, DetectInputs, DetectedVersion,
    Fingerprint, Hash, ManualGuide, Preview, RegError, RemoveOutcome, STATIC_TOKEN_PLACEHOLDER,
    ServerEntry, TargetFile, UNVERIFIED_LABEL, check_bom_eol, detect_common, fingerprint_of,
    preview_text, step,
};
use crate::challenge::sha256;

pub const BLOCK_BEGIN: &str = "# BEGIN agettalk (managed by Agettalk, do not edit)";
pub const BLOCK_END: &str = "# END agettalk";
/// npm package names whose `package.json` identifies Codex CLI (from documentation).
pub const PACKAGE_NAMES: [&str; 1] = ["@openai/codex"];
pub const FOLDER_PREFIXES: [&str; 2] = ["codex-cli", "codex"];

#[derive(Debug, Clone, Copy, Default)]
pub struct CodexAdapter;

/// Where our block is and whether someone else names `agettalk`.
#[derive(Debug)]
struct Layout<'a> {
    text: &'a str,
    content_start: usize,
    /// Byte range from the start of the BEGIN line to the end of the END line (with its EOL).
    block: Option<(usize, usize)>,
    foreign: bool,
    eol: &'static str,
}

/// TOML string literal (basic string).
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Our block for `url` / `var`, every line ending in `eol`.
pub fn render_block(url: &str, var: &str, eol: &str) -> String {
    let lines = [
        BLOCK_BEGIN.to_owned(),
        "[mcp_servers.agettalk]".to_owned(),
        format!("url = {}", toml_string(url)),
        format!("bearer_token_env_var = {}", toml_string(var)),
        BLOCK_END.to_owned(),
    ];
    let mut out = String::new();
    for l in lines {
        out.push_str(&l);
        out.push_str(eol);
    }
    out
}

/// Format-independent value tree: no comments, whitespace, quoting style or table layout.
#[derive(Debug, Clone, PartialEq)]
enum Node {
    Str(String),
    Int(i64),
    Float(String),
    Bool(bool),
    Date(String),
    Arr(Vec<Node>),
    Tab(BTreeMap<String, Node>),
}

fn node_of_value(v: &Value) -> Node {
    match v {
        Value::String(s) => Node::Str(s.value().clone()),
        Value::Integer(i) => Node::Int(*i.value()),
        Value::Float(f) => Node::Float(format!("{:?}", f.value())),
        Value::Boolean(b) => Node::Bool(*b.value()),
        Value::Datetime(d) => Node::Date(d.value().to_string()),
        Value::Array(a) => Node::Arr(a.iter().map(node_of_value).collect()),
        Value::InlineTable(t) => node_of_table(t),
    }
}

fn node_of_item(i: &Item) -> Option<Node> {
    match i {
        Item::None => None,
        Item::Value(v) => Some(node_of_value(v)),
        Item::Table(t) => Some(node_of_table(t)),
        Item::ArrayOfTables(a) => Some(Node::Arr(a.iter().map(|t| node_of_table(t)).collect())),
    }
}

fn node_of_table(t: &dyn TableLike) -> Node {
    Node::Tab(
        t.iter()
            .filter_map(|(k, v)| node_of_item(v).map(|n| (k.to_owned(), n)))
            .collect(),
    )
}

/// Parse TOML text (without BOM).
fn parse_doc(text: &str) -> Result<DocumentMut, RegError> {
    text.parse::<DocumentMut>().map_err(|_| RegError::Corrupt)
}

/// UTF-8 text of a file without its BOM.
fn body_str(bytes: &[u8]) -> Result<&str, RegError> {
    let b = bytes.strip_prefix(BOM).unwrap_or(bytes);
    std::str::from_utf8(b).map_err(|_| RegError::Corrupt)
}

/// The `mcp_servers.agettalk` item, in whatever form it was written.
fn our_item(doc: &DocumentMut) -> Option<&Item> {
    doc.get("mcp_servers")?.as_table_like()?.get("agettalk")
}

fn our_node(doc: &DocumentMut) -> Option<Node> {
    our_item(doc).and_then(node_of_item)
}

/// What our table must hold.
fn expected_node(url: &str, var: &str) -> Node {
    let mut m = BTreeMap::new();
    m.insert("url".to_owned(), Node::Str(url.to_owned()));
    m.insert("bearer_token_env_var".to_owned(), Node::Str(var.to_owned()));
    Node::Tab(m)
}

/// The document as a value tree with `mcp_servers.agettalk` removed (and an `mcp_servers`
/// table that this leaves empty dropped, so "absent" and "empty" compare equal).
fn canon_without_ours(doc: &DocumentMut) -> Node {
    let mut n = node_of_table(doc.as_table());
    if let Node::Tab(root) = &mut n {
        let empty = match root.get_mut("mcp_servers") {
            Some(Node::Tab(ms)) => {
                ms.remove("agettalk");
                ms.is_empty()
            }
            _ => false,
        };
        if empty {
            root.remove("mcp_servers");
        }
    }
    n
}

fn is_marker_like(body: &str) -> bool {
    let t = body.trim().to_ascii_lowercase();
    t.starts_with('#') && (t.contains("begin agettalk") || t.contains("end agettalk"))
}

fn layout(bytes: &[u8]) -> Result<Layout<'_>, RegError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(RegError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RegError::Corrupt)?;
    let content_start = if bytes.starts_with(BOM) { BOM.len() } else { 0 };
    let mut block = None;
    let mut begin: Option<usize> = None;
    let mut pos = content_start;
    while pos < text.len() {
        let end = text[pos..].find('\n').map_or(text.len(), |i| pos + i + 1);
        let line = &text[pos..end];
        let line_start = pos;
        pos = end;
        let body = line.strip_suffix('\n').unwrap_or(line);
        let body = body.strip_suffix('\r').unwrap_or(body);
        if body == BLOCK_BEGIN {
            if begin.is_some() || block.is_some() {
                return Err(RegError::Unsupported);
            }
            begin = Some(line_start);
            continue;
        }
        if body == BLOCK_END {
            let Some(b) = begin.take() else {
                return Err(RegError::Unsupported);
            };
            block = Some((b, end));
            continue;
        }
        if begin.is_some() {
            // Inside our block: ours (ownership is checked by fingerprint on removal).
            continue;
        }
        if is_marker_like(body) {
            return Err(RegError::Unsupported);
        }
    }
    if begin.is_some() {
        return Err(RegError::Unsupported);
    }
    let whole = parse_doc(&text[content_start..]);
    let foreign = match (block, whole) {
        (None, Ok(doc)) => our_item(&doc).is_some(),
        (None, Err(e)) => return Err(e),
        (Some((s, e)), whole) => {
            let rest = [&text[content_start..s], &text[e..]].concat();
            let rest_doc = match parse_doc(&rest) {
                Ok(d) => d,
                // The file is broken even without our block.
                Err(_) if whole.is_err() => return Err(RegError::Corrupt),
                // Only our block makes it parse: its markers sit inside some construct.
                Err(_) => return Err(RegError::Unsupported),
            };
            if our_item(&rest_doc).is_some() {
                // Someone else's entry (the file only fails to parse because both exist).
                true
            } else {
                // Without it, the block must be a clean table that says what the block says.
                let doc = whole.map_err(|_| RegError::Unsupported)?;
                let block_doc = parse_doc(&text[s..e]).map_err(|_| RegError::Unsupported)?;
                let ours = our_node(&doc).ok_or(RegError::Unsupported)?;
                if Some(&ours) != our_node(&block_doc).as_ref()
                    || canon_without_ours(&doc) != canon_without_ours(&rest_doc)
                {
                    return Err(RegError::Unsupported);
                }
                false
            }
        }
    };
    Ok(Layout {
        text,
        content_start,
        block,
        foreign,
        eol: detect_eol(text),
    })
}

fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// URL and variable, or `ManualOnly` / `Invalid`.
fn desired_parts(desired: &ServerEntry) -> Result<(&str, &str), RegError> {
    let var = desired.env_var()?;
    Ok((desired.url.as_str(), var))
}

/// New bytes and what changed.
fn plan(current: &[u8], desired: &ServerEntry) -> Result<(Vec<u8>, Change), RegError> {
    let (url, var) = desired_parts(desired)?;
    let lay = layout(current)?;
    if lay.foreign {
        return Err(RegError::Collision);
    }
    let block = render_block(url, var, lay.eol);
    let out = match lay.block {
        Some((s, e)) => {
            if lay.text[s..e] == block {
                return Ok((current.to_vec(), Change::Unchanged));
            }
            let mut out = Vec::with_capacity(current.len() + block.len());
            out.extend_from_slice(&current[..s]);
            out.extend_from_slice(block.as_bytes());
            out.extend_from_slice(&current[e..]);
            (out, Change::Replaced)
        }
        None => {
            let mut out = current.to_vec();
            if lay.text.len() > lay.content_start && !lay.text.ends_with('\n') {
                out.extend_from_slice(lay.eol.as_bytes());
            }
            out.extend_from_slice(block.as_bytes());
            (out, Change::Added)
        }
    };
    if out.0.len() > MAX_CONFIG_BYTES {
        return Err(RegError::TooLarge);
    }
    check_semantics(current, &out.0, url, var).map_err(|e| match e {
        // The new text does not parse, or changes more than our table: the file's layout
        // (e.g. an inline `mcp_servers`) does not allow our append/replace.
        RegError::VerifyFailed | RegError::Corrupt => RegError::Unsupported,
        other => other,
    })?;
    Ok(out)
}

/// Parsed proof: `after` parses, our table holds exactly `url` / `var`, and with
/// `mcp_servers.agettalk` removed from both, `before` and `after` are the same document.
fn check_semantics(before: &[u8], after: &[u8], url: &str, var: &str) -> Result<(), RegError> {
    let a = parse_doc(body_str(after)?).map_err(|_| RegError::VerifyFailed)?;
    let b = parse_doc(body_str(before)?)?;
    if our_node(&a) != Some(expected_node(url, var))
        || canon_without_ours(&a) != canon_without_ours(&b)
    {
        return Err(RegError::VerifyFailed);
    }
    Ok(())
}

fn outside(bytes: &[u8], block: Option<(usize, usize)>) -> Vec<u8> {
    match block {
        Some((s, e)) => [&bytes[..s], &bytes[e..]].concat(),
        None => bytes.to_vec(),
    }
}

fn verify_bytes(before: &[u8], written: &[u8], desired: &ServerEntry) -> Result<(), RegError> {
    let (url, var) = desired_parts(desired)?;
    let b = layout(before)?;
    if b.foreign {
        return Err(RegError::Collision);
    }
    let w = layout(written).map_err(|_| RegError::VerifyFailed)?;
    if w.foreign {
        return Err(RegError::VerifyFailed);
    }
    let (s, e) = w.block.ok_or(RegError::VerifyFailed)?;
    if w.text[s..e] != render_block(url, var, w.eol) {
        return Err(RegError::VerifyFailed);
    }
    check_bom_eol(before, written)?;
    check_semantics(before, written, url, var)?;
    let out_w = outside(written, w.block);
    let out_b = outside(before, b.block);
    if out_w == out_b {
        return Ok(());
    }
    // Appended to a file whose last line had no line ending: exactly that EOL was added.
    let appended_eol = b.block.is_none()
        && e == written.len()
        && before.len() > b.content_start
        && !before.ends_with(b"\n")
        && out_w == [before, w.eol.as_bytes()].concat();
    if appended_eol {
        Ok(())
    } else {
        Err(RegError::VerifyFailed)
    }
}

impl CliAdapter for CodexAdapter {
    fn kind(&self) -> AdapterId {
        AdapterId::Codex
    }

    fn detect_version(&self, inputs: &DetectInputs) -> DetectedVersion {
        detect_common(inputs, &PACKAGE_NAMES, &FOLDER_PREFIXES)
    }

    fn target_files(&self, home: &Path) -> Vec<TargetFile> {
        vec![TargetFile {
            path: home.join(".codex").join("config.toml"),
            format: ConfigFormat::TomlManagedBlock,
            note: "Codex CLI config (Bridge edits only its marked block)",
        }]
    }

    /// Over the LF form of the block, so CRLF and LF files share one fingerprint.
    fn fingerprint(&self, desired: &ServerEntry) -> Result<Fingerprint, RegError> {
        let (url, var) = desired_parts(desired)?;
        Ok(fingerprint_of(self.kind(), &render_block(url, var, "\n")))
    }

    fn preview(&self, current: Option<&[u8]>, desired: &ServerEntry) -> Result<Preview, RegError> {
        let (url, var) = desired_parts(desired)?;
        let cur = current.unwrap_or(b"");
        let (after, change) = plan(cur, desired)?;
        let previous_len = layout(cur)?.block.map(|(s, e)| e - s);
        Ok(Preview {
            before_hash: sha256(cur),
            after_hash: sha256(&after),
            change,
            diff_text: preview_text(
                self.kind(),
                "[mcp_servers.agettalk] block",
                change,
                previous_len,
                &render_block(url, var, "\n"),
                var,
            ),
        })
    }

    fn apply_bytes(
        &self,
        current: Option<&[u8]>,
        expected_before_hash: &Hash,
        desired: &ServerEntry,
    ) -> Result<Vec<u8>, RegError> {
        desired_parts(desired)?;
        let cur = current.unwrap_or(b"");
        if sha256(cur) != *expected_before_hash {
            return Err(RegError::Changed);
        }
        let (after, _) = plan(cur, desired)?;
        verify_bytes(cur, &after, desired)?;
        Ok(after)
    }

    fn verify(
        &self,
        before: Option<&[u8]>,
        written: &[u8],
        desired: &ServerEntry,
    ) -> Result<(), RegError> {
        verify_bytes(before.unwrap_or(b""), written, desired)
    }

    fn remove_owned(
        &self,
        current: &[u8],
        fingerprint: &Fingerprint,
    ) -> Result<RemoveOutcome, RegError> {
        let lay = layout(current)?;
        let Some((s, e)) = lay.block else {
            return Ok(if lay.foreign {
                RemoveOutcome::Foreign
            } else {
                RemoveOutcome::Absent
            });
        };
        let mut body = lf(&lay.text[s..e]);
        if !body.ends_with('\n') {
            // END line at end of file without a line ending.
            body.push('\n');
        }
        if fingerprint_of(self.kind(), &body) != *fingerprint {
            return Ok(RemoveOutcome::Foreign);
        }
        let bytes = outside(current, lay.block);
        // What is left must still be valid TOML without any `agettalk` table.
        let left = parse_doc(body_str(&bytes)?).map_err(|_| RegError::Unsupported)?;
        if our_item(&left).is_some() {
            return Ok(RemoveOutcome::Foreign);
        }
        Ok(RemoveOutcome::Removed { bytes })
    }

    fn manual_guide(&self, desired: &ServerEntry, caps: &Capabilities) -> ManualGuide {
        let env_var = match &desired.auth {
            AuthMode::EnvRef { var_name } if caps.supports_env_ref() => Some(var_name.as_str()),
            _ => None,
        };
        let steps = match env_var {
            Some(var) => vec![
                step(
                    "Add this block at the end of ~/.codex/config.toml while Codex is closed.",
                    render_block(&desired.url, var, "\n"),
                ),
                step(
                    "Or let Codex add it (codex-cli with streamable HTTP support).",
                    format!(
                        "codex mcp add agettalk --url {} --bearer-token-env-var {var}",
                        desired.url
                    ),
                ),
                step(
                    "The CLI must start with this environment variable set (Bridge sets it for its own lanes).",
                    var.to_owned(),
                ),
            ],
            None => vec![step(
                "This CLI version can't refer to an environment variable. Use the read-only token shown once on the PC in the form your Codex version documents; Bridge never writes it.",
                format!(
                    "[mcp_servers.agettalk]\nurl = {}\n# token: {STATIC_TOKEN_PLACEHOLDER}\n",
                    toml_string(&desired.url)
                ),
            )],
        };
        ManualGuide {
            adapter: self.kind(),
            label: UNVERIFIED_LABEL,
            steps,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DEFAULT_TOKEN_VAR, content_hash};
    use super::*;

    const URL: &str = "http://127.0.0.1:47123/mcp";

    fn entry() -> ServerEntry {
        ServerEntry::new(
            URL,
            AuthMode::EnvRef {
                var_name: DEFAULT_TOKEN_VAR.to_owned(),
            },
        )
    }

    fn apply(cur: &[u8]) -> Result<Vec<u8>, RegError> {
        CodexAdapter.apply_bytes(Some(cur), &content_hash(Some(cur)), &entry())
    }

    #[test]
    fn block_added_at_end_and_outside_bytes_kept() {
        let before: &[u8] = b"model = \"o3\"\n\n[mcp_servers.other]\ncommand = \"x\"\n";
        let out = apply(before).unwrap();
        assert!(out.starts_with(before));
        assert_eq!(
            &out[before.len()..],
            render_block(URL, DEFAULT_TOKEN_VAR, "\n").as_bytes()
        );
    }

    #[test]
    fn missing_final_eol_and_bom_crlf() {
        let before: &[u8] = b"\xEF\xBB\xBFmodel = \"o3\"\r\nx = 1";
        let out = apply(before).unwrap();
        let block = render_block(URL, DEFAULT_TOKEN_VAR, "\r\n");
        let parts: [&[u8]; 3] = [before, b"\r\n", block.as_bytes()];
        let expected = parts.concat();
        assert_eq!(out, expected);
        CodexAdapter.verify(Some(before), &out, &entry()).unwrap();
    }

    #[test]
    fn block_replaced_in_place_and_removed() {
        let old = render_block("http://127.0.0.1:1/mcp", DEFAULT_TOKEN_VAR, "\n");
        let before = format!("a = 1\n{old}[profile.x]\nb = 2\n");
        let out = apply(before.as_bytes()).unwrap();
        let block = render_block(URL, DEFAULT_TOKEN_VAR, "\n");
        assert_eq!(
            String::from_utf8(out.clone()).unwrap(),
            format!("a = 1\n{block}[profile.x]\nb = 2\n")
        );
        let fp = CodexAdapter.fingerprint(&entry()).unwrap();
        match CodexAdapter.remove_owned(&out, &fp).unwrap() {
            RemoveOutcome::Removed { bytes } => assert_eq!(bytes, b"a = 1\n[profile.x]\nb = 2\n"),
            other => panic!("{other:?}"),
        }
        // Stale (edited) block: not ours any more.
        assert_eq!(
            CodexAdapter.remove_owned(before.as_bytes(), &fp).unwrap(),
            RemoveOutcome::Foreign
        );
    }

    #[test]
    fn crlf_block_has_same_fingerprint() {
        let out = apply(b"a = 1\r\n").unwrap();
        let fp = CodexAdapter.fingerprint(&entry()).unwrap();
        match CodexAdapter.remove_owned(&out, &fp).unwrap() {
            RemoveOutcome::Removed { bytes } => assert_eq!(bytes, b"a = 1\r\n"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn collision_with_foreign_table() {
        let fp = CodexAdapter.fingerprint(&entry()).unwrap();
        for foreign in [
            "[mcp_servers.agettalk]\nurl = \"x\"\n",
            "[mcp_servers.\"agettalk\"]\nurl = \"x\"\n",
            "[mcp_servers]\nagettalk = { url = \"x\" }\n",
            "mcp_servers.agettalk.url = \"x\"\n",
        ] {
            assert_eq!(
                apply(foreign.as_bytes()).unwrap_err(),
                RegError::Collision,
                "{foreign}"
            );
            assert_eq!(
                CodexAdapter.remove_owned(foreign.as_bytes(), &fp).unwrap(),
                RemoveOutcome::Foreign
            );
        }
        // A comment that mentions it is fine.
        assert!(apply(b"# agettalk lives below\na = 1\n").is_ok());
    }

    #[test]
    fn collision_in_forms_a_line_scan_could_miss() {
        let fp = CodexAdapter.fingerprint(&entry()).unwrap();
        let block = render_block(URL, DEFAULT_TOKEN_VAR, "\n");
        let with_block = format!("[mcp_servers.agettalk]\nurl = \"x\"\n{block}");
        for foreign in [
            "mcp_servers.agettalk.url = \"..\"\n",
            "mcp_servers = { agettalk = { url = \"x\" } }\n",
            "mcp_servers.\"agettalk\".url = \"x\"\n",
            "[mcp_servers.agettalk.headers]\nx = \"y\"\n",
            "[mcp_servers]\n\"agettalk\" = { url = \"x\" }\n",
            // Foreign entry next to our block: the file would not even parse as is.
            with_block.as_str(),
        ] {
            assert_eq!(
                apply(foreign.as_bytes()).unwrap_err(),
                RegError::Collision,
                "{foreign}"
            );
        }
        assert_eq!(
            CodexAdapter
                .remove_owned(b"mcp_servers.agettalk.url = \"..\"\n", &fp)
                .unwrap(),
            RemoveOutcome::Foreign
        );
    }

    #[test]
    fn multiline_string_mentioning_agettalk_is_no_collision() {
        let before = "note = \"\"\"\nagettalk is mentioned\n[mcp_servers.agettalk]\nurl = \"x\"\n\"\"\"\nlit = '''\nagettalk\n'''\n";
        let out = apply(before.as_bytes()).unwrap();
        assert!(out.starts_with(before.as_bytes()));
        assert_eq!(
            &out[before.len()..],
            render_block(URL, DEFAULT_TOKEN_VAR, "\n").as_bytes()
        );
        CodexAdapter
            .verify(Some(before.as_bytes()), &out, &entry())
            .unwrap();
        // Idempotent, and removal restores the exact file.
        assert_eq!(apply(&out).unwrap(), out);
        let fp = CodexAdapter.fingerprint(&entry()).unwrap();
        assert_eq!(
            CodexAdapter.remove_owned(&out, &fp).unwrap(),
            RemoveOutcome::Removed {
                bytes: before.as_bytes().to_vec()
            }
        );
        assert_eq!(
            CodexAdapter.remove_owned(before.as_bytes(), &fp).unwrap(),
            RemoveOutcome::Absent
        );
    }

    #[test]
    fn invalid_toml_before_is_rejected() {
        for bad in ["a = = 1\n", "[x\n", "a = 1\na = 2\n", "[t]\n[t]\n"] {
            assert_eq!(
                apply(bad.as_bytes()).unwrap_err(),
                RegError::Corrupt,
                "{bad}"
            );
        }
    }

    #[test]
    fn multiline_constructs_are_fine_when_they_parse() {
        let before = "a = \"\"\"\nx\n\"\"\"\nb = [\n  1,\n  2,\n]\n[t]\nc = '''\ny\n'''\n";
        let out = apply(before.as_bytes()).unwrap();
        assert!(out.starts_with(before.as_bytes()));
        CodexAdapter
            .verify(Some(before.as_bytes()), &out, &entry())
            .unwrap();
        // Replace in place with a different URL, text around it untouched.
        let old = render_block("http://127.0.0.1:1/mcp", DEFAULT_TOKEN_VAR, "\n");
        let file = format!("a = \"\"\"\nx\n\"\"\"\n{old}[t]\nc = '''\ny\n'''\n");
        let out = apply(file.as_bytes()).unwrap();
        let block = render_block(URL, DEFAULT_TOKEN_VAR, "\n");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("a = \"\"\"\nx\n\"\"\"\n{block}[t]\nc = '''\ny\n'''\n")
        );
    }

    #[test]
    fn markers_inside_a_string_are_not_our_block() {
        let block = render_block(URL, DEFAULT_TOKEN_VAR, "\n");
        let file = format!("a = \"\"\"\n{block}\"\"\"\n");
        assert_eq!(apply(file.as_bytes()).unwrap_err(), RegError::Unsupported);
    }

    #[test]
    fn append_into_inline_mcp_servers_is_unsupported() {
        // Parses, no `agettalk` in it, but a header can't extend an inline table.
        assert_eq!(
            apply(b"mcp_servers = { x = { url = \"y\" } }\n").unwrap_err(),
            RegError::Unsupported
        );
    }

    #[test]
    fn verify_rejects_unparsable_after() {
        let before: &[u8] = b"a = 1\n";
        let mut out = apply(before).unwrap();
        out.extend_from_slice(b"[broken\n");
        assert_eq!(
            CodexAdapter.verify(Some(before), &out, &entry()),
            Err(RegError::VerifyFailed)
        );
        // Unparsable BEFORE: verify refuses it too.
        let good = apply(before).unwrap();
        assert_eq!(
            CodexAdapter.verify(Some(b"a = = 1\n"), &good, &entry()),
            Err(RegError::Corrupt)
        );
    }

    #[test]
    fn verify_rejects_semantic_change_outside_our_table() {
        // Same bytes outside the block is not enough on its own: a key that lands in our
        // table (stray key after the block) is a change, rejected by the parsed comparison.
        let before: &[u8] = b"a = 1\n";
        let mut out = apply(before).unwrap();
        out.extend_from_slice(b"extra = true\n");
        assert!(CodexAdapter.verify(Some(before), &out, &entry()).is_err());
    }

    fn canon(s: &str) -> Node {
        canon_without_ours(&parse_doc(s).unwrap())
    }

    #[test]
    fn semantic_comparison_ignores_only_our_table() {
        let bare = canon("a = 1\n[t]\nb = \"x\"\n");
        // Our table (any content), comments, quoting style and whitespace do not matter.
        assert_eq!(
            bare,
            canon("a   =   1 # c\n[mcp_servers.agettalk]\nurl = 'u'\n[t]\nb = \"x\"\n")
        );
        assert_eq!(bare, canon("a = 1\n[mcp_servers]\n[t]\nb = \"x\"\n"));
        // Anything else matters.
        assert_ne!(bare, canon("a = 2\n[t]\nb = \"x\"\n"));
        assert_ne!(bare, canon("a = 1\n[t]\nb = \"y\"\n"));
        assert_ne!(
            bare,
            canon("a = 1\n[t]\nb = \"x\"\n[mcp_servers.other]\nc = 1\n")
        );
        assert_ne!(bare, canon("a = 1\n[t]\nb = \"x\"\nz = 0\n"));
    }

    #[test]
    fn refuses_unsupported_layouts() {
        let bads: [&str; 5] = [
            "# BEGIN agettalk\n",
            &format!("{BLOCK_BEGIN}\n[mcp_servers.agettalk]\n"),
            &format!("{BLOCK_END}\n"),
            &format!("{0}{0}", render_block(URL, DEFAULT_TOKEN_VAR, "\n")),
            &format!("{}stray = 1\n", render_block(URL, DEFAULT_TOKEN_VAR, "\n")),
        ];
        for bad in bads {
            assert_eq!(
                apply(bad.as_bytes()).unwrap_err(),
                RegError::Unsupported,
                "{bad}"
            );
        }
        assert_eq!(apply(b"a = \"open\n").unwrap_err(), RegError::Corrupt);
        assert_eq!(apply(b"\xff").unwrap_err(), RegError::Corrupt);
        let big = vec![b'#'; MAX_CONFIG_BYTES + 1];
        assert_eq!(apply(&big).unwrap_err(), RegError::TooLarge);
    }

    #[test]
    fn verify_detects_outside_change() {
        let before: &[u8] = b"a = 1\n";
        let out = apply(before).unwrap();
        let tampered = String::from_utf8(out).unwrap().replace("a = 1", "a = 2");
        assert_eq!(
            CodexAdapter.verify(Some(before), tampered.as_bytes(), &entry()),
            Err(RegError::VerifyFailed)
        );
    }

    #[test]
    fn preview_shows_block_not_old_content() {
        let old = "# BEGIN agettalk (managed by Agettalk, do not edit)\n[mcp_servers.agettalk]\nurl = \"http://127.0.0.1:1/mcp\"\nbearer_token_env_var = \"OLD_SECRET_NAME\"\n# END agettalk\n";
        let p = CodexAdapter
            .preview(Some(old.as_bytes()), &entry())
            .unwrap();
        assert_eq!(p.change, Change::Replaced);
        assert!(!p.diff_text.contains("OLD_SECRET_NAME"));
        assert!(
            p.diff_text
                .contains("+ bearer_token_env_var = \"AGETTALK_MCP_TOKEN\"")
        );
    }
}
