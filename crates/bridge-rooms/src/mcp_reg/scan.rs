//! Strict, position-tracking JSON scanner and byte splicer for CLI MCP registration
//! (design: docs/design/ai-talk-orchestration.md §9.2; SEC-REG-07, SEC-REG-08).
//!
//! `serde_json` (without `preserve_order`) would reorder and reformat a whole settings file.
//! Instead this scanner validates the file and records the byte span of every object member,
//! so a change replaces **only** the span of `mcpServers.agettalk` (or inserts one member) and
//! keeps every other byte: BOM, CRLF/LF, indentation, key order, number spelling.
//!
//! Strictness (fail closed, the caller falls back to the manual guide):
//! - comments (`//`, `/* */`), trailing commas and duplicate keys (after escape decoding) in
//!   any object are [`RegError::Unsupported`]; a root that is not an object is `Unsupported`;
//! - any other syntax error, invalid UTF-8 or a lone surrogate escape is [`RegError::Corrupt`];
//! - more than [`MAX_CONFIG_BYTES`] is [`RegError::TooLarge`], nesting deeper than
//!   [`MAX_JSON_DEPTH`] is [`RegError::TooDeep`].
//!
//! Pure logic: callers pass bytes and receive bytes. Nothing here opens a file.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::Value;

use super::RegError;

/// Largest config file Bridge reads or writes (SEC-REG-07).
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Deepest object/array nesting accepted (the root object is depth 1).
pub const MAX_JSON_DEPTH: usize = 64;
/// UTF-8 byte order mark. Kept as is when present.
pub const BOM: &[u8] = b"\xEF\xBB\xBF";
/// Top-level key that holds the MCP servers in the JSON configs handled here.
pub const SERVERS_KEY: &str = "mcpServers";

/// One `"key": value` member of an object.
#[derive(Debug, Clone)]
pub struct Member {
    /// Key after escape decoding.
    pub key: String,
    /// Byte offset of the opening quote of the key.
    pub key_start: usize,
    pub value: Node,
}

#[derive(Debug, Clone)]
pub enum NodeKind {
    Object(Vec<Member>),
    /// String, number, literal or array (array elements are validated, not kept).
    Other,
}

/// A JSON value and its byte span `start..end` in the full input (offsets include the BOM).
#[derive(Debug, Clone)]
pub struct Node {
    pub start: usize,
    pub end: usize,
    pub kind: NodeKind,
}

impl Node {
    pub fn members(&self) -> Option<&[Member]> {
        match &self.kind {
            NodeKind::Object(m) => Some(m),
            NodeKind::Other => None,
        }
    }
}

/// A validated document. `root` is `None` for an empty or whitespace-only file.
#[derive(Debug)]
pub struct Doc<'a> {
    pub text: &'a str,
    /// 3 when the file starts with a BOM, else 0.
    pub content_start: usize,
    pub root: Option<Node>,
}

/// What a splice did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Added,
    Replaced,
    /// Our entry already had exactly the desired value; the bytes are returned unchanged.
    Unchanged,
}

/// Result of [`splice_server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spliced {
    pub bytes: Vec<u8>,
    pub change: Change,
    /// Length in bytes of the value that was there before (never its content: it may hold a
    /// secret written by someone else).
    pub previous_len: Option<usize>,
    /// `(start, end, len)`: the input's bytes `start..end` were replaced by `len` new bytes;
    /// everything before `start` and from `end` on is the input's, byte for byte (`(0, 0, 0)`
    /// when unchanged). Checked again by `mcp_reg::json_verify`.
    pub span: (usize, usize, usize),
}

/// Small JSON value we render ourselves (string leaves, ordered object members).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lit {
    Str(String),
    Obj(Vec<(String, Lit)>),
}

impl Lit {
    pub fn to_value(&self) -> Value {
        match self {
            Lit::Str(s) => Value::String(s.clone()),
            Lit::Obj(m) => {
                let mut map = serde_json::Map::new();
                for (k, v) in m {
                    map.insert(k.clone(), v.to_value());
                }
                Value::Object(map)
            }
        }
    }
}

/// Validate `bytes` strictly and record member spans.
pub fn parse(bytes: &[u8]) -> Result<Doc<'_>, RegError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(RegError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RegError::Corrupt)?;
    let content_start = if bytes.starts_with(BOM) { BOM.len() } else { 0 };
    let mut p = Parser {
        text,
        b: bytes,
        pos: content_start,
    };
    p.ws()?;
    if p.pos == bytes.len() {
        return Ok(Doc {
            text,
            content_start,
            root: None,
        });
    }
    let is_object = p.peek() == Some(b'{');
    let root = p.value(0)?;
    p.ws()?;
    if p.pos != bytes.len() {
        return Err(RegError::Corrupt);
    }
    if !is_object {
        return Err(RegError::Unsupported);
    }
    Ok(Doc {
        text,
        content_start,
        root: Some(root),
    })
}

struct Parser<'a> {
    text: &'a str,
    b: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    /// JSON whitespace. A `/` (start of a comment) outside a string is refused.
    fn ws(&mut self) -> Result<(), RegError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.pos += 1,
                Some(b'/') => return Err(RegError::Unsupported),
                _ => return Ok(()),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node, RegError> {
        let start = self.pos;
        match self.peek() {
            Some(b'{') => {
                if depth + 1 > MAX_JSON_DEPTH {
                    return Err(RegError::TooDeep);
                }
                self.object(depth + 1)
            }
            Some(b'[') => {
                if depth + 1 > MAX_JSON_DEPTH {
                    return Err(RegError::TooDeep);
                }
                self.array(depth + 1)
            }
            Some(b'"') => {
                self.string()?;
                Ok(self.other(start))
            }
            Some(b't') => self.literal(start, b"true"),
            Some(b'f') => self.literal(start, b"false"),
            Some(b'n') => self.literal(start, b"null"),
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Ok(self.other(start))
            }
            _ => Err(RegError::Corrupt),
        }
    }

    fn other(&self, start: usize) -> Node {
        Node {
            start,
            end: self.pos,
            kind: NodeKind::Other,
        }
    }

    fn literal(&mut self, start: usize, word: &[u8]) -> Result<Node, RegError> {
        if self.b.get(self.pos..self.pos + word.len()) != Some(word) {
            return Err(RegError::Corrupt);
        }
        self.pos += word.len();
        Ok(self.other(start))
    }

    fn object(&mut self, depth: usize) -> Result<Node, RegError> {
        let start = self.pos;
        self.pos += 1; // '{'
        let mut members = Vec::new();
        let mut keys = BTreeSet::new();
        self.ws()?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Node {
                start,
                end: self.pos,
                kind: NodeKind::Object(members),
            });
        }
        loop {
            self.ws()?;
            match self.peek() {
                Some(b'"') => {}
                // `{"a": 1,}`: a trailing comma.
                Some(b'}') => return Err(RegError::Unsupported),
                _ => return Err(RegError::Corrupt),
            }
            let key_start = self.pos;
            let key = self.string()?;
            if !keys.insert(key.clone()) {
                return Err(RegError::Unsupported);
            }
            self.ws()?;
            if self.peek() != Some(b':') {
                return Err(RegError::Corrupt);
            }
            self.pos += 1;
            self.ws()?;
            let value = self.value(depth)?;
            members.push(Member {
                key,
                key_start,
                value,
            });
            self.ws()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(RegError::Corrupt),
            }
        }
        Ok(Node {
            start,
            end: self.pos,
            kind: NodeKind::Object(members),
        })
    }

    fn array(&mut self, depth: usize) -> Result<Node, RegError> {
        let start = self.pos;
        self.pos += 1; // '['
        self.ws()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(self.other(start));
        }
        loop {
            self.ws()?;
            if self.peek() == Some(b']') {
                // `[1,]`: a trailing comma.
                return Err(RegError::Unsupported);
            }
            self.value(depth)?;
            self.ws()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(RegError::Corrupt),
            }
        }
        Ok(self.other(start))
    }

    fn hex4(&mut self) -> Result<u32, RegError> {
        let digits = self
            .b
            .get(self.pos..self.pos + 4)
            .ok_or(RegError::Corrupt)?;
        let mut v = 0u32;
        for d in digits {
            let n = char::from(*d).to_digit(16).ok_or(RegError::Corrupt)?;
            v = v * 16 + n;
        }
        self.pos += 4;
        Ok(v)
    }

    /// A string starting at the opening quote; returns the decoded text.
    fn string(&mut self) -> Result<String, RegError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(RegError::Corrupt)?;
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let e = self.peek().ok_or(RegError::Corrupt)?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.b.get(self.pos..self.pos + 2) != Some(b"\\u".as_slice()) {
                                    return Err(RegError::Corrupt);
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(RegError::Corrupt);
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(RegError::Corrupt);
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or(RegError::Corrupt)?);
                        }
                        _ => return Err(RegError::Corrupt),
                    }
                }
                0x00..=0x1F => return Err(RegError::Corrupt),
                _ => {
                    // `pos` is always on a char boundary: it only moves past ASCII bytes or
                    // whole chars.
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or(RegError::Corrupt)?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn digits(&mut self) -> usize {
        let from = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - from
    }

    fn number(&mut self) -> Result<(), RegError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(RegError::Corrupt),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(RegError::Corrupt);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(RegError::Corrupt);
            }
        }
        Ok(())
    }
}

/// Line ending for new text: the first line ending found in the file, LF when there is none.
pub fn detect_eol(text: &str) -> &'static str {
    match text.find('\n') {
        Some(i) if i > 0 && text.as_bytes()[i - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

/// Indentation unit of the file: a tab when the first indented line starts with a tab,
/// otherwise the smallest run of leading spaces; two spaces when nothing is indented.
pub fn detect_unit(text: &str, content_start: usize) -> String {
    let mut min_spaces: Option<usize> = None;
    let mut first_seen = false;
    for line in text[content_start..].split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let lead = line.len() - line.trim_start_matches([' ', '\t']).len();
        if lead == 0 || lead == line.len() {
            continue;
        }
        if !first_seen && line.starts_with('\t') {
            return "\t".to_owned();
        }
        first_seen = true;
        let spaces = line.bytes().take_while(|c| *c == b' ').count();
        if spaces > 0 {
            min_spaces = Some(min_spaces.map_or(spaces, |m| m.min(spaces)));
        }
    }
    " ".repeat(min_spaces.unwrap_or(2))
}

/// Leading whitespace of the line that holds `pos`, or `None` when something other than
/// whitespace precedes `pos` on that line (compact layout).
pub fn line_indent(text: &str, content_start: usize, pos: usize) -> Option<&str> {
    let line_start = text[..pos]
        .rfind('\n')
        .map_or(content_start, |i| i + 1)
        .max(content_start);
    let lead = &text[line_start..pos];
    if lead.bytes().all(|c| c == b' ' || c == b'\t') {
        Some(lead)
    } else {
        None
    }
}

/// JSON string literal for `s`.
pub fn push_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Multi-line rendering: members one per line at `indent + unit`, closing brace at `indent`.
pub fn render_multi(lit: &Lit, indent: &str, eol: &str, unit: &str, out: &mut String) {
    match lit {
        Lit::Str(s) => push_json_string(s, out),
        Lit::Obj(m) if m.is_empty() => out.push_str("{}"),
        Lit::Obj(m) => {
            let inner = format!("{indent}{unit}");
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                out.push_str(eol);
                out.push_str(&inner);
                push_json_string(k, out);
                out.push_str(": ");
                render_multi(v, &inner, eol, unit, out);
                if i + 1 < m.len() {
                    out.push(',');
                }
            }
            out.push_str(eol);
            out.push_str(indent);
            out.push('}');
        }
    }
}

/// Single-line rendering: `{"k": v, "k2": v2}`.
pub fn render_compact(lit: &Lit, out: &mut String) {
    match lit {
        Lit::Str(s) => push_json_string(s, out),
        Lit::Obj(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                push_json_string(k, out);
                out.push_str(": ");
                render_compact(v, out);
            }
            out.push('}');
        }
    }
}

/// Canonical text of a value: keys sorted by code point, no whitespace. Independent of
/// `serde_json`'s map ordering feature, so it is stable for fingerprints.
pub fn canonical_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => push_json_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_string(k, out);
                out.push(':');
                if let Some(x) = m.get(k.as_str()) {
                    canonical_json(x, out);
                }
            }
            out.push('}');
        }
    }
}

fn replace(bytes: &[u8], start: usize, end: usize, new: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() - (end - start) + new.len());
    out.extend_from_slice(&bytes[..start]);
    out.extend_from_slice(new.as_bytes());
    out.extend_from_slice(&bytes[end..]);
    out
}

fn check_out_len(bytes: Vec<u8>) -> Result<Vec<u8>, RegError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        Err(RegError::TooLarge)
    } else {
        Ok(bytes)
    }
}

/// Parse the text of one value (already validated by [`parse`]).
fn value_of(text: &str) -> Result<Value, RegError> {
    serde_json::from_str(text).map_err(|_| RegError::Corrupt)
}

/// The `mcpServers` object of `doc` and the index of member `name` in it.
/// `Ok(None)` when the file is empty or has no `mcpServers`; `Unsupported` when `mcpServers`
/// is not an object.
pub fn find_server<'d>(
    doc: &'d Doc<'_>,
    name: &str,
) -> Result<Option<(&'d Node, Option<usize>)>, RegError> {
    let Some(root) = &doc.root else {
        return Ok(None);
    };
    let root_members = root.members().ok_or(RegError::Unsupported)?;
    let Some(servers) = root_members.iter().find(|m| m.key == SERVERS_KEY) else {
        return Ok(None);
    };
    let members = servers.value.members().ok_or(RegError::Unsupported)?;
    Ok(Some((
        &servers.value,
        members.iter().position(|m| m.key == name),
    )))
}

/// Text that inserts member `"key": lit` into object `obj` (whose key or brace sits at
/// `owner_pos`); returns the span to replace and the replacement.
fn insert_member(
    doc: &Doc<'_>,
    obj: &Node,
    owner_pos: usize,
    key: &str,
    lit: &Lit,
    eol: &str,
    unit: &str,
) -> (usize, usize, String) {
    let text = doc.text;
    let members = obj.members().unwrap_or(&[]);
    let mut out = String::new();
    match members.last() {
        None => {
            // `{}` (possibly with whitespace inside): replace the whole object.
            out.push('{');
            if text.contains('\n') {
                let owner = line_indent(text, doc.content_start, owner_pos).unwrap_or("");
                let inner = format!("{owner}{unit}");
                out.push_str(eol);
                out.push_str(&inner);
                push_json_string(key, &mut out);
                out.push_str(": ");
                render_multi(lit, &inner, eol, unit, &mut out);
                out.push_str(eol);
                out.push_str(owner);
            } else {
                push_json_string(key, &mut out);
                out.push_str(": ");
                render_compact(lit, &mut out);
            }
            out.push('}');
            (obj.start, obj.end, out)
        }
        Some(last) => {
            // Insert right after the last member's value: `,` + new member.
            out.push(',');
            match line_indent(text, doc.content_start, last.key_start) {
                Some(ind) => {
                    out.push_str(eol);
                    out.push_str(ind);
                    push_json_string(key, &mut out);
                    out.push_str(": ");
                    render_multi(lit, ind, eol, unit, &mut out);
                }
                None => {
                    out.push(' ');
                    push_json_string(key, &mut out);
                    out.push_str(": ");
                    render_compact(lit, &mut out);
                }
            }
            (last.value.end, last.value.end, out)
        }
    }
}

/// Set `mcpServers.<name>` to `lit`, changing only that span (or inserting one member / one
/// `mcpServers` object). Idempotent: when the current value already equals `lit`, the input
/// bytes are returned unchanged.
pub fn splice_server(bytes: &[u8], name: &str, lit: &Lit) -> Result<Spliced, RegError> {
    let doc = parse(bytes)?;
    let text = doc.text;
    let eol = detect_eol(text);
    let unit = detect_unit(text, doc.content_start);
    let servers_lit = || Lit::Obj(vec![(name.to_owned(), lit.clone())]);

    let Some(root) = &doc.root else {
        // Empty or whitespace-only file: keep those bytes and append a new document.
        let mut out = String::from(text);
        let root_lit = Lit::Obj(vec![(SERVERS_KEY.to_owned(), servers_lit())]);
        render_multi(&root_lit, "", eol, &unit, &mut out);
        out.push_str(eol);
        let added = out.len() - bytes.len();
        return Ok(Spliced {
            bytes: check_out_len(out.into_bytes())?,
            change: Change::Added,
            previous_len: None,
            span: (bytes.len(), bytes.len(), added),
        });
    };

    let root_members = root.members().ok_or(RegError::Unsupported)?;
    let Some(servers) = root_members.iter().find(|m| m.key == SERVERS_KEY) else {
        let (s, e, new) = insert_member(
            &doc,
            root,
            root.start,
            SERVERS_KEY,
            &servers_lit(),
            eol,
            &unit,
        );
        return Ok(Spliced {
            bytes: check_out_len(replace(bytes, s, e, &new))?,
            change: Change::Added,
            previous_len: None,
            span: (s, e, new.len()),
        });
    };
    let members = servers.value.members().ok_or(RegError::Unsupported)?;
    match members.iter().find(|m| m.key == name) {
        Some(existing) => {
            let old = &text[existing.value.start..existing.value.end];
            if value_of(old)? == lit.to_value() {
                return Ok(Spliced {
                    bytes: bytes.to_vec(),
                    change: Change::Unchanged,
                    previous_len: Some(old.len()),
                    span: (0, 0, 0),
                });
            }
            let mut new = String::new();
            match line_indent(text, doc.content_start, existing.key_start) {
                Some(ind) => render_multi(lit, ind, eol, &unit, &mut new),
                None => render_compact(lit, &mut new),
            }
            Ok(Spliced {
                bytes: check_out_len(replace(
                    bytes,
                    existing.value.start,
                    existing.value.end,
                    &new,
                ))?,
                change: Change::Replaced,
                previous_len: Some(old.len()),
                span: (existing.value.start, existing.value.end, new.len()),
            })
        }
        None => {
            let (s, e, new) = insert_member(
                &doc,
                &servers.value,
                servers.key_start,
                name,
                lit,
                eol,
                &unit,
            );
            Ok(Spliced {
                bytes: check_out_len(replace(bytes, s, e, &new))?,
                change: Change::Added,
                previous_len: None,
                span: (s, e, new.len()),
            })
        }
    }
}

/// The current value of `mcpServers.<name>`, parsed; `None` when absent.
pub fn server_value(bytes: &[u8], name: &str) -> Result<Option<Value>, RegError> {
    let doc = parse(bytes)?;
    match find_server(&doc, name)? {
        Some((obj, Some(i))) => {
            let members = obj.members().unwrap_or(&[]);
            let m = &members[i];
            Ok(Some(value_of(&doc.text[m.value.start..m.value.end])?))
        }
        _ => Ok(None),
    }
}

/// Remove member `mcpServers.<name>`; `Ok(None)` when it is absent. Removing the only member
/// leaves `"mcpServers": {}`. Ownership is the caller's check.
pub fn remove_server(bytes: &[u8], name: &str) -> Result<Option<Vec<u8>>, RegError> {
    let doc = parse(bytes)?;
    let Some((obj, Some(idx))) = find_server(&doc, name)? else {
        return Ok(None);
    };
    let members = obj.members().unwrap_or(&[]);
    let (s, e, new) = if members.len() == 1 {
        (obj.start, obj.end, "{}")
    } else if idx + 1 == members.len() {
        // Last member: drop `, "name": value` from the end of the previous value.
        (members[idx - 1].value.end, members[idx].value.end, "")
    } else {
        // Drop `"name": value,` and the whitespace up to the next key.
        (members[idx].key_start, members[idx + 1].key_start, "")
    };
    Ok(Some(replace(bytes, s, e, new)))
}

/// Parse a whole file to a value for semantic comparison; an empty file is `{}`.
/// The file must pass the strict [`parse`] first (so duplicates can't hide in serde's map).
pub fn document_value(bytes: &[u8]) -> Result<Value, RegError> {
    let doc = parse(bytes)?;
    match &doc.root {
        None => Ok(Value::Object(serde_json::Map::new())),
        Some(_) => value_of(&doc.text[doc.content_start..]),
    }
}

/// Paths (key segments) where `before` and `after` differ. Objects present on both sides are
/// compared key by key; a key on one side only, or any other differing value (arrays compared
/// whole), yields its path. Result is sorted.
pub fn semantic_diff(before: &Value, after: &Value) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut path = Vec::new();
    diff_into(before, after, &mut path, &mut out);
    out
}

fn diff_into(a: &Value, b: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let keys: BTreeSet<&String> = ma.keys().chain(mb.keys()).collect();
            for k in keys {
                path.push(k.clone());
                match (ma.get(k.as_str()), mb.get(k.as_str())) {
                    (Some(x), Some(y)) => diff_into(x, y, path, out),
                    _ => out.push(path.clone()),
                }
                path.pop();
            }
        }
        _ => {
            if a != b {
                out.push(path.clone());
            }
        }
    }
}

/// [`semantic_diff`] path list rendered as `a.b` strings (for messages and tests).
pub fn diff_paths(paths: &[Vec<String>]) -> Vec<String> {
    paths.iter().map(|p| p.join(".")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Lit {
        Lit::Obj(vec![
            ("type".into(), Lit::Str("http".into())),
            ("url".into(), Lit::Str("http://127.0.0.1:7777/mcp".into())),
        ])
    }

    fn s(b: &[u8]) -> &str {
        std::str::from_utf8(b).unwrap()
    }

    fn only_our_key_changed(before: &[u8], after: &[u8]) {
        let mut b = document_value(before).unwrap();
        if let Value::Object(m) = &mut b {
            m.entry(SERVERS_KEY.to_owned())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        }
        let a = document_value(after).unwrap();
        // An added entry is one path; a replaced object entry is reported key by key under it.
        let paths = semantic_diff(&b, &a);
        let ours = [SERVERS_KEY.to_owned(), "agettalk".to_owned()];
        assert!(!paths.is_empty(), "nothing changed");
        assert!(
            paths.iter().all(|p| p.starts_with(&ours)),
            "{:?}",
            diff_paths(&paths)
        );
    }

    #[test]
    fn splice_into_empty_file_creates_document() {
        let out = splice_server(b"", "agettalk", &entry()).unwrap();
        assert_eq!(out.change, Change::Added);
        assert_eq!(
            s(&out.bytes),
            "{\n  \"mcpServers\": {\n    \"agettalk\": {\n      \"type\": \"http\",\n      \"url\": \"http://127.0.0.1:7777/mcp\"\n    }\n  }\n}\n"
        );
        only_our_key_changed(b"", &out.bytes);
    }

    #[test]
    fn splice_into_file_without_servers_keeps_other_bytes() {
        let before = b"{\n    \"theme\": \"dark\",\n    \"n\": 1.50\n}\n";
        let out = splice_server(before, "agettalk", &entry()).unwrap();
        let text = s(&out.bytes);
        assert!(text.starts_with("{\n    \"theme\": \"dark\",\n    \"n\": 1.50,\n    \"mcpServers\": {\n        \"agettalk\": {\n"));
        assert!(text.ends_with("\n    }\n}\n"));
        only_our_key_changed(before, &out.bytes);
    }

    #[test]
    fn splice_next_to_other_servers_changes_only_our_key() {
        let before = b"{\"mcpServers\": {\"other\": {\"url\": \"x\", \"headers\": {\"A\": \"secret\"}}}, \"z\": [1,2]}";
        let out = splice_server(before, "agettalk", &entry()).unwrap();
        assert_eq!(
            s(&out.bytes),
            "{\"mcpServers\": {\"other\": {\"url\": \"x\", \"headers\": {\"A\": \"secret\"}}, \"agettalk\": {\"type\": \"http\", \"url\": \"http://127.0.0.1:7777/mcp\"}}, \"z\": [1,2]}"
        );
        only_our_key_changed(before, &out.bytes);
    }

    #[test]
    fn replace_existing_value_and_idempotent() {
        let before =
            b"{\n  \"mcpServers\": {\n    \"agettalk\": {\"url\": \"old\"},\n    \"b\": {}\n  }\n}";
        let once = splice_server(before, "agettalk", &entry()).unwrap();
        assert_eq!(once.change, Change::Replaced);
        assert_eq!(once.previous_len, Some(14));
        only_our_key_changed(before, &once.bytes);
        let twice = splice_server(&once.bytes, "agettalk", &entry()).unwrap();
        assert_eq!(twice.change, Change::Unchanged);
        assert_eq!(twice.bytes, once.bytes);
    }

    #[test]
    fn bom_and_crlf_preserved() {
        let before = b"\xEF\xBB\xBF{\r\n\t\"a\": \"\\u00e9\\n\",\r\n\t\"mcpServers\": {}\r\n}\r\n";
        let out = splice_server(before, "agettalk", &entry()).unwrap();
        assert!(out.bytes.starts_with(BOM));
        let text = s(&out.bytes[3..]);
        assert!(!text.replace("\r\n", "").contains('\n'), "no bare LF");
        assert!(text.contains("\r\n\t\t\"agettalk\": {\r\n\t\t\t\"type\""));
        assert!(text.starts_with("{\r\n\t\"a\": \"\\u00e9\\n\",\r\n"));
        only_our_key_changed(before, &out.bytes);
    }

    #[test]
    fn refuses_comments_trailing_commas_duplicates() {
        let unsupported: [&[u8]; 8] = [
            b"{\"a\": 1 // c\n}",
            b"/* c */ {}",
            b"{\"a\": 1,}",
            b"{\"a\": [1,]}",
            b"{\"a\": 1, \"a\": 2}",
            b"{\"a\": 1, \"\\u0061\": 2}",
            b"{\"m\": {\"x\": 1, \"x\": 1}}",
            b"[1]",
        ];
        for bad in unsupported {
            assert_eq!(
                parse(bad).unwrap_err(),
                RegError::Unsupported,
                "{:?}",
                s(bad)
            );
        }
        let corrupt: [&[u8]; 7] = [
            b"{",
            b"{\"a\" 1}",
            b"{\"a\": tru}",
            b"{\"a\": 01}",
            b"{} x",
            b"{\"a\": \"\\ud800\"}",
            b"\xff",
        ];
        for bad in corrupt {
            assert_eq!(parse(bad).unwrap_err(), RegError::Corrupt);
        }
        // A `/` inside a string is fine.
        assert!(parse(b"{\"u\": \"http://x//y\"}").is_ok());
    }

    #[test]
    fn refuses_size_and_depth() {
        let big = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert_eq!(parse(&big).unwrap_err(), RegError::TooLarge);
        let ok = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH - 1),
            "]".repeat(MAX_JSON_DEPTH - 1)
        );
        assert!(parse(format!("{{\"a\":{ok}}}").as_bytes()).is_ok());
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert_eq!(
            parse(format!("{{\"a\":{deep}}}").as_bytes()).unwrap_err(),
            RegError::TooDeep
        );
    }

    #[test]
    fn servers_not_object_is_unsupported() {
        assert_eq!(
            splice_server(b"{\"mcpServers\": []}", "agettalk", &entry()).unwrap_err(),
            RegError::Unsupported
        );
    }

    #[test]
    fn remove_member_positions() {
        let only = b"{\"mcpServers\": {\"agettalk\": {}}}";
        assert_eq!(
            s(&remove_server(only, "agettalk").unwrap().unwrap()),
            "{\"mcpServers\": {}}"
        );
        let first = b"{\"mcpServers\": {\n  \"agettalk\": 1,\n  \"b\": 2\n}}";
        assert_eq!(
            s(&remove_server(first, "agettalk").unwrap().unwrap()),
            "{\"mcpServers\": {\n  \"b\": 2\n}}"
        );
        let last = b"{\"mcpServers\": {\n  \"b\": 2,\n  \"agettalk\": 1\n}}";
        assert_eq!(
            s(&remove_server(last, "agettalk").unwrap().unwrap()),
            "{\"mcpServers\": {\n  \"b\": 2\n}}"
        );
        assert_eq!(remove_server(b"{}", "agettalk").unwrap(), None);
    }

    #[test]
    fn semantic_diff_reports_paths() {
        let a: Value = serde_json::from_str(r#"{"x":1,"m":{"k":[1],"j":2}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"m":{"j":2,"k":[2]},"x":1,"y":0}"#).unwrap();
        assert_eq!(diff_paths(&semantic_diff(&a, &b)), vec!["m.k", "y"]);
        assert!(semantic_diff(&a, &a).is_empty());
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"d":"x","c":null}}"#).unwrap();
        let mut out = String::new();
        canonical_json(&v, &mut out);
        assert_eq!(out, r#"{"a":{"c":null,"d":"x"},"b":1}"#);
    }
}
