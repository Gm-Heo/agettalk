//! Value-scan redaction of filled credentials (docs/design/agent-browser.md "Redaction").
//!
//! The owner allowed JavaScript evaluation and copy/paste in the agent browser (2026-12-15), so
//! an agent can read a filled password back out of the page (`input.value`, the clipboard). Every
//! text the Bridge hands back to an agent (tool results, evaluation results, clipboard reads,
//! page text, accessibility trees, console lines) goes through [`Redactor::redact`] first, which
//! replaces every occurrence of a secret filled in that browser context, and of its common
//! encodings, with [`MASK`].
//!
//! Forms covered (each one has a test):
//! - the value itself, also with ASCII letters' case changed (`toUpperCase`; a case change of
//!   non-ASCII letters is not covered), and reversed;
//! - JSON string escaping (`JSON.stringify`);
//! - URL encoding: `encodeURIComponent`, form encoding (`+` for space), every byte as `%XX`;
//!   hex digits in either case;
//! - hex of the UTF-8 bytes, either case;
//! - Base64, standard and URL-safe alphabets, with or without padding, **also when the secret
//!   is in the middle of a longer encoded text** (all three byte alignments; only the characters
//!   that depend on the secret alone are matched).
//!
//! **Residual risk (by design, owner decision):** this is a value scan, not a sandbox. Any
//! transform not listed (XOR, character codes, splitting into pieces, compression, encryption,
//! one character per call) passes, and so does a screenshot of the value rendered as text. Page
//! JavaScript can also send the value over the network itself. See the design document.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use zeroize::Zeroizing;

/// What a secret is replaced with.
pub const MASK: &str = "[가림]";

/// Shortest encoded form searched for (Base64 pieces). Shorter pieces would mask ordinary text.
const MIN_ENCODED_NEEDLE: usize = 4;

/// `encodeURIComponent` leaves these as they are.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// The secrets filled in one browser context and the forms searched for. Every copy is wiped on
/// drop. `Debug` shows counts only.
#[derive(Default)]
pub struct Redactor {
    /// Matched exactly (Base64 is case sensitive).
    exact: Vec<Zeroizing<String>>,
    /// ASCII lower case; matched against the ASCII-lower-cased text.
    folded: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor")
            .field("exact", &self.exact.len())
            .field("folded", &self.folded.len())
            .finish()
    }
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.folded.is_empty()
    }

    /// Add a filled secret. An empty secret adds nothing.
    pub fn add_secret(&mut self, secret: &str) {
        if secret.is_empty() {
            return;
        }
        let mut folded: Vec<Zeroizing<String>> = Vec::new();
        folded.push(Zeroizing::new(secret.to_owned()));
        folded.push(Zeroizing::new(secret.chars().rev().collect()));
        let json = Zeroizing::new(serde_json::to_string(secret).unwrap_or_default());
        if json.len() >= 2 {
            folded.push(Zeroizing::new(json[1..json.len() - 1].to_owned()));
        }
        let uri = Zeroizing::new(utf8_percent_encode(secret, URI_COMPONENT).to_string());
        folded.push(Zeroizing::new(uri.replace("%20", "+")));
        folded.push(uri);
        folded.push(Zeroizing::new(
            utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string(),
        ));
        let mut every = Zeroizing::new(String::with_capacity(secret.len() * 3));
        let mut hex = Zeroizing::new(String::with_capacity(secret.len() * 2));
        for b in secret.bytes() {
            every.push('%');
            push_hex(&mut every, b);
            push_hex(&mut hex, b);
        }
        folded.push(every);
        folded.push(hex);
        for n in folded {
            let n = Zeroizing::new(n.to_ascii_lowercase());
            if !n.is_empty() && !self.folded.iter().any(|x| **x == *n) {
                self.folded.push(n);
            }
        }
        for piece in base64_pieces(secret.as_bytes()) {
            if piece.len() >= MIN_ENCODED_NEEDLE && !self.exact.iter().any(|x| **x == *piece) {
                self.exact.push(piece);
            }
        }
    }

    /// `text` with every secret form replaced by [`MASK`]. Overlapping hits are merged.
    pub fn redact(&self, text: &str) -> String {
        if self.is_empty() {
            return text.to_owned();
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for n in &self.exact {
            find_all(text, n, &mut ranges);
        }
        if !self.folded.is_empty() {
            // Same byte offsets as `text`: only ASCII letters change.
            let lowered = Zeroizing::new(text.to_ascii_lowercase());
            for n in &self.folded {
                find_all(&lowered, n, &mut ranges);
            }
        }
        if ranges.is_empty() {
            return text.to_owned();
        }
        ranges.sort_unstable();
        let mut out = String::with_capacity(text.len());
        let mut pos = 0;
        let mut i = 0;
        while i < ranges.len() {
            let (start, mut end) = ranges[i];
            i += 1;
            while i < ranges.len() && ranges[i].0 <= end {
                end = end.max(ranges[i].1);
                i += 1;
            }
            // Merged groups are disjoint and ascending, so `start > pos` here (or both 0).
            out.push_str(&text[pos..start]);
            out.push_str(MASK);
            pos = end;
        }
        out.push_str(&text[pos..]);
        out
    }

    /// [`Self::redact`] on every string of a JSON value, object keys included.
    pub fn redact_json(&self, v: &mut Value) {
        if self.is_empty() {
            return;
        }
        match v {
            Value::String(s) => {
                let r = self.redact(s);
                if r != *s {
                    *s = r;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.redact_json(x)),
            Value::Object(m) => {
                let old = std::mem::take(m);
                for (k, mut x) in old {
                    self.redact_json(&mut x);
                    m.insert(self.redact(&k), x);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn push_hex(s: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    s.push(HEX[usize::from(b >> 4)] as char);
    s.push(HEX[usize::from(b & 0xf)] as char);
}

/// Every occurrence of `needle` in `hay`, overlapping ones included, as byte ranges. A match of
/// valid UTF-8 in valid UTF-8 starts and ends on character boundaries.
fn find_all(hay: &str, needle: &str, out: &mut Vec<(usize, usize)>) {
    let step = needle.chars().next().map_or(1, char::len_utf8);
    let mut from = 0;
    while from <= hay.len() {
        let Some(p) = hay[from..].find(needle) else {
            break;
        };
        let at = from + p;
        out.push((at, at + needle.len()));
        from = at + step;
    }
}

/// The Base64 characters that depend on `secret` alone, for each of the three byte alignments
/// the secret can have inside a longer encoded text, in both alphabets. With `k` bytes before
/// the secret, character `i` covers bits `6i..6i+6`; it is free of other bytes when
/// `6i >= 8k` and `6i + 6 <= 8(k + n)`.
fn base64_pieces(secret: &[u8]) -> Vec<Zeroizing<String>> {
    let n = secret.len();
    let mut out = Vec::new();
    for k in 0..3usize {
        let mut buf = Zeroizing::new(vec![0u8; k + n]);
        buf[k..].copy_from_slice(secret);
        let first = (8 * k).div_ceil(6);
        let end = 8 * (k + n) / 6;
        if end <= first {
            continue;
        }
        for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            let enc = Zeroizing::new(engine.encode(&buf[..]));
            if end <= enc.len() {
                out.push(Zeroizing::new(enc[first..end].to_owned()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};

    const SECRET: &str = "Pa ss/wörd+?\"1";

    fn r() -> Redactor {
        let mut r = Redactor::new();
        r.add_secret(SECRET);
        r
    }

    fn assert_masked(out: &str, form: &str) {
        assert!(out.contains(MASK), "{form}: {out}");
        assert!(!out.contains(SECRET), "{form}: {out}");
    }

    #[test]
    fn raw_case_and_reversed() {
        let r = r();
        assert_eq!(r.redact(&format!("v={SECRET};")), format!("v={MASK};"));
        assert_masked(&r.redact(&SECRET.to_ascii_uppercase()), "upper");
        assert_masked(&r.redact(&SECRET.to_ascii_lowercase()), "lower");
        let rev: String = SECRET.chars().rev().collect();
        assert_eq!(r.redact(&rev), MASK);
        assert_eq!(r.redact("nothing here"), "nothing here");
    }

    #[test]
    fn json_and_url_forms() {
        let r = r();
        let json = serde_json::to_string(&serde_json::json!({ "v": SECRET })).unwrap();
        assert_eq!(r.redact(&json), format!("{{\"v\":\"{MASK}\"}}"));
        let uri = utf8_percent_encode(SECRET, URI_COMPONENT).to_string();
        assert_eq!(r.redact(&format!("?p={uri}&x")), format!("?p={MASK}&x"));
        assert_eq!(r.redact(&uri.to_ascii_lowercase()), MASK);
        let form = uri.replace("%20", "+");
        assert_eq!(r.redact(&form), MASK);
        let all: String = SECRET.bytes().map(|b| format!("%{b:02X}")).collect();
        assert_eq!(r.redact(&all), MASK);
        let hex: String = SECRET.bytes().map(|b| format!("{b:02X}")).collect();
        assert_eq!(r.redact(&format!("0x{hex}")), format!("0x{MASK}"));
    }

    #[test]
    fn base64_alone_and_inside_longer_text() {
        let r = r();
        for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            let alone = engine.encode(SECRET);
            assert!(r.redact(&alone).contains(MASK), "{alone}");
            for prefix in ["", "a", "ab", "abc", "user:"] {
                let wrapped = engine.encode(format!("{prefix}{SECRET}-tail"));
                let out = r.redact(&wrapped);
                assert!(out.contains(MASK), "{prefix:?}: {wrapped} -> {out}");
                // No 8 secret-only characters are left over.
                let clean = engine.encode(SECRET);
                assert!(!out.contains(&clean[1..9]), "{out}");
            }
        }
    }

    #[test]
    fn overlapping_and_repeated_hits_merge() {
        let mut r = Redactor::new();
        r.add_secret("aba");
        assert_eq!(r.redact("xababax"), format!("x{MASK}x"));
        assert_eq!(r.redact("aba aba"), format!("{MASK} {MASK}"));
    }

    #[test]
    fn several_secrets_and_non_ascii_text() {
        let mut r = Redactor::new();
        r.add_secret("first-secret");
        r.add_secret("둘째비밀");
        r.add_secret("");
        let out = r.redact("가 first-secret 나 둘째비밀 다");
        assert_eq!(out, format!("가 {MASK} 나 {MASK} 다"));
    }

    #[test]
    fn json_values_and_keys() {
        let r = r();
        let mut v = serde_json::json!({
            "a": [SECRET, 1, true, null],
            SECRET: { "b": format!("x{SECRET}y") },
        });
        r.redact_json(&mut v);
        let s = v.to_string();
        assert!(!s.contains("ss/w"), "{s}");
        assert_eq!(v["a"][0], MASK);
        assert_eq!(v[MASK]["b"], format!("x{MASK}y"));
    }

    #[test]
    fn empty_redactor_changes_nothing_and_debug_hides_values() {
        let r0 = Redactor::new();
        assert_eq!(r0.redact(SECRET), SECRET);
        let dbg = format!("{:?}", r());
        assert!(!dbg.contains("ss/w"), "{dbg}");
    }
}
