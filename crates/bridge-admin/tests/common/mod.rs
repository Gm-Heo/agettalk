//! Shared fixtures and a small JSON text scanner used to mutate documents. Test code only.
#![allow(dead_code)]

pub const REQ: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
pub const INST: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
pub const BRIDGE: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
pub const SESS: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
pub const PAIR: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
pub const DEV: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
pub const DEV_LOW: &str = "12345678-1234-4234-8234-123456789abc";
/// 43 canonical base64url characters; the last one ('Q') carries 4 bits.
pub const FP: &str = "sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
pub const SAS_MARK: &str = "987654";
pub const TOKEN_MARK: &str = "TOKENMARKERq7Zx_-";

/// End (exclusive) of the JSON string that starts at `i` (which must be a quote).
pub fn skip_string(b: &[u8], i: usize) -> usize {
    assert_eq!(b[i], b'"');
    let mut j = i + 1;
    while b[j] != b'"' {
        j += if b[j] == b'\\' { 2 } else { 1 };
    }
    j + 1
}

/// End (exclusive) of the JSON value that starts at `i`.
pub fn skip_value(b: &[u8], i: usize) -> usize {
    match b[i] {
        b'"' => skip_string(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            loop {
                match b[j] {
                    b'"' => {
                        j = skip_string(b, j);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return j + 1;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        _ => {
            let mut j = i;
            while !matches!(b[j], b',' | b'}' | b']') {
                j += 1;
            }
            j
        }
    }
}

/// `(start, end)` of every object in a compact document, outermost first.
pub fn objects(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => i = skip_string(b, i),
            b'{' => {
                out.push((i, skip_value(b, i)));
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// `(key_start, key_end, member_end)` of every member of the object `start..end`.
pub fn members(text: &str, start: usize, end: usize) -> Vec<(usize, usize, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = start + 1;
    while i < end - 1 {
        let key_end = skip_string(b, i);
        assert_eq!(b[key_end], b':');
        let value_end = skip_value(b, key_end + 1);
        out.push((i, key_end, value_end));
        i = value_end;
        if b[i] == b',' {
            i += 1;
        }
    }
    out
}

/// One changed document.
pub struct Mutation {
    /// Which object changed, outermost first.
    pub object: usize,
    /// An unknown key was added. Everything else is wrong even in a lenient object.
    pub unknown_key: bool,
    pub label: String,
    pub doc: String,
}

/// Every single-step change of `doc` that a strict decoder must refuse.
pub fn mutations(doc: &str) -> Vec<Mutation> {
    let mut all = Vec::new();
    for (n, (s, e)) in objects(doc).into_iter().enumerate() {
        let ms = members(doc, s, e);
        let mut out: Vec<(String, String)> = Vec::new();
        // Unknown key (first and last position).
        let sep = if ms.is_empty() { "" } else { "," };
        out.push((
            format!("object {n}: unknown key first"),
            format!("{}\"zz\":0{sep}{}", &doc[..=s], &doc[s + 1..]),
        ));
        out.push((
            format!("object {n}: unknown key last"),
            format!("{}{sep}\"zz\":0{}", &doc[..e - 1], &doc[e - 1..]),
        ));
        let unknown_keys = out.len();
        // Object replaced by an array.
        out.push((
            format!("object {n}: array instead of object"),
            format!("{}[]{}", &doc[..s], &doc[e..]),
        ));
        for (k, (ks, ke, me)) in ms.iter().copied().enumerate() {
            let member = &doc[ks..me];
            // Duplicate with the same value, with another value, and with an escaped key.
            out.push((
                format!("object {n} member {k}: duplicate same value"),
                format!("{},{member}{}", &doc[..e - 1], &doc[e - 1..]),
            ));
            out.push((
                format!("object {n} member {k}: duplicate other value"),
                format!("{},{}:0{}", &doc[..e - 1], &doc[ks..ke], &doc[e - 1..]),
            ));
            let key = &doc[ks + 1..ke - 1];
            let first = key.chars().next().unwrap();
            let escaped = format!("\"\\u{:04x}{}\"", first as u32, &key[first.len_utf8()..]);
            out.push((
                format!("object {n} member {k}: duplicate escaped key"),
                format!("{},{escaped}:0{}", &doc[..e - 1], &doc[e - 1..]),
            ));
            // Duplicate placed first.
            out.push((
                format!("object {n} member {k}: duplicate before"),
                format!("{}{member},{}", &doc[..=s], &doc[s + 1..]),
            ));
            // Missing member (also for fields that may be null).
            let (from, to) = if ms.len() == 1 {
                (ks, me)
            } else if k + 1 < ms.len() {
                (ks, me + 1)
            } else {
                (ks - 1, me)
            };
            out.push((
                format!("object {n} member {k}: missing"),
                format!("{}{}", &doc[..from], &doc[to..]),
            ));
        }
        all.extend(
            out.into_iter()
                .enumerate()
                .map(|(i, (label, doc))| Mutation {
                    object: n,
                    unknown_key: i < unknown_keys,
                    label,
                    doc,
                }),
        );
    }
    all
}
