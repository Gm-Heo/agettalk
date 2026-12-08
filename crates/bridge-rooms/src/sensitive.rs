//! Sensitive column policy of a DB profile (gap L8, request §7 "민감 데이터") and the device
//! permission of the export path (gap L7, request §4).
//!
//! The PC owner registers column name patterns on a DB profile. The **Bridge** masks the values
//! of matching columns before a result leaves it: the phone gets `{"t":"masked"}` cells and a
//! `masked: true` column, never the value, its length or whether it was `NULL`. Audit entries
//! never hold result values at all (design §3.9), masked or not.
//!
//! # Pattern rule
//! A pattern is 1..=[`MAX_PATTERN_BYTES`] bytes of lowercase ASCII letters, digits, `_`, `$`,
//! `#`, and `*` (any run of characters, also none). At least one character is not `*`, and
//! `**` is refused (write `*`). A list holds at most [`MAX_PATTERNS`] patterns, sorted and
//! without repeats, so one policy has exactly one form (it is part of the profile digest).
//! Matching is ASCII case-insensitive: `password` matches `PASSWORD` and `Password`.
//!
//! # When a column is masked
//! 1. Its result label matches a pattern, or
//! 2. the statement text (`@c` SQL) **mentions** a sensitive name anywhere: then **every**
//!    column of the result is masked. A mention is an identifier-like token (a run of ASCII
//!    letters, digits, `_`, `$`, `#`, also inside quotes, comments or strings) that matches a
//!    pattern. This catches `SELECT password AS p`, `SELECT LOWER(password)` and
//!    `WHERE password = …`, where the label alone would not.
//!
//! Plain queries: `처음 N개 보여줘` (`SELECT *` of one table) uses rule 1 only (the labels are
//! the table's own column names). Table lists and table structure are metadata: never masked.
//!
//! # What it does not do (it is not a security boundary)
//! Name-based masking can be bypassed by SQL that builds a sensitive value without naming it:
//! a view or synonym that renames the column, `SELECT *` from such a view, PostgreSQL
//! `U&"\0070assword"` escapes, dynamic SQL inside a stored function, or an expression over
//! another column that holds the same data. The boundary is the DB account's own privileges
//! (a read-only account that can't read the column, or a view without it), as the request
//! says. This policy keeps honest results from showing secrets on a phone screen.
//!
//! # The export gate (L7)
//! An unmasked result (`input.submit {export: true}`) needs the device permission
//! [`DB_EXPORT_PERMISSION`] (never in the default grant, and the PC has no command to give it
//! yet), the room permission `exec`, and a signed `db.export` approval **every time**, even for
//! SQL the allowlist would run without approval. See PROTOCOL §10.13.

use crate::error::RoomError;

/// Most patterns of one profile.
pub const MAX_PATTERNS: usize = 64;
/// Longest pattern.
pub const MAX_PATTERN_BYTES: usize = 64;

/// The device permission that unmasked DB results ("export") need, besides the room's `exec`
/// and a `db.export` approval. Not in `perm::default_grant`.
pub const DB_EXPORT_PERMISSION: &str = "db.export";

fn pattern_byte_ok(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'$' | b'#' | b'*')
}

/// One pattern as it may be registered (see the module docs).
pub fn check_pattern(p: &str) -> Result<(), RoomError> {
    let b = p.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_PATTERN_BYTES
        && b.iter().all(|c| pattern_byte_ok(*c))
        && b.iter().any(|c| *c != b'*')
        && !p.contains("**");
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

/// A whole list as it may be registered: each pattern valid, at most [`MAX_PATTERNS`], sorted,
/// no repeats.
pub fn check_patterns(list: &[String]) -> Result<(), RoomError> {
    if list.len() > MAX_PATTERNS {
        return Err(RoomError::Invalid);
    }
    for p in list {
        check_pattern(p)?;
    }
    if list.windows(2).any(|w| w[0] >= w[1]) {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// The canonical form of what an owner typed: lowercased (ASCII), sorted, repeats removed. The
/// result still has to pass [`check_patterns`].
pub fn canonical(list: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = list.into_iter().map(|p| p.to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

/// Glob match of a valid pattern against `name`, ASCII case-insensitive. Iterative with one
/// backtrack point per `*` (linear in practice, bounded by the 64-byte pattern).
fn glob(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, n));
            p += 1;
        } else if p < pattern.len() && pattern[p] == name[n].to_ascii_lowercase() {
            p += 1;
            n += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

/// Whether a column name matches one of `patterns`.
pub fn matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| glob(p.as_bytes(), name.as_bytes()))
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'#')
}

/// Whether `text` mentions a sensitive name (rule 2 of the module docs).
pub fn mentioned_in(patterns: &[String], text: &str) -> bool {
    if patterns.is_empty() {
        return false;
    }
    text.as_bytes()
        .split(|b| !token_byte(*b))
        .filter(|t| !t.is_empty())
        .any(|t| patterns.iter().any(|p| glob(p.as_bytes(), t)))
}

/// Which columns of one result to mask. `statement` is the `@c` SQL text (rule 2), `None` for a
/// plain query's own statement (rule 1 only).
pub fn mask_plan(patterns: &[String], labels: &[&str], statement: Option<&str>) -> Vec<bool> {
    if patterns.is_empty() {
        return vec![false; labels.len()];
    }
    if statement.is_some_and(|s| mentioned_in(patterns, s)) {
        return vec![true; labels.len()];
    }
    labels.iter().map(|l| matches(patterns, l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn pattern_rules() {
        for ok in [
            "password", "*pass*", "card_no", "ssn", "a$b#c", "*_token", "x*",
        ] {
            assert!(check_pattern(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "*",
            "**",
            "pass**word",
            "Password",
            "pass word",
            "pass-word",
            "비밀번호",
            "t.col",
            "\"x\"",
            &"a".repeat(MAX_PATTERN_BYTES + 1),
        ] {
            assert!(check_pattern(bad).is_err(), "{bad}");
        }
        assert!(check_patterns(&list(&["a", "b"])).is_ok());
        assert!(check_patterns(&list(&["b", "a"])).is_err(), "unsorted");
        assert!(check_patterns(&list(&["a", "a"])).is_err(), "repeat");
        assert!(check_patterns(&Vec::<String>::new()).is_ok());
        let many: Vec<String> = (0..=MAX_PATTERNS).map(|i| format!("c{i:03}")).collect();
        assert!(check_patterns(&many).is_err());
        assert_eq!(
            canonical(list(&["Token", "ssn", "token", "SSN"])),
            list(&["ssn", "token"])
        );
    }

    #[test]
    fn glob_is_case_insensitive_and_anchored() {
        let p = list(&["*pass*", "ssn", "card_*"]);
        for yes in [
            "password",
            "PASSWORD",
            "user_pass",
            "Pass",
            "SSN",
            "card_no",
            "CARD_",
        ] {
            assert!(matches(&p, yes), "{yes}");
        }
        for no in ["ssn2", "my_ssn", "card", "id", "", "pas"] {
            assert!(!matches(&p, no), "{no}");
        }
        assert!(matches(&list(&["a*b*c"]), "axxbyyc"));
        assert!(!matches(&list(&["a*b*c"]), "axxbyy"));
        // Non-ASCII names never match a letter, only a star.
        assert!(!matches(&list(&["pass"]), "páss"));
        assert!(matches(&list(&["p*s"]), "páss"));
    }

    #[test]
    fn mentions_catch_aliases_functions_and_filters() {
        let p = list(&["password"]);
        for text in [
            "SELECT password AS p FROM users",
            "SELECT LOWER(password) FROM users",
            "SELECT id FROM users WHERE password = 'x'",
            "SELECT `Password` FROM users",
            "SELECT u.\"PASSWORD\" FROM users u",
            "SELECT id /* password */ FROM t",
        ] {
            assert!(mentioned_in(&p, text), "{text}");
        }
        for text in ["SELECT id, name FROM users", "SELECT passwords FROM t", ""] {
            assert!(!mentioned_in(&p, text), "{text}");
        }
        assert!(!mentioned_in(&[], "SELECT password FROM t"));
    }

    #[test]
    fn plans() {
        let p = list(&["*token*", "ssn"]);
        assert_eq!(
            mask_plan(&p, &["id", "SSN", "api_token"], Some("SELECT * FROM users")),
            vec![false, true, true]
        );
        // The statement names a sensitive column under an alias: everything is masked.
        assert_eq!(
            mask_plan(&p, &["id", "x"], Some("SELECT id, ssn AS x FROM users")),
            vec![true, true]
        );
        // Plain query: labels only.
        assert_eq!(mask_plan(&p, &["id", "ssn"], None), vec![false, true]);
        assert_eq!(mask_plan(&[], &["ssn"], Some("ssn")), vec![false]);
    }
}
