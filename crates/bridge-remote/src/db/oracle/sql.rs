//! Statement text checks before anything reaches the Oracle driver (patch O8).
//!
//! - At most **one** trailing terminator is taken off: a `/` alone on the last line, or (for
//!   SQL, not PL/SQL) one trailing `;`. Oracle refuses SQL that ends in `;` (ORA-00911/00933);
//!   a PL/SQL block needs its `END;`. SQL that still ends in `;` or in a `/` line after that is
//!   refused (`SELECT 1 FROM dual;;`, `SELECT 1 FROM dual;\n/`, a block disguised behind a
//!   label with `END;;`).
//! - The statement kind ([`Kind`]) is read from the first keyword, after comments, the same way
//!   the driver's own parser does. The adapter compares it with the driver's answer after
//!   `build()` (a local parse, nothing is sent) and refuses the statement if they differ.
//! - Every profile: transaction control (`COMMIT`, `ROLLBACK`, `SAVEPOINT`, `SET TRANSACTION`,
//!   `SET CONSTRAINT[S]`, `LOCK TABLE`) and SQL*Plus `EXEC[UTE]` are refused: each statement
//!   runs in its own transaction that the adapter ends.
//! - Read-only profiles allow **queries only** ([`Kind::Query`]: the first keyword is `SELECT`
//!   or `WITH`, not `WITH FUNCTION` / `WITH PROCEDURE`) whose first character after comments is
//!   a letter (so a PL/SQL label `<<l>> BEGIN ...` or anything else that hides its first
//!   keyword is refused). Everything else is refused: PL/SQL blocks (`BEGIN`, `DECLARE`,
//!   `CALL`), DDL (including `ALTER SESSION`), and every statement the driver would send as
//!   "other" (`ADMINISTER KEY MANAGEMENT`, `ASSOCIATE STATISTICS`, `SET ROLE`, ...). Queries
//!   with the words `EXECUTE IMMEDIATE` or `AUTONOMOUS_TRANSACTION` are refused too. A block
//!   could `COMMIT` and end the read-only transaction, then write; approval cannot make that
//!   safe (the same reasoning as PostgreSQL's `DO`/`CALL` refusal). Words inside string
//!   literals, quoted identifiers and comments are not words; a false positive only refuses.

use crate::error::RemoteError;

/// Statement kind, as the driver classifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Query,
    Dml,
    Plsql,
    Ddl,
    Other,
}

impl Kind {
    fn of_first(word: &str) -> Self {
        match word.to_ascii_uppercase().as_str() {
            "DECLARE" | "BEGIN" | "CALL" => Kind::Plsql,
            "SELECT" | "WITH" => Kind::Query,
            "INSERT" | "UPDATE" | "DELETE" | "MERGE" => Kind::Dml,
            "CREATE" | "ALTER" | "DROP" | "GRANT" | "REVOKE" | "ANALYZE" | "AUDIT" | "COMMENT"
            | "TRUNCATE" => Kind::Ddl,
            _ => Kind::Other,
        }
    }

    /// The driver's view (`Statement::is_*` after `build()`).
    pub(crate) fn of_driver(query: bool, dml: bool, plsql: bool, ddl: bool) -> Self {
        match (query, dml, plsql, ddl) {
            (true, false, false, false) => Kind::Query,
            (false, true, false, false) => Kind::Dml,
            (false, false, true, false) => Kind::Plsql,
            (false, false, false, true) => Kind::Ddl,
            (false, false, false, false) => Kind::Other,
            // More than one flag: never equal to ours.
            _ => Kind::Other,
        }
    }
}

/// Words of `sql` outside literals, quoted identifiers and comments. `None` if a literal,
/// identifier or comment is not closed.
fn words(sql: &str) -> Option<Vec<&str>> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'-' && b.get(i + 1) == Some(&b'-') {
            i = sql[i..].find('\n').map_or(b.len(), |n| i + n);
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i = i + 2 + sql[i + 2..].find("*/")? + 2;
        } else if c == b'\'' {
            // `'...'` with `''` doubling.
            i += 1;
            loop {
                let n = sql[i..].find('\'')?;
                i += n + 1;
                if b.get(i) == Some(&b'\'') {
                    i += 1;
                } else {
                    break;
                }
            }
        } else if c == b'"' {
            i = i + 1 + sql[i + 1..].find('"')? + 1;
        } else if (c == b'q' || c == b'Q') && b.get(i + 1) == Some(&b'\'') {
            // q'<d>...<d>'
            let open = *b.get(i + 2)?;
            let close = match open {
                b'[' => b']',
                b'{' => b'}',
                b'(' => b')',
                b'<' => b'>',
                o => o,
            };
            let mut j = i + 3;
            loop {
                if j + 1 >= b.len() {
                    return None;
                }
                if b[j] == close && b[j + 1] == b'\'' {
                    break;
                }
                j += 1;
            }
            i = j + 2;
        } else if c.is_ascii_alphabetic() {
            let start = i;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'$' | b'#'))
            {
                i += 1;
            }
            out.push(&sql[start..i]);
        } else {
            i += 1;
        }
    }
    Some(out)
}

fn is(w: Option<&&str>, kw: &str) -> bool {
    w.is_some_and(|w| w.eq_ignore_ascii_case(kw))
}

/// The first byte of `sql` that is not whitespace or inside a comment.
fn first_code_byte(sql: &str) -> Option<u8> {
    let b = sql.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
            i = sql[i..].find('\n')? + i + 1;
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i = i + 2 + sql[i + 2..].find("*/")? + 2;
        } else {
            return Some(b[i]);
        }
    }
    None
}

/// `s` without a `/` alone on its last line, if it has one.
fn strip_slash_line(s: &str) -> Option<&str> {
    let rest = s.strip_suffix('/')?;
    let line_start = rest.rfind('\n').map_or(0, |n| n + 1);
    (rest[line_start..].trim().is_empty() && !rest.trim().is_empty()).then(|| rest.trim_end())
}

/// Text without its trailing terminator (see the module docs): at most one is taken off.
/// `None` (refused) if another one is left.
fn strip_terminators(sql: &str, plsql: bool) -> Option<&str> {
    let s = sql.trim_end();
    let s = match strip_slash_line(s) {
        Some(rest) => rest,
        None if !plsql => s.strip_suffix(';').map_or(s, str::trim_end),
        None => s,
    };
    let left = strip_slash_line(s).is_some()
        || if plsql {
            // A block keeps its `END;`; a second `;` after it is refused.
            s.strip_suffix(';')
                .is_some_and(|r| r.trim_end().ends_with(';'))
        } else {
            s.ends_with(';')
        };
    (!left).then_some(s)
}

/// The text to send and its kind, or the refusal. Nothing has been sent when this fails.
pub(crate) fn prepare(sql: &str, read_only: bool) -> Result<(String, Kind), RemoteError> {
    let w = words(sql).ok_or(RemoteError::DbUnsupported)?;
    let kind = w.first().map_or(Kind::Other, |f| Kind::of_first(f));
    let first = w.first();
    let second = w.get(1);
    let tx_control = is(first, "COMMIT")
        || is(first, "ROLLBACK")
        || is(first, "SAVEPOINT")
        || is(first, "LOCK")
        || (is(first, "SET") && (is(second, "TRANSACTION") || is(second, "CONSTRAINT")))
        || (is(first, "SET") && is(second, "CONSTRAINTS"))
        || is(first, "EXEC")
        || is(first, "EXECUTE");
    if tx_control {
        return Err(RemoteError::DbUnsupported);
    }
    if read_only {
        let pair = |a: &str, b: &str| {
            w.windows(2)
                .any(|p| p[0].eq_ignore_ascii_case(a) && p[1].eq_ignore_ascii_case(b))
        };
        // Queries only (an allow list): every other kind, including what the driver sends as
        // "other", is refused.
        let refused = kind != Kind::Query
            || !first_code_byte(sql).is_some_and(|b| b.is_ascii_alphabetic())
            || (is(first, "WITH") && (is(second, "FUNCTION") || is(second, "PROCEDURE")))
            || pair("EXECUTE", "IMMEDIATE")
            || w.iter()
                .any(|x| x.eq_ignore_ascii_case("AUTONOMOUS_TRANSACTION"));
        if refused {
            return Err(RemoteError::DbUnsupported);
        }
    }
    let text = strip_terminators(sql, kind == Kind::Plsql).ok_or(RemoteError::DbUnsupported)?;
    if text.is_empty() {
        return Err(RemoteError::Invalid);
    }
    Ok((text.to_owned(), kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_refusals_and_terminators() {
        for sql in [
            "BEGIN NULL; END;",
            "declare x number; begin null; end;\n/",
            "CALL p()",
            "ALTER SESSION SET CURRENT_SCHEMA = other",
            "alter session set nls_date_format = 'YYYY'",
            "CREATE TABLE t (a NUMBER)",
            "DROP TABLE t",
            "TRUNCATE TABLE t",
            "GRANT SELECT ON t TO u",
            "SELECT f() FROM dual WHERE 1 = 1 -- x\n AND EXECUTE IMMEDIATE",
            "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual",
            "SELECT 1 FROM dual WHERE x = 'a' AND y = autonomous_transaction",
            "RENAME a TO b",
            "/* c */ begin null; end;",
        ] {
            assert_eq!(prepare(sql, true), Err(RemoteError::DbUnsupported), "{sql}");
        }
        // Transaction control and SQL*Plus EXEC: refused on every profile.
        for sql in [
            "COMMIT",
            "rollback",
            "SAVEPOINT a",
            "SET TRANSACTION READ WRITE",
            "SET CONSTRAINTS ALL DEFERRED",
            "LOCK TABLE t IN EXCLUSIVE MODE",
            "EXEC p",
            "EXECUTE p",
        ] {
            assert_eq!(
                prepare(sql, false),
                Err(RemoteError::DbUnsupported),
                "{sql}"
            );
            assert_eq!(prepare(sql, true), Err(RemoteError::DbUnsupported), "{sql}");
        }
        // Words inside literals, identifiers and comments are not words.
        for sql in [
            "SELECT 'BEGIN; COMMIT; EXECUTE IMMEDIATE' FROM dual",
            "SELECT q'[EXECUTE IMMEDIATE ']' FROM dual",
            "SELECT \"COMMIT\" FROM t",
            "SELECT 1 FROM dual /* autonomous_transaction */",
        ] {
            assert!(prepare(sql, true).is_ok(), "{sql}");
        }
        // Writable profiles: blocks and DDL go to the driver (after approval).
        assert_eq!(
            prepare("BEGIN NULL; END;\n/\n", false),
            Ok(("BEGIN NULL; END;".into(), Kind::Plsql))
        );
        assert_eq!(
            prepare("CREATE TABLE t (a NUMBER);", false),
            Ok(("CREATE TABLE t (a NUMBER)".into(), Kind::Ddl))
        );
        // Terminators: one `;`, or `/` alone on the last line, are taken off.
        assert_eq!(
            prepare("SELECT 1 FROM dual;", true),
            Ok(("SELECT 1 FROM dual".into(), Kind::Query))
        );
        assert_eq!(
            prepare("SELECT 1 FROM dual\n/", true),
            Ok(("SELECT 1 FROM dual".into(), Kind::Query))
        );
        assert_eq!(
            prepare("SELECT 10/2 FROM dual", true),
            Ok(("SELECT 10/2 FROM dual".into(), Kind::Query))
        );
        assert_eq!(prepare(" ;", false), Err(RemoteError::Invalid));
        // Unclosed literal: refused.
        assert_eq!(
            prepare("SELECT 'x FROM dual", true),
            Err(RemoteError::DbUnsupported)
        );
    }

    /// Review finding (read-only bypass): read-only profiles allow queries only. A PL/SQL label
    /// hides `BEGIN` from the first-word rule, the driver sends unknown first words as "other",
    /// and a second `;` used to survive the terminator strip.
    #[test]
    fn read_only_allows_queries_only() {
        for sql in [
            "<<l>> BEGIN NULL; END;",
            "<<x>> BEGIN COMMIT; INSERT INTO t VALUES (1); COMMIT; END;;",
            "/* c */ <<x>> BEGIN NULL; END;",
            "ADMINISTER KEY MANAGEMENT SET KEYSTORE OPEN IDENTIFIED BY x",
            "ASSOCIATE STATISTICS WITH FUNCTIONS f USING s",
            "SET ROLE ALL",
            "FLASHBACK TABLE t TO BEFORE DROP",
            "PURGE RECYCLEBIN",
            "NOAUDIT ALL",
            "UPDATE t SET a = 1",
            "(SELECT 1 FROM dual)",
            "-- only a comment",
        ] {
            assert_eq!(prepare(sql, true), Err(RemoteError::DbUnsupported), "{sql}");
        }
        assert_eq!(
            prepare("/* c */ -- d\n SELECT 1 FROM dual", true).map(|r| r.1),
            Ok(Kind::Query)
        );
    }

    /// At most one terminator is taken off; one more left is refused on every profile.
    #[test]
    fn second_terminator_is_refused() {
        for sql in [
            "SELECT 1 FROM dual;;",
            "SELECT 1 FROM dual ; ;",
            "SELECT 1 FROM dual;\n/",
            "SELECT 1 FROM dual\n/\n/",
            "<<x>> BEGIN NULL; END;;",
            "BEGIN NULL; END;;",
            "BEGIN NULL; END;\n/\n/",
            "UPDATE t SET a = 1;;",
        ] {
            assert_eq!(
                prepare(sql, false),
                Err(RemoteError::DbUnsupported),
                "{sql}"
            );
        }
        assert_eq!(
            prepare("BEGIN NULL; END;", false),
            Ok(("BEGIN NULL; END;".into(), Kind::Plsql))
        );
        assert_eq!(
            prepare("UPDATE t SET a = 1;\n", false),
            Ok(("UPDATE t SET a = 1".into(), Kind::Dml))
        );
    }

    #[test]
    fn kinds_match_the_driver_flags() {
        assert_eq!(Kind::of_driver(true, false, false, false), Kind::Query);
        assert_eq!(Kind::of_driver(false, false, false, false), Kind::Other);
        assert_eq!(Kind::of_driver(true, true, false, false), Kind::Other);
        assert_eq!(prepare("UPDATE t SET a = 1", false).unwrap().1, Kind::Dml);
        assert_eq!(
            prepare("with x as (select 1 from dual) select * from x", true)
                .unwrap()
                .1,
            Kind::Query
        );
    }
}
