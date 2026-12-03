//! SQL (`@c` in a DB room) critical-statement classifier, one rule set per dialect (design
//! §3.6, owner decisions D1 and 2026-12-02 "DB 종류": MySQL, MariaDB, PostgreSQL, Oracle).
//!
//! **Allowlist, fail closed.** [`classify_sql_for`] returns [`Classification::AutoReadOnly`]
//! only for one plain read statement that passes every check of its dialect. Any tokenizer
//! error, ambiguity, unknown form, unknown function or deny-listed word gives `NeedsApproval`.
//! The route layer calls it only for read-only profiles; every other profile always needs
//! approval.
//!
//! # Common rules (every dialect)
//!
//! - 1..=4096 bytes, one statement: at most one terminator, and only as the last token.
//! - Own tokenizers (no SQL parser crate). Outside string literals only ASCII letters, digits,
//!   `_`, whitespace and `, . ( ) * = < > ! + - / %` may appear, plus the dialect extras below.
//!   Comments (`--`, `/* */`, hints), `@`, `?`, `\`, `& | ^ ~ #`, brackets and braces, control
//!   characters and any non-ASCII character outside a literal need approval.
//! - String literals: `''` doubling; a control character inside (newline included) needs
//!   approval.
//! - Every function call (`name(`) must be on the dialect's safe list. Quoted or qualified calls
//!   (`"f"(`, `s.f(`) always need approval. A few reserved words may precede `(` (`IN (`, ...).
//! - Dialect deny words (and deny prefixes) need approval wherever they appear, even as a column
//!   name (belt and braces behind the statement-form check). The same check, and the
//!   sensitive-name check, runs case-insensitively on the text of quoted identifiers
//!   (`"SYS"`, `` `mysql` ``, `"pg_read_file"`), so quoting cannot hide a name.
//! - `WITH` (any CTE, recursive or not, top level or in a subquery) is a deny word in every
//!   dialect: the owner rule is one plain read statement.
//! - Sensitive catalogs need approval, matched on every name part (so the last or a qualified
//!   name), quoted or not; see each dialect below.
//!
//! # MySQL / MariaDB
//!
//! - Statement forms: `SELECT ...`, `EXPLAIN SELECT ...`, `SHOW TABLES|DATABASES|COLUMNS|INDEX
//!   ...`, `SHOW CREATE TABLE ...`, and `DESCRIBE|DESC <table> [<column>]` (exact shape, so the
//!   `DESCRIBE ANALYZE SELECT` / `DESC FORMAT=...` aliases of EXPLAIN are refused).
//! - Double quotes (ANSI_QUOTES ambiguity), `#` and `/*! */` executable comments, `:` (`:=`),
//!   `$` need approval. A backslash in a literal needs approval (`NO_BACKSLASH_ESCAPES`).
//!   Backtick identifiers may not contain a backtick, a control or a non-ASCII character.
//! - Safe functions: [`SAFE_FUNCTIONS`]. Deny words include `INTO OUTFILE FOR LOCK SHARE
//!   PROCEDURE UPDATE SET SLEEP BENCHMARK LOAD_FILE GET_LOCK WITH RECURSIVE ...`.
//! - Sensitive names: `mysql`, `performance_schema`, `sys` (schemas), `processlist`
//!   (`information_schema.processlist`) and MariaDB `seq_<digit>...` sequence-engine tables
//!   (refused under the MySQL rules too). `SHOW GRANTS` and `SHOW PROCESSLIST` are not on the
//!   statement list.
//! - **MariaDB** uses the MySQL rules plus extra deny words: `RETURNING`, sequence access
//!   (`NEXT|PREVIOUS VALUE FOR`, `NEXTVAL LASTVAL SETVAL`), `SEQUENCE`, `WAIT`, `NOWAIT`, `SKIP`.
//!   MariaDB-only `SHOW` forms (`SHOW EXPLAIN|ANALYZE FOR`, `SHOW *_STATISTICS`, `SHOW CREATE
//!   SEQUENCE`, ...) are not on the list. MariaDB is therefore never looser than MySQL, so a
//!   profile/greeting mismatch between the two cannot widen the allowlist.
//!
//! # PostgreSQL
//!
//! - Statement forms: `SELECT ...`, `EXPLAIN SELECT ...` (no options, so never `ANALYZE`),
//!   `SHOW <param>` (one name, optionally dotted; not `SHOW ALL`) and `TABLE <name>` (optionally
//!   schema-qualified). `WITH` (including `WITH RECURSIVE`) needs approval.
//! - Literals: `'...'` (a backslash needs approval: `standard_conforming_strings` ambiguity),
//!   `E'...'` (backslash escapes understood), `B'..'`/`X'..'`/`N'..'`. Any other word glued to
//!   a quote needs approval (`U&'..'` fails on `&`).
//! - Typed literals: a word or quoted identifier directly before a string literal must be a
//!   keyword on [`PG_BEFORE_LITERAL`] (`= 'x'`, `LIKE 'x'`, ..., plus `DATE`, `TIMESTAMP`,
//!   `INTERVAL`, and `ZONE` after `TIME`). `regclass 'x'`, `xml '<a/>'`, `public.t 'x'` need
//!   approval: they run a type's input function, which can look up catalogs or run a domain's
//!   CHECK.
//! - Sensitive names: `pg_authid pg_shadow pg_user_mapping(s) pg_stat_activity pg_settings
//!   pg_file_settings pg_hba_file_rules pg_ident_file_mappings pg_subscription`.
//! - Dollar quoting `$tag$ ... $tag$` (tag empty or `[A-Za-z_][A-Za-z0-9_]*`, matched byte for
//!   byte, so case-sensitively). The opening `$` must not follow an identifier, number, quote
//!   or `$`: to the server `a$b$` is one identifier, so `SELECT a$b$; DROP ...; $b$` is two
//!   statements and must not be read as a string. `$1` (parameter) needs approval.
//! - `"..."` identifiers with `""` doubling, printable ASCII only. `::` casts only to
//!   [`PG_SAFE_CASTS`]; any other target type (user types, `regclass`, ...) needs approval.
//! - Safe functions: [`PG_SAFE_FUNCTIONS`]. Deny words: `INTO FOR UPDATE DELETE INSERT MERGE
//!   COPY DO CALL RETURNING SET LOCK ...`, and prefixes `PG_SLEEP PG_READ PG_LS_ LO_ DBLINK
//!   SET_CONFIG NEXTVAL SETVAL ...` (so `SELECT ... INTO`, `FOR UPDATE|SHARE`, data-modifying
//!   CTEs and the dangerous built-ins need approval even before the function check).
//!
//! # Oracle
//!
//! - Statement form: `SELECT ... FROM ...` only (including `FROM DUAL`). `WITH` (inline
//!   PL/SQL `WITH FUNCTION`), `EXPLAIN PLAN` (writes the plan table), PL/SQL blocks, `CALL` and
//!   `EXEC[UTE]` need approval.
//! - Literals: `'...'` (backslash is an ordinary character), `N'...'`, `q'[...]'`/`nq'...'`
//!   alternative quoting with `[] {} () <>` pairs or any other printable delimiter.
//!   `"..."` identifiers (no doubling, printable ASCII). Words may contain `$` and `#` after the
//!   first letter (`V$SESSION`).
//! - Terminators: one trailing `;`, or a `/` alone on the last line (SQL*Plus). Both together,
//!   or either one before more text, is more than one statement.
//! - `@` (database links), `:` (binds), `&` (substitution) need approval.
//! - Safe functions: [`ORACLE_SAFE_FUNCTIONS`]. Deny words: `INTO FOR UPDATE DELETE INSERT MERGE
//!   BEGIN DECLARE CALL EXEC EXECUTE SYS SYSTEM NEXTVAL CURRVAL CONNECT MODEL WITH ...`; deny
//!   prefixes `DBMS_ UTL_ OWA_ CTX_ SYS_ HTP HTF`, so `DBMS_*`/`UTL_*`/`SYS.` references need
//!   approval with or without `(`. `s.nextval` advances a sequence; `CONNECT BY` and `MODEL`
//!   generate unbounded rows.
//! - Sensitive names: every name containing `$` (`V$*`, `GV$*`, `X$*`, `USER$`, ...) and the
//!   prefixes `DBA_`, `CDB_`; `SYS` is a deny word.
//!
//! # Residual risks (a read-only DB account and session must back every dialect)
//!
//! - **All:** a view, an allowed expression or an operator can still reach a user-defined or
//!   definer-rights function with side effects, and heavy statements (large joins, cross
//!   products) cost server time. Sensitive-name lists cannot cover every view or synonym that
//!   exposes catalog data. The classifier only reduces accidents; the backstop is the
//!   read-only DB account and session, and output caps and timeouts live in `bridge-remote`.
//!   The adapter must use a read-only account and session
//!   (MySQL/MariaDB `transaction_read_only`/`tx_read_only=ON` + `max_execution_time` /
//!   `max_statement_time`; PostgreSQL `default_transaction_read_only=on` + `statement_timeout`;
//!   Oracle a schema with SELECT grants only + a resource profile). Bridge cannot check grants.
//! - **MySQL/MariaDB:** stored functions behind views; server-side `sql_mode` differences (we
//!   refuse `"`, `\`, `||` so `ANSI_QUOTES`/`PIPES_AS_CONCAT`/`NO_BACKSLASH_ESCAPES` cannot change
//!   the token stream we approved).
//! - **PostgreSQL:** function and operator resolution follows `search_path`, so a function
//!   planted in a schema on the path with a better-matching signature (for example
//!   `public.lower(integer)`) is called instead of the built-in; field-selection notation
//!   (`t.f` = `f(t)` for a composite argument) calls functions without `(`; a view or a
//!   `SECURITY DEFINER` function can write. Planting either needs CREATE rights the read-only
//!   account must not have. `EXPLAIN` folds immutable functions at plan time (only safe-list
//!   functions can appear).
//! - **Oracle:** functions without arguments are called without `(` (`SELECT f FROM dual`,
//!   `pkg.f`), so the safe list cannot see them; a definer-rights function with
//!   `PRAGMA AUTONOMOUS_TRANSACTION` can write from a SELECT. The read-only account must have no
//!   EXECUTE grant on such code. Synonyms can redirect a name to another object.

use crate::profile::DbDialect;
use crate::route::Classification;

pub const MAX_SQL_BYTES: usize = 4096;

/// MySQL/MariaDB: the only functions an auto-allowed statement may call.
pub const SAFE_FUNCTIONS: &[&str] = &[
    "COUNT", "SUM", "MIN", "MAX", "AVG", "COALESCE", "IFNULL", "LOWER", "UPPER", "LENGTH",
];

/// PostgreSQL: the only functions an auto-allowed statement may call.
pub const PG_SAFE_FUNCTIONS: &[&str] = &[
    "COUNT", "SUM", "MIN", "MAX", "AVG", "COALESCE", "NULLIF", "LOWER", "UPPER", "LENGTH",
];

/// Oracle: the only functions an auto-allowed statement may call.
pub const ORACLE_SAFE_FUNCTIONS: &[&str] = &[
    "COUNT", "SUM", "MIN", "MAX", "AVG", "COALESCE", "NVL", "LOWER", "UPPER", "LENGTH",
];

/// PostgreSQL: the only target types of a `::` cast (built-in, no user input functions).
pub const PG_SAFE_CASTS: &[&str] = &[
    "INT",
    "INTEGER",
    "BIGINT",
    "SMALLINT",
    "INT2",
    "INT4",
    "INT8",
    "TEXT",
    "VARCHAR",
    "NUMERIC",
    "DECIMAL",
    "REAL",
    "FLOAT4",
    "FLOAT8",
    "BOOLEAN",
    "BOOL",
    "DATE",
    "TIMESTAMP",
    "TIMESTAMPTZ",
    "INTERVAL",
    "UUID",
    "JSON",
    "JSONB",
];

/// MySQL/MariaDB reserved words that may be directly followed by `(`.
const PAREN_KEYWORDS: &[&str] = &[
    "IN", "EXISTS", "FROM", "JOIN", "ON", "AND", "OR", "XOR", "NOT", "WHERE", "SELECT", "USING",
    "ALL", "UNION", "HAVING", "WHEN", "THEN", "ELSE", "CASE", "LIKE", "BETWEEN", "DISTINCT", "BY",
];

const PG_PAREN_KEYWORDS: &[&str] = &[
    "IN",
    "EXISTS",
    "FROM",
    "JOIN",
    "ON",
    "AND",
    "OR",
    "NOT",
    "WHERE",
    "SELECT",
    "USING",
    "ALL",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "HAVING",
    "WHEN",
    "THEN",
    "ELSE",
    "CASE",
    "LIKE",
    "BETWEEN",
    "DISTINCT",
    "BY",
    "AS",
    "MATERIALIZED",
    "LATERAL",
    "VALUES",
];

const ORACLE_PAREN_KEYWORDS: &[&str] = &[
    "IN",
    "EXISTS",
    "FROM",
    "JOIN",
    "ON",
    "AND",
    "OR",
    "NOT",
    "WHERE",
    "SELECT",
    "USING",
    "ALL",
    "UNION",
    "INTERSECT",
    "MINUS",
    "HAVING",
    "WHEN",
    "THEN",
    "ELSE",
    "CASE",
    "LIKE",
    "BETWEEN",
    "DISTINCT",
    "BY",
];

/// MySQL: words that need approval wherever they appear (outside the statement head).
const DENY_WORDS: &[&str] = &[
    "INTO",
    "OUTFILE",
    "DUMPFILE",
    "FOR",
    "LOCK",
    "SHARE",
    "PROCEDURE",
    "UPDATE",
    "DELETE",
    "INSERT",
    "REPLACE",
    "CREATE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "RENAME",
    "GRANT",
    "REVOKE",
    "CALL",
    "DO",
    "HANDLER",
    "LOAD",
    "SET",
    "ANALYZE",
    "EXECUTE",
    "PREPARE",
    "DEALLOCATE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "START",
    "KILL",
    "SHUTDOWN",
    "FLUSH",
    "RESET",
    "PURGE",
    "INSTALL",
    "UNINSTALL",
    "OPTIMIZE",
    "REPAIR",
    "SLEEP",
    "BENCHMARK",
    "LOAD_FILE",
    "GET_LOCK",
    // CTEs anywhere, including recursive ones inside a derived table (row generation).
    "WITH",
    "RECURSIVE",
];

/// MariaDB: denied in addition to [`DENY_WORDS`].
const MARIADB_EXTRA_DENY: &[&str] = &[
    "RETURNING",
    "NEXT",
    "PREVIOUS",
    "NEXTVAL",
    "LASTVAL",
    "SETVAL",
    "SEQUENCE",
    "WAIT",
    "NOWAIT",
    "SKIP",
];

const PG_DENY_WORDS: &[&str] = &[
    "INTO",
    "FOR",
    "UPDATE",
    "DELETE",
    "INSERT",
    "MERGE",
    "RETURNING",
    "COPY",
    "DO",
    "CALL",
    "CREATE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "SET",
    "RESET",
    "LOCK",
    "LISTEN",
    "NOTIFY",
    "UNLISTEN",
    "VACUUM",
    "ANALYZE",
    "ANALYSE",
    "CLUSTER",
    "REINDEX",
    "REFRESH",
    "PREPARE",
    "EXECUTE",
    "DEALLOCATE",
    "DISCARD",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "START",
    "SAVEPOINT",
    "RELEASE",
    "CHECKPOINT",
    "IMPORT",
    "COMMENT",
    "SECURITY",
    "LOAD",
    "DECLARE",
    // Owner rule: one plain SELECT. Any CTE (top level or in a subquery, `RECURSIVE` or not).
    "WITH",
    "RECURSIVE",
];

const PG_DENY_PREFIXES: &[&str] = &[
    "PG_SLEEP",
    "PG_READ",
    "PG_LS_",
    "PG_STAT_FILE",
    "PG_TERMINATE",
    "PG_CANCEL",
    "PG_ADVISORY",
    "PG_TRY_ADVISORY",
    "PG_NOTIFY",
    "PG_RELOAD",
    "PG_ROTATE",
    "LO_",
    "DBLINK",
    "SET_CONFIG",
    "NEXTVAL",
    "SETVAL",
    "CURRVAL",
    "LASTVAL",
    "TXID_CURRENT",
];

const ORACLE_DENY_WORDS: &[&str] = &[
    "INTO",
    "FOR",
    "UPDATE",
    "DELETE",
    "INSERT",
    "MERGE",
    "UPSERT",
    "RETURNING",
    "RETURN",
    "CREATE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "RENAME",
    "GRANT",
    "REVOKE",
    "BEGIN",
    "DECLARE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "LOCK",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "SET",
    "PROCEDURE",
    "FUNCTION",
    "PACKAGE",
    "PRAGMA",
    "SYS",
    "SYSTEM",
    "EXPLAIN",
    "ANALYZE",
    "AUDIT",
    "NOAUDIT",
    "PURGE",
    "FLASHBACK",
    "COMMENT",
    "SHUTDOWN",
    // Sequence access advances the sequence (a write), also as `s.nextval` / `"NEXTVAL"`.
    "NEXTVAL",
    "CURRVAL",
    // Hierarchical and recursive queries, MODEL clause: unbounded row generation.
    "CONNECT",
    "MODEL",
    "WITH",
];

const ORACLE_DENY_PREFIXES: &[&str] = &["DBMS_", "UTL_", "OWA_", "CTX_", "SYS_", "HTP", "HTF"];

/// Words that may not be the table operand of `DESCRIBE`/`DESC` (EXPLAIN aliases).
const DESC_NOT_TABLE: &[&str] = &[
    "SELECT",
    "ANALYZE",
    "FORMAT",
    "EXTENDED",
    "PARTITIONS",
    "TABLE",
    "WITH",
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "FOR",
    "VALUES",
];

/// MySQL/MariaDB: schemas and tables with credentials, grants, sessions or server internals.
/// Matched against every name part (`mysql.user` hits `mysql`), quoted or not.
const MYSQL_SENSITIVE: &[&str] = &["MYSQL", "PERFORMANCE_SCHEMA", "SYS", "PROCESSLIST"];

/// PostgreSQL catalogs with password hashes, foreign-server credentials, other sessions'
/// queries, server settings and file contents. Matched against every name part.
const PG_SENSITIVE: &[&str] = &[
    "PG_AUTHID",
    "PG_SHADOW",
    "PG_USER_MAPPING",
    "PG_USER_MAPPINGS",
    "PG_STAT_ACTIVITY",
    "PG_SETTINGS",
    "PG_FILE_SETTINGS",
    "PG_HBA_FILE_RULES",
    "PG_IDENT_FILE_MAPPINGS",
    "PG_SUBSCRIPTION",
];

/// Oracle dictionary prefixes (all-schema views). `V$`, `GV$`, `X$`, `USER$` and every other
/// `$` name are caught by [`oracle_sensitive`] because they contain `$`.
const ORACLE_SENSITIVE_PREFIXES: &[&str] = &["DBA_", "CDB_"];

/// PostgreSQL words that may stand directly before a string literal. Any other word (a type
/// name: `regclass 'x'`, `xml '<a/>'`, `public.t 'x'`) makes a typed literal and needs
/// approval. `DATE`, `TIMESTAMP` and `INTERVAL` stay because date filters are the common case
/// and they are built-in types with side-effect-free input functions (`TIMESTAMP` and
/// `INTERVAL` are grammar keywords bound to `pg_catalog`; `DATE` resolves like the `::date`
/// cast already on [`PG_SAFE_CASTS`]). `ZONE` is allowed only in `AT TIME ZONE '...'`.
const PG_BEFORE_LITERAL: &[&str] = &[
    "SELECT",
    "WHERE",
    "AND",
    "OR",
    "NOT",
    "WHEN",
    "THEN",
    "ELSE",
    "CASE",
    "LIKE",
    "ILIKE",
    "BETWEEN",
    "FROM",
    "ESCAPE",
    "DISTINCT",
    "BY",
    "HAVING",
    "ON",
    "TO",
    "LIMIT",
    "OFFSET",
    "ALL",
    "DATE",
    "TIMESTAMP",
    "INTERVAL",
];

/// MariaDB `seq_<n>_to_<m>[_step_<k>]` (SEQUENCE engine): any `seq_` name followed by a digit.
fn is_seq_table(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 4 && b[..4].eq_ignore_ascii_case(b"SEQ_") && b[4].is_ascii_digit()
}

fn mysql_sensitive(name: &str) -> bool {
    in_list(name, MYSQL_SENSITIVE) || is_seq_table(name)
}

fn pg_sensitive(name: &str) -> bool {
    in_list(name, PG_SENSITIVE)
}

fn oracle_sensitive(name: &str) -> bool {
    name.contains('$') || has_prefix(name, ORACLE_SENSITIVE_PREFIXES)
}

/// Per-dialect word rules applied to the statement body.
struct Rules {
    deny: &'static [&'static str],
    extra_deny: &'static [&'static str],
    deny_prefixes: &'static [&'static str],
    safe_functions: &'static [&'static str],
    paren_keywords: &'static [&'static str],
    /// Sensitive catalog/schema names (any name part, quoted or not).
    sensitive: fn(&str) -> bool,
    /// PostgreSQL: a word directly before a string literal must be in [`PG_BEFORE_LITERAL`].
    typed_literal_check: bool,
}

const MYSQL_RULES: Rules = Rules {
    deny: DENY_WORDS,
    extra_deny: &[],
    deny_prefixes: &[],
    safe_functions: SAFE_FUNCTIONS,
    paren_keywords: PAREN_KEYWORDS,
    // `seq_N_to_M` is a MariaDB table, refused under the MySQL rules too: a profile that says
    // MySQL may still reach a MariaDB server.
    sensitive: mysql_sensitive,
    typed_literal_check: false,
};

const MARIADB_RULES: Rules = Rules {
    extra_deny: MARIADB_EXTRA_DENY,
    ..MYSQL_RULES
};

const PG_RULES: Rules = Rules {
    deny: PG_DENY_WORDS,
    extra_deny: &[],
    deny_prefixes: PG_DENY_PREFIXES,
    safe_functions: PG_SAFE_FUNCTIONS,
    paren_keywords: PG_PAREN_KEYWORDS,
    sensitive: pg_sensitive,
    typed_literal_check: true,
};

const ORACLE_RULES: Rules = Rules {
    deny: ORACLE_DENY_WORDS,
    extra_deny: &[],
    deny_prefixes: ORACLE_DENY_PREFIXES,
    safe_functions: ORACLE_SAFE_FUNCTIONS,
    paren_keywords: ORACLE_PAREN_KEYWORDS,
    sensitive: oracle_sensitive,
    typed_literal_check: false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok<'a> {
    Word(&'a str),
    /// `"..."` or `` `...` `` identifier: the text between the delimiters (doubled quotes
    /// kept as they are, which can only make a deny-list match less likely, never more).
    QuotedIdent(&'a str),
    Str,
    Punct(u8),
    /// PostgreSQL `::`.
    Cast,
    /// `;`, or an Oracle `/` alone on its line.
    Semi,
}

type Toks<'a> = Result<Vec<Tok<'a>>, &'static str>;

fn need(reason: &'static str) -> Classification {
    Classification::NeedsApproval { reason }
}

fn is_ctrl(c: u8) -> bool {
    c < 0x20 || c == 0x7f
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// Operators every dialect accepts outside literals.
fn is_common_punct(c: u8) -> bool {
    matches!(
        c,
        b',' | b'.' | b'(' | b')' | b'*' | b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'/' | b'%'
    )
}

/// Comment openers and the stray closer, the same in every dialect.
fn comment_at(b: &[u8], i: usize) -> bool {
    matches!(
        (b[i], b.get(i + 1)),
        (b'-', Some(b'-')) | (b'/', Some(b'*')) | (b'*', Some(b'/'))
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backslash {
    /// Meaning depends on a server setting: needs approval.
    Refuse,
    /// An ordinary character (Oracle).
    Literal,
    /// Escapes the next character (PostgreSQL `E'...'`).
    Escape,
}

/// `'...'` starting at the quote at `i`; returns the index after the closing quote.
fn scan_string(b: &[u8], mut i: usize, bs: Backslash) -> Result<usize, &'static str> {
    i += 1;
    loop {
        let Some(&d) = b.get(i) else {
            return Err("sql.unterminated");
        };
        match d {
            b'\'' if b.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => return Ok(i + 1),
            b'\\' => match bs {
                Backslash::Refuse => return Err("sql.backslash"),
                Backslash::Literal => i += 1,
                Backslash::Escape => match b.get(i + 1) {
                    Some(&e) if !is_ctrl(e) => i += 2,
                    Some(_) => return Err("sql.control"),
                    None => return Err("sql.unterminated"),
                },
            },
            d if is_ctrl(d) => return Err("sql.control"),
            _ => i += 1,
        }
    }
}

/// A quoted identifier delimited by `q`, starting at the opening delimiter at `i`. Content is
/// non-empty printable ASCII. With `doubling`, `qq` stands for one `q` (PostgreSQL); without
/// it, a doubled delimiter needs approval. Returns the index after the closing delimiter.
fn scan_quoted_ident(b: &[u8], i: usize, q: u8, doubling: bool) -> Result<usize, &'static str> {
    let start = i + 1;
    let mut j = start;
    loop {
        let Some(&d) = b.get(j) else {
            return Err("sql.unterminated");
        };
        if d == q {
            if doubling && b.get(j + 1) == Some(&q) {
                j += 2;
                continue;
            }
            break;
        }
        if !(0x20..0x7f).contains(&d) {
            return Err("sql.char");
        }
        j += 1;
    }
    if j == start || (!doubling && b.get(j + 1) == Some(&q)) {
        return Err("sql.quoted_ident");
    }
    Ok(j + 1)
}

/// PostgreSQL dollar quoting from the `$` at `i`. The opening `$` must be at a token boundary
/// (not after an identifier/number character, a quote or another `$`), the tag is empty or
/// `[A-Za-z_][A-Za-z0-9_]*`, and the closing `$tag$` must match byte for byte.
fn scan_dollar(b: &[u8], i: usize) -> Result<usize, &'static str> {
    if i > 0 {
        let p = b[i - 1];
        if p.is_ascii_alphanumeric() || matches!(p, b'_' | b'$' | b'"' | b'\'') || p >= 0x80 {
            return Err("sql.dollar");
        }
    }
    let mut j = i + 1;
    if b.get(j).is_some_and(u8::is_ascii_digit) {
        return Err("sql.parameter");
    }
    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
        j += 1;
    }
    if b.get(j) != Some(&b'$') {
        return Err("sql.dollar");
    }
    let delim = &b[i..=j];
    let mut k = j + 1;
    loop {
        if k >= b.len() {
            return Err("sql.unterminated");
        }
        if b[k..].starts_with(delim) {
            return Ok(k + delim.len());
        }
        if is_ctrl(b[k]) {
            return Err("sql.control");
        }
        k += 1;
    }
}

/// Oracle `q'<d>...<d>'` from the quote at `i` (after the `q`).
fn scan_q_quote(b: &[u8], i: usize) -> Result<usize, &'static str> {
    let Some(&open) = b.get(i + 1) else {
        return Err("sql.unterminated");
    };
    if !(0x21..0x7f).contains(&open) || open == b'\'' {
        return Err("sql.q_quote");
    }
    let close = match open {
        b'[' => b']',
        b'{' => b'}',
        b'(' => b')',
        b'<' => b'>',
        o => o,
    };
    let mut k = i + 2;
    loop {
        let Some(&d) = b.get(k) else {
            return Err("sql.unterminated");
        };
        if d == close && b.get(k + 1) == Some(&b'\'') {
            return Ok(k + 2);
        }
        if is_ctrl(d) {
            return Err("sql.control");
        }
        k += 1;
    }
}

fn word_end(b: &[u8], mut i: usize, extra: &[u8]) -> usize {
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || extra.contains(&b[i])) {
        i += 1;
    }
    i
}

fn tokenize_mysql(text: &str) -> Toks<'_> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            _ if is_space(c) => i += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' => {
                let start = i;
                i = word_end(b, i, &[]);
                out.push(Tok::Word(&text[start..i]));
            }
            b'\'' => {
                i = scan_string(b, i, Backslash::Refuse)?;
                out.push(Tok::Str);
            }
            b'`' => {
                let end = scan_quoted_ident(b, i, b'`', false)?;
                out.push(Tok::QuotedIdent(&text[i + 1..end - 1]));
                i = end;
            }
            b'#' => return Err("sql.comment"),
            _ if comment_at(b, i) => return Err("sql.comment"),
            b'"' => return Err("sql.double_quote"),
            b'@' => return Err("sql.variable"),
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            _ if is_common_punct(c) => {
                out.push(Tok::Punct(c));
                i += 1;
            }
            _ => return Err("sql.char"),
        }
    }
    Ok(out)
}

fn tokenize_pg(text: &str) -> Toks<'_> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            _ if is_space(c) => i += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' => {
                let start = i;
                i = word_end(b, i, &[]);
                let w = &text[start..i];
                match b.get(i) {
                    Some(b'\'') => {
                        let bs = if w.eq_ignore_ascii_case("E") {
                            Backslash::Escape
                        } else if in_list(w, &["B", "X", "N"]) {
                            Backslash::Refuse
                        } else {
                            return Err("sql.string_prefix");
                        };
                        i = scan_string(b, i, bs)?;
                        out.push(Tok::Str);
                    }
                    Some(b'"') => return Err("sql.quoted_ident"),
                    _ => out.push(Tok::Word(w)),
                }
            }
            b'\'' => {
                i = scan_string(b, i, Backslash::Refuse)?;
                out.push(Tok::Str);
            }
            b'$' => {
                i = scan_dollar(b, i)?;
                out.push(Tok::Str);
            }
            b'"' => {
                let end = scan_quoted_ident(b, i, b'"', true)?;
                out.push(Tok::QuotedIdent(&text[i + 1..end - 1]));
                i = end;
            }
            _ if comment_at(b, i) => return Err("sql.comment"),
            b':' if b.get(i + 1) == Some(&b':') => {
                out.push(Tok::Cast);
                i += 2;
            }
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            _ if is_common_punct(c) => {
                out.push(Tok::Punct(c));
                i += 1;
            }
            _ => return Err("sql.char"),
        }
    }
    Ok(out)
}

/// True when the byte at `i` is the only non-blank byte of its line.
fn alone_on_line(b: &[u8], i: usize) -> bool {
    let blank = |c: &u8| matches!(c, b' ' | b'\t' | b'\r');
    b[..i].iter().rev().take_while(|c| **c != b'\n').all(blank)
        && b[i + 1..].iter().take_while(|c| **c != b'\n').all(blank)
}

fn tokenize_oracle(text: &str) -> Toks<'_> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            _ if is_space(c) => i += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' => {
                let start = i;
                let extra: &[u8] = if c.is_ascii_alphabetic() { b"$#" } else { b"" };
                i = word_end(b, i, extra);
                let w = &text[start..i];
                match b.get(i) {
                    Some(b'\'') => {
                        if in_list(w, &["Q", "NQ"]) {
                            i = scan_q_quote(b, i)?;
                        } else if w.eq_ignore_ascii_case("N") {
                            i = scan_string(b, i, Backslash::Literal)?;
                        } else {
                            return Err("sql.string_prefix");
                        }
                        out.push(Tok::Str);
                    }
                    Some(b'"') => return Err("sql.quoted_ident"),
                    _ => out.push(Tok::Word(w)),
                }
            }
            b'\'' => {
                i = scan_string(b, i, Backslash::Literal)?;
                out.push(Tok::Str);
            }
            b'"' => {
                let end = scan_quoted_ident(b, i, b'"', false)?;
                out.push(Tok::QuotedIdent(&text[i + 1..end - 1]));
                i = end;
            }
            _ if comment_at(b, i) => return Err("sql.comment"),
            b'/' if alone_on_line(b, i) => {
                out.push(Tok::Semi);
                i += 1;
            }
            b'@' => return Err("sql.dblink"),
            b':' => return Err("sql.bind"),
            b'&' => return Err("sql.substitution"),
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            _ if is_common_punct(c) => {
                out.push(Tok::Punct(c));
                i += 1;
            }
            _ => return Err("sql.char"),
        }
    }
    Ok(out)
}

fn is_word(t: Option<&Tok<'_>>, w: &str) -> bool {
    matches!(t, Some(Tok::Word(x)) if x.eq_ignore_ascii_case(w))
}

fn in_list(word: &str, list: &[&str]) -> bool {
    list.iter().any(|k| k.eq_ignore_ascii_case(word))
}

fn has_prefix(word: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| {
        word.len() >= p.len() && word.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
    })
}

/// Tokenize, then drop one trailing terminator. Any other terminator is a second statement.
fn single_statement(toks: Toks<'_>) -> Toks<'_> {
    let mut toks = toks?;
    if toks.last() == Some(&Tok::Semi) {
        toks.pop();
    }
    if toks.contains(&Tok::Semi) {
        return Err("sql.multi_statement");
    }
    Ok(toks)
}

/// Deny words and deny prefixes, then sensitive names. Applied to bare words and to the text
/// of quoted identifiers alike, case-insensitively (`"SYS"`, `` `mysql` ``, `"pg_authid"`).
fn name_check(name: &str, r: &Rules) -> Option<&'static str> {
    if in_list(name, r.deny) || in_list(name, r.extra_deny) || has_prefix(name, r.deny_prefixes) {
        Some("sql.keyword")
    } else if (r.sensitive)(name) {
        Some("sql.catalog")
    } else {
        None
    }
}

/// Deny words, deny prefixes, sensitive names, function calls, typed literals and casts in the
/// statement body.
fn check_body(rest: &[Tok<'_>], r: &Rules) -> Classification {
    for (k, t) in rest.iter().enumerate() {
        let next = rest.get(k + 1);
        let next_is_paren = next == Some(&Tok::Punct(b'('));
        let qualified = k > 0 && rest[k - 1] == Tok::Punct(b'.');
        let typed_literal = r.typed_literal_check && next == Some(&Tok::Str);
        match t {
            Tok::Word(w) => {
                if let Some(reason) = name_check(w, r) {
                    return need(reason);
                }
                if next_is_paren
                    && (qualified
                        || !(in_list(w, r.safe_functions) || in_list(w, r.paren_keywords)))
                {
                    return need("sql.function");
                }
                // `<type> '...'` runs the type's input function (regclass lookups, xml
                // parsing, domain CHECKs that may call user functions).
                if typed_literal {
                    let after_time = k > 0 && is_word(rest.get(k - 1), "TIME");
                    let zone = w.eq_ignore_ascii_case("ZONE") && after_time;
                    if qualified || !(in_list(w, PG_BEFORE_LITERAL) || zone) {
                        return need("sql.typed_literal");
                    }
                }
            }
            Tok::QuotedIdent(name) => {
                if next_is_paren {
                    return need("sql.function");
                }
                if let Some(reason) = name_check(name, r) {
                    return need(reason);
                }
                if typed_literal {
                    return need("sql.typed_literal");
                }
            }
            Tok::Cast => match rest.get(k + 1) {
                Some(Tok::Word(ty)) if in_list(ty, PG_SAFE_CASTS) => {}
                _ => return need("sql.cast"),
            },
            _ => {}
        }
    }
    Classification::AutoReadOnly
}

/// `ident`, or `ident.ident`, and nothing else. `ok` decides which tokens are identifiers.
fn dotted_name(rest: &[Tok<'_>], ok: impl Fn(&Tok<'_>) -> bool) -> bool {
    match rest {
        [a] => ok(a),
        [a, Tok::Punct(b'.'), b] => ok(a) && ok(b),
        _ => false,
    }
}

/// `ident` for DESCRIBE: a backtick identifier, or a word that is not an EXPLAIN keyword.
fn is_desc_ident(t: Option<&Tok<'_>>) -> bool {
    match t {
        Some(Tok::QuotedIdent(_)) => true,
        Some(Tok::Word(w)) => !in_list(w, DESC_NOT_TABLE) && !in_list(w, DENY_WORDS),
        _ => false,
    }
}

/// `DESC t`, `DESC db.t`, `DESC t col`, `DESC db.t col` and nothing else.
fn desc_shape_ok(rest: &[Tok<'_>]) -> bool {
    let mut k = 0;
    if !is_desc_ident(rest.get(k)) {
        return false;
    }
    k += 1;
    if rest.get(k) == Some(&Tok::Punct(b'.')) {
        if !is_desc_ident(rest.get(k + 1)) {
            return false;
        }
        k += 2;
    }
    if k < rest.len() {
        if !is_desc_ident(rest.get(k)) {
            return false;
        }
        k += 1;
    }
    k == rest.len()
}

fn classify_mysql(text: &str, rules: &Rules) -> Classification {
    let toks = match single_statement(tokenize_mysql(text)) {
        Ok(t) => t,
        Err(reason) => return need(reason),
    };
    let rest: &[Tok<'_>] = match toks.first() {
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("SELECT") => &toks[1..],
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("EXPLAIN") => {
            if !is_word(toks.get(1), "SELECT") {
                return need("sql.statement");
            }
            &toks[2..]
        }
        Some(Tok::Word(w))
            if w.eq_ignore_ascii_case("DESCRIBE") || w.eq_ignore_ascii_case("DESC") =>
        {
            if !desc_shape_ok(&toks[1..]) {
                return need("sql.statement");
            }
            &toks[1..]
        }
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("SHOW") => {
            let t1 = toks.get(1);
            if ["TABLES", "DATABASES", "COLUMNS", "INDEX"]
                .iter()
                .any(|k| is_word(t1, k))
            {
                &toks[2..]
            } else if is_word(t1, "CREATE") && is_word(toks.get(2), "TABLE") {
                &toks[3..]
            } else {
                return need("sql.statement");
            }
        }
        _ => return need("sql.statement"),
    };
    check_body(rest, rules)
}

fn classify_pg(text: &str) -> Classification {
    let toks = match single_statement(tokenize_pg(text)) {
        Ok(t) => t,
        Err(reason) => return need(reason),
    };
    let rest: &[Tok<'_>] = match toks.first() {
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("SELECT") => &toks[1..],
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("EXPLAIN") => {
            if !is_word(toks.get(1), "SELECT") {
                return need("sql.statement");
            }
            &toks[2..]
        }
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("SHOW") => {
            if !dotted_name(&toks[1..], |t| matches!(t, Tok::Word(_))) {
                return need("sql.statement");
            }
            // Every setting at once (the pg_settings view).
            if is_word(toks.get(1), "ALL") {
                return need("sql.catalog");
            }
            &toks[1..]
        }
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("TABLE") => {
            let ident = |t: &Tok<'_>| match t {
                Tok::QuotedIdent(_) => true,
                Tok::Word(w) => !w.eq_ignore_ascii_case("ONLY"),
                _ => false,
            };
            if !dotted_name(&toks[1..], ident) {
                return need("sql.statement");
            }
            &toks[1..]
        }
        _ => return need("sql.statement"),
    };
    check_body(rest, &PG_RULES)
}

fn classify_oracle(text: &str) -> Classification {
    let toks = match single_statement(tokenize_oracle(text)) {
        Ok(t) => t,
        Err(reason) => return need(reason),
    };
    let rest: &[Tok<'_>] = match toks.first() {
        Some(Tok::Word(w)) if w.eq_ignore_ascii_case("SELECT") => &toks[1..],
        _ => return need("sql.statement"),
    };
    if !rest.iter().any(|t| is_word(Some(t), "FROM")) {
        return need("sql.statement");
    }
    check_body(rest, &ORACLE_RULES)
}

/// Classify the text after `@c ` for a DB room with a read-only profile of `dialect`.
/// Never panics.
pub fn classify_sql_for(dialect: DbDialect, text: &str) -> Classification {
    if text.trim().is_empty() || text.len() > MAX_SQL_BYTES {
        return need("sql.length");
    }
    match dialect {
        DbDialect::MySql => classify_mysql(text, &MYSQL_RULES),
        DbDialect::MariaDb => classify_mysql(text, &MARIADB_RULES),
        DbDialect::Postgres => classify_pg(text),
        DbDialect::Oracle => classify_oracle(text),
    }
}

/// MySQL-family classification for callers that do not know which of the two servers they
/// talk to: `AutoReadOnly` only when both the MySQL and the MariaDB rules allow it. New code
/// should call [`classify_sql_for`] with the profile's dialect.
pub fn classify_sql(text: &str) -> Classification {
    match classify_sql_for(DbDialect::MySql, text) {
        Classification::AutoReadOnly => classify_sql_for(DbDialect::MariaDb, text),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table: (SQL text after `@c `, expected auto?). Read-only profile assumed.
    const TABLE: &[(&str, bool)] = &[
        // ---- allowed (auto) ----
        ("SELECT 1", true),
        ("select 1;", true),
        ("SELECT 1 ;  \n", true),
        ("SELECT id, status FROM orders LIMIT 20;", true),
        ("SELECT * FROM orders WHERE id = 5", true),
        (
            "SELECT o.id FROM shop.orders o WHERE o.status <> 'done'",
            true,
        ),
        ("SELECT COUNT(*) FROM orders", true),
        ("SELECT count( * ) FROM orders", true),
        ("SELECT COUNT(DISTINCT user_id) FROM orders", true),
        ("SELECT SUM(a), MIN(a), MAX(a), AVG(a) FROM t", true),
        (
            "SELECT COALESCE(a, 0), IFNULL(b, ''), LOWER(c), UPPER(d), LENGTH(e) FROM t",
            true,
        ),
        ("SELECT * FROM t WHERE a IN (1, 2, 3)", true),
        ("SELECT * FROM t WHERE a NOT IN (SELECT b FROM u)", true),
        (
            "SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.id = t.id)",
            true,
        ),
        ("SELECT * FROM (SELECT 1) x", true),
        ("SELECT * FROM a JOIN b USING (id)", true),
        ("SELECT * FROM a JOIN b ON (a.id = b.id)", true),
        ("SELECT * FROM t WHERE a = 1 AND (b = 2 OR c = 3)", true),
        ("SELECT name FROM t WHERE name = 'O''Brien'", true),
        ("SELECT name FROM t WHERE name = '한글 값'", true),
        ("SELECT name FROM t WHERE name LIKE 'a%'", true),
        ("SELECT `order`, `select` FROM `my table`", true),
        ("SELECT a FROM t UNION ALL SELECT a FROM u", true),
        (
            "SELECT a, COUNT(*) FROM t GROUP BY a HAVING COUNT(*) > 1 ORDER BY a DESC",
            true,
        ),
        ("SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t", true),
        ("SELECT\n  id\nFROM\n  t\nLIMIT 10", true),
        ("SELECT a FROM t LIMIT 10 OFFSET 5", true),
        (
            "SELECT a - 1, a + 1, a / 2, a % 2, a * 2 FROM t WHERE a != 0 AND a >= 1",
            true,
        ),
        ("SHOW TABLES", true),
        ("SHOW TABLES LIKE 'ord%'", true),
        ("SHOW DATABASES", true),
        ("SHOW COLUMNS FROM orders", true),
        ("SHOW INDEX FROM orders", true),
        ("SHOW CREATE TABLE orders", true),
        ("DESCRIBE orders", true),
        ("DESC orders", true),
        ("desc shop.orders", true),
        ("DESC orders status", true),
        ("DESC `orders`", true),
        ("EXPLAIN SELECT * FROM orders", true),
        // ---- multiple statements ----
        ("SELECT 1; DROP TABLE t", false),
        ("SELECT 1;;", false),
        ("SELECT 1; SELECT 2", false),
        ("; SELECT 1", false),
        // ---- comments, including executable comments ----
        ("SELECT 1 -- x", false),
        ("SELECT 1 --", false),
        ("SELECT 1 # x", false),
        ("SELECT /* x */ 1", false),
        ("SELECT /*!50000 SLEEP(5) */ 1", false),
        ("SELECT 1 /*! ; DROP TABLE t */", false),
        ("SELECT 1 */", false),
        // ---- file I/O and locking ----
        ("SELECT * FROM t INTO OUTFILE '/tmp/x'", false),
        ("SELECT * INTO OUTFILE '/tmp/x' FROM t", false),
        ("SELECT * FROM t INTO DUMPFILE '/tmp/x'", false),
        ("SELECT a INTO @v FROM t", false),
        ("SELECT * FROM t FOR UPDATE", false),
        ("SELECT * FROM t FOR SHARE", false),
        ("SELECT * FROM t LOCK IN SHARE MODE", false),
        ("SELECT LOAD_FILE('/etc/passwd')", false),
        ("SELECT load_file ('/etc/passwd')", false),
        ("SELECT * FROM t PROCEDURE ANALYSE()", false),
        // ---- functions outside the safe list ----
        ("SELECT SLEEP(5)", false),
        ("SELECT sleep (5)", false),
        ("SELECT 1 FROM t WHERE 1 = 1 OR SLEEP(5)", false),
        ("SELECT BENCHMARK(1000000, MD5('a'))", false),
        ("SELECT GET_LOCK('a', 10)", false),
        ("SELECT VERSION()", false),
        ("SELECT USER()", false),
        ("SELECT CONCAT(a, b) FROM t", false),
        ("SELECT CAST(a AS CHAR) FROM t", false),
        ("SELECT my_udf(1)", false),
        ("SELECT shop.my_func(1)", false),
        ("SELECT shop.COUNT(1)", false),
        ("SELECT `sleep`(1)", false),
        ("SELECT `COUNT`(1)", false),
        ("SELECT * FROM t WHERE a = ANY (SELECT b FROM u)", false),
        ("SELECT ROW_NUMBER() OVER (ORDER BY a) FROM t", false),
        ("SELECT * FROM t PARTITION (p0)", false),
        // ---- variables / placeholders / odd quoting ----
        ("SELECT @@version", false),
        ("SELECT @a := 1", false),
        ("SELECT a := 1", false),
        ("SELECT ?", false),
        ("SELECT \"a\"", false),
        ("SELECT * FROM \"t\"", false),
        ("SELECT 'a\\' ; DROP TABLE t; -- '", false),
        ("SELECT 'unterminated", false),
        ("SELECT `unterminated", false),
        ("SELECT `a``b` FROM t", false),
        ("SELECT `` FROM t", false),
        ("SELECT a$b FROM t", false),
        ("SELECT {fn NOW()}", false),
        ("SELECT a | b FROM t", false),
        ("SELECT a || b FROM t", false),
        ("SELECT a && b FROM t", false),
        ("SELECT a ^ b, ~a FROM t", false),
        ("SELECT a FROM t WHERE b = 'x\u{1}'", false),
        ("SELECT 1\u{0}", false),
        ("SELECT\u{0b}1", false),
        // ---- non-ASCII look-alikes outside strings ----
        ("ＳＥＬＥＣＴ 1", false),
        ("SELECT 1；DROP TABLE t", false),
        ("SELECT\u{00a0}1", false),
        ("SELECT 1 FROM t WHERE a \u{2260} 1", false),
        ("SELECT `tа`", false),
        // ---- statement forms not allowed ----
        ("EXPLAIN ANALYZE SELECT * FROM t", false),
        ("EXPLAIN FORMAT=JSON SELECT 1", false),
        ("EXPLAIN UPDATE t SET a = 1", false),
        ("EXPLAIN t", false),
        ("DESCRIBE SELECT 1", false),
        ("DESCRIBE ANALYZE SELECT * FROM t", false),
        ("DESC FORMAT=JSON SELECT 1", false),
        ("DESC t 'a%'", false),
        ("DESC t a b", false),
        ("DESC", false),
        ("DESC FOR CONNECTION 5", false),
        ("SHOW GRANTS", false),
        ("SHOW PROCESSLIST", false),
        ("SHOW FULL TABLES", false),
        ("SHOW VARIABLES", false),
        ("SHOW CREATE USER root", false),
        ("SHOW CREATE PROCEDURE p", false),
        ("SHOW", false),
        ("WITH x AS (SELECT 1) SELECT * FROM x", false),
        ("(SELECT 1)", false),
        ("TABLE t", false),
        ("VALUES ROW(1)", false),
        ("HANDLER t OPEN", false),
        ("INSERT INTO t VALUES (1)", false),
        ("UPDATE t SET a = 1", false),
        ("DELETE FROM t", false),
        ("REPLACE INTO t VALUES (1)", false),
        ("DROP TABLE t", false),
        ("TRUNCATE t", false),
        ("CALL p()", false),
        ("DO SLEEP(1)", false),
        ("SET @a = 1", false),
        ("BEGIN", false),
        ("LOAD DATA INFILE '/etc/passwd' INTO TABLE t", false),
        ("KILL 1", false),
        ("SELECT * FROM t WHERE update = 1", false),
        // ---- quoted identifiers get the same deny checks ----
        ("SELECT * FROM `update`", false),
        ("SELECT `load_file`('/etc/passwd')", false),
        ("SELECT `SLEEP`(5)", false),
        // ---- CTEs, recursion, derived-table recursion ----
        (
            "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r) SELECT n FROM r",
            false,
        ),
        (
            "SELECT * FROM (WITH RECURSIVE r AS (SELECT 1) SELECT * FROM r) x",
            false,
        ),
        (
            "SELECT * FROM t WHERE a IN (WITH x AS (SELECT 1) SELECT * FROM x)",
            false,
        ),
        ("SELECT a, COUNT(*) FROM t GROUP BY a WITH ROLLUP", false),
        // ---- sensitive schemas and tables ----
        ("SELECT * FROM mysql.user", false),
        ("SELECT * FROM MySQL.User", false),
        ("SELECT * FROM `mysql`.`user`", false),
        ("SELECT * FROM `MYSQL`.user", false),
        ("SELECT * FROM performance_schema.threads", false),
        ("SELECT * FROM information_schema.processlist", false),
        ("SELECT * FROM INFORMATION_SCHEMA.`PROCESSLIST`", false),
        ("SELECT * FROM sys.session", false),
        ("SHOW TABLES FROM mysql", false),
        ("SHOW COLUMNS FROM user FROM mysql", false),
        ("DESC mysql.user", false),
        ("SHOW GRANTS FOR root", false),
        ("SHOW GRANTS FOR CURRENT_USER", false),
        ("SHOW processlist", false),
        ("SELECT * FROM information_schema.tables", true),
        // ---- MariaDB sequence-engine tables (also refused under the MySQL rules) ----
        ("SELECT * FROM seq_1_to_1000000000", false),
        ("SELECT seq FROM `seq_1_to_10_step_2`", false),
        ("SELECT seq_no FROM t", true),
        // ---- empty / length ----
        ("", false),
        ("   ", false),
        (";", false),
    ];

    /// MariaDB specifics, on top of [`TABLE`] (which must hold for MariaDB too).
    const MARIADB_TABLE: &[(&str, bool)] = &[
        ("SELECT 1", true),
        ("SHOW TABLES", true),
        ("SHOW CREATE TABLE orders", true),
        ("SELECT * FROM t LIMIT 5", true),
        ("DESC orders", true),
        // sequences: reading NEXT VALUE advances the sequence
        ("SELECT NEXT VALUE FOR s", false),
        ("SELECT PREVIOUS VALUE FOR s", false),
        ("SELECT NEXTVAL(s)", false),
        ("SELECT LASTVAL(s)", false),
        ("SELECT SETVAL(s, 100)", false),
        ("SELECT next FROM t", false),
        ("SHOW CREATE SEQUENCE s", false),
        // RETURNING
        ("DELETE FROM t RETURNING *", false),
        ("INSERT INTO t VALUES (1) RETURNING id", false),
        ("REPLACE INTO t VALUES (1) RETURNING id", false),
        ("SELECT a FROM t WHERE returning = 1", false),
        // locking clauses
        ("SELECT * FROM t FOR UPDATE WAIT 5", false),
        ("SELECT * FROM t FOR UPDATE NOWAIT", false),
        ("SELECT * FROM t FOR UPDATE SKIP LOCKED", false),
        ("SELECT * FROM t LOCK IN SHARE MODE NOWAIT", false),
        ("SELECT * FROM t WAIT 5", false),
        // MariaDB-only SHOW forms
        ("SHOW EXPLAIN FOR 1", false),
        ("SHOW ANALYZE FOR 1", false),
        ("SHOW USER_STATISTICS", false),
        ("SHOW TABLE_STATISTICS", false),
        ("SHOW INDEX_STATISTICS", false),
        ("SHOW CLIENT_STATISTICS", false),
        ("SHOW PLUGINS SONAME", false),
        ("SHOW LOCALES", false),
        ("SHOW FULL PROCESSLIST", false),
        ("SHOW INDEXES FROM t", false),
        // other MariaDB statements and syntax
        ("SELECT /*M! SLEEP(5) */ 1", false),
        ("SELECT /*!100000 SLEEP(5) */ 1", false),
        ("EXECUTE IMMEDIATE 'DROP TABLE t'", false),
        ("ANALYZE SELECT * FROM t", false),
        ("EXPLAIN EXTENDED SELECT 1", false),
        ("SELECT * FROM t FOR SYSTEM_TIME ALL", false),
        ("SELECT JSON_EXTRACT(a, '$.x') FROM t", false),
        ("VALUES (1)", false),
        ("SELECT a || b FROM t", false),
        // sequence-engine virtual tables generate any number of rows
        ("SELECT * FROM seq_1_to_100000000", false),
        ("SELECT * FROM SEQ_1_TO_5", false),
        ("SELECT * FROM `seq_0_to_99999999999`", false),
        ("SELECT a FROM t JOIN seq_1_to_3 s ON s.seq = t.a", false),
        (
            "SELECT * FROM t WHERE a IN (SELECT seq FROM seq_1_to_9)",
            false,
        ),
        ("SELECT * FROM mysql.global_priv", false),
        ("SELECT * FROM information_schema.PROCESSLIST", false),
    ];

    /// PostgreSQL: (SQL text after `@c `, expected auto?).
    const PG_TABLE: &[(&str, bool)] = &[
        // ---- allowed (auto) ----
        ("SELECT 1", true),
        ("select 1;", true),
        ("SELECT id, status FROM orders LIMIT 20;", true),
        ("SELECT * FROM public.orders WHERE id = 5", true),
        ("SELECT \"Order Id\" FROM \"MixedCase\"", true),
        ("SELECT \"a\"\"b\" FROM t", true),
        (
            "SELECT COUNT(*), SUM(a), MIN(a), MAX(a), AVG(a) FROM t",
            true,
        ),
        (
            "SELECT COALESCE(a, 0), NULLIF(b, 0), LOWER(c), UPPER(d), LENGTH(e) FROM t",
            true,
        ),
        (
            "SELECT a::int, b::text, c::timestamptz, d::jsonb FROM t",
            true,
        ),
        ("SELECT '2024-01-01'::date", true),
        ("SELECT E'it\\'s'", true),
        ("SELECT e'a\\nb'", true),
        ("SELECT E'\\'; DROP TABLE t; --'", true),
        ("SELECT $$a;b$$", true),
        ("SELECT $tag$x; DROP TABLE t; --$tag$", true),
        ("SELECT $a$ x $A$; DROP TABLE t; $a$", true),
        ("SELECT $a$ $b$ ; $b$ $a$", true),
        ("SELECT * FROM t WHERE name = 'O''Brien'", true),
        ("SELECT name FROM t WHERE name = '한글'", true),
        ("SELECT B'101', X'1F', N'x'", true),
        ("SELECT * FROM t WHERE d > DATE '2024-01-01'", true),
        (
            "SELECT TIMESTAMP '2024-01-01 00:00', INTERVAL '1 day'",
            true,
        ),
        ("SELECT a AT TIME ZONE 'UTC' FROM t", true),
        (
            "SELECT * FROM t WHERE a = 'x' OR b LIKE 'y%' ESCAPE '!'",
            true,
        ),
        ("SELECT * FROM t WHERE a BETWEEN 'a' AND 'b'", true),
        ("SELECT CASE WHEN a THEN 'x' ELSE 'y' END FROM t", true),
        ("SELECT * FROM t WHERE a IS DISTINCT FROM 'x'", true),
        ("SELECT * FROM t WHERE a SIMILAR TO 'x'", true),
        ("SELECT * FROM t WHERE a IN (SELECT b FROM u)", true),
        ("SELECT a FROM t EXCEPT SELECT a FROM u", true),
        ("SELECT * FROM t FETCH FIRST 5 ROWS ONLY", true),
        ("SELECT * FROM t LIMIT 10 OFFSET 5", true),
        ("SELECT * FROM pg_catalog.pg_tables", true),
        ("SELECT * FROM (VALUES (1), (2)) v", true),
        ("SELECT * FROM a JOIN LATERAL (SELECT 1) b ON true", true),
        ("EXPLAIN SELECT * FROM orders", true),
        ("SHOW search_path", true),
        ("SHOW myapp.setting", true),
        ("TABLE orders", true),
        ("TABLE public.orders;", true),
        ("TABLE \"Orders\"", true),
        // ---- WITH: owner rule is one plain SELECT ----
        ("WITH x AS (SELECT 1 AS a) SELECT a FROM x", false),
        (
            "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r",
            false,
        ),
        (
            "WITH RECURSIVE r AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM r) SELECT n FROM r",
            false,
        ),
        ("WITH x AS MATERIALIZED (SELECT 1) SELECT * FROM x", false),
        ("with x as (select 1) select * from x", false),
        (
            "SELECT * FROM (WITH RECURSIVE r AS (SELECT 1) SELECT * FROM r) x",
            false,
        ),
        (
            "SELECT * FROM t WHERE a IN (WITH x AS (SELECT 1) SELECT * FROM x)",
            false,
        ),
        // ---- typed literals run a type's input function ----
        ("SELECT regclass 'pg_authid'", false),
        ("SELECT REGCLASS 'x'", false),
        ("SELECT public.t 'x'", false),
        ("SELECT xml '<a/>'", false),
        ("SELECT * FROM t WHERE a = my_domain 'x'", false),
        ("SELECT \"regclass\" 'x'", false),
        ("SELECT pg_catalog.date '2024-01-01'", false),
        ("SELECT regclass $$x$$", false),
        ("SELECT regclass E'x'", false),
        ("SELECT zone 'x'", false),
        ("SELECT 1 'x'", false),
        // ---- quoted identifiers get the same deny checks ----
        ("SELECT \"pg_read_file\"('/etc/passwd')", false),
        ("SELECT * FROM \"pg_read_file\"", false),
        ("SELECT * FROM \"PG_SLEEP\"", false),
        ("SELECT \"update\" FROM t", false),
        ("SELECT * FROM t WHERE \"copy\" = 1", false),
        // ---- sensitive catalogs ----
        ("SELECT * FROM pg_authid", false),
        ("SELECT rolpassword FROM pg_catalog.pg_authid", false),
        ("SELECT * FROM \"pg_authid\"", false),
        ("SELECT * FROM pg_catalog.\"PG_AUTHID\"", false),
        ("SELECT * FROM PG_SHADOW", false),
        ("SELECT * FROM pg_user_mapping", false),
        ("SELECT * FROM pg_user_mappings", false),
        ("SELECT query FROM pg_stat_activity", false),
        ("SELECT * FROM pg_settings", false),
        ("SELECT * FROM pg_file_settings", false),
        ("SELECT * FROM pg_hba_file_rules", false),
        ("SELECT * FROM pg_subscription", false),
        ("TABLE pg_authid", false),
        ("TABLE pg_catalog.pg_shadow", false),
        ("SHOW ALL", false),
        ("show all;", false),
        // ---- dollar quoting that must not hide a statement break ----
        ("SELECT a$b$; DROP TABLE t; $b$", false),
        ("SELECT 1$b$; DROP TABLE t; $b$", false),
        ("SELECT 'x'$b$; DROP TABLE t; $b$", false),
        ("SELECT \"x\"$b$; DROP TABLE t; $b$", false),
        ("SELECT $$x$$$b$; DROP TABLE t; $b$", false),
        ("SELECT $a$x$a$; DROP TABLE t", false),
        ("SELECT $a$ unterminated", false),
        ("SELECT $a b$ x $a b$", false),
        ("SELECT $é$x$é$", false),
        ("SELECT $$a\nb$$", false),
        ("SELECT $1", false),
        // ---- string literals ----
        ("SELECT '\\'; DROP TABLE t; --'", false),
        ("SELECT 'a\\b'", false),
        ("SELECT E'\\", false),
        ("SELECT E'a\\\u{1}'", false),
        ("SELECT U&'d\\0061t'", false),
        ("SELECT foo'bar'", false),
        ("SELECT 'a\u{1}'", false),
        ("SELECT 'unterminated", false),
        // ---- comments and multiple statements ----
        ("SELECT 1 -- x", false),
        ("SELECT /* x */ 1", false),
        ("SELECT 1 */", false),
        ("SELECT 1; SELECT 2", false),
        ("SELECT 1;;", false),
        ("SELECT 1 \\; SELECT 2", false),
        // ---- COPY, DO, CALL, SELECT INTO ----
        ("COPY t TO '/tmp/x'", false),
        ("COPY (SELECT 1) TO PROGRAM 'id'", false),
        ("SELECT * FROM t WHERE copy = 1", false),
        ("DO $$BEGIN PERFORM 1; END$$", false),
        ("CALL p()", false),
        ("SELECT * INTO new_t FROM t", false),
        ("SELECT a INTO TEMP x FROM t", false),
        // ---- data-modifying CTEs ----
        (
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            false,
        ),
        ("WITH d AS (DELETE FROM t) SELECT 1", false),
        ("WITH i AS (INSERT INTO t VALUES (1)) SELECT 1", false),
        ("WITH u AS (UPDATE t SET a = 1) SELECT 1", false),
        (
            "WITH m AS (MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE) SELECT 1",
            false,
        ),
        ("WITH x AS (SELECT 1) DELETE FROM t", false),
        // ---- row locks ----
        ("SELECT * FROM t FOR UPDATE", false),
        ("SELECT * FROM t FOR SHARE", false),
        ("SELECT * FROM t FOR NO KEY UPDATE", false),
        ("SELECT * FROM t FOR KEY SHARE SKIP LOCKED", false),
        // ---- dangerous and unknown functions ----
        ("SELECT pg_sleep(5)", false),
        ("SELECT pg_sleep (5)", false),
        ("SELECT pg_sleep_for('5 seconds')", false),
        ("SELECT 1 FROM t WHERE a = 1 OR pg_sleep(5) IS NULL", false),
        ("SELECT pg_read_file('/etc/passwd')", false),
        ("SELECT pg_read_binary_file('x')", false),
        ("SELECT * FROM pg_ls_dir('.')", false),
        ("SELECT lo_import('/etc/passwd')", false),
        ("SELECT lo_export(1, '/tmp/x')", false),
        ("SELECT lo_unlink(1)", false),
        ("SELECT dblink('host=x', 'DELETE FROM t')", false),
        ("SELECT dblink_exec('x', 'y')", false),
        ("SELECT set_config('a', 'b', false)", false),
        ("SELECT nextval('s')", false),
        ("SELECT setval('s', 1)", false),
        ("SELECT pg_advisory_lock(1)", false),
        ("SELECT pg_terminate_backend(1)", false),
        ("SELECT txid_current()", false),
        ("SELECT version()", false),
        ("SELECT now()", false),
        ("SELECT current_setting('x')", false),
        ("SELECT public.lower('a')", false),
        ("SELECT \"lower\"('a')", false),
        ("SELECT generate_series(1, 10)", false),
        ("SELECT CAST(a AS int) FROM t", false),
        ("SELECT row_number() OVER (ORDER BY a) FROM t", false),
        ("SELECT * FROM t TABLESAMPLE SYSTEM (10)", false),
        ("SELECT ARRAY(SELECT 1)", false),
        // ---- casts ----
        ("SELECT 'x'::regclass", false),
        ("SELECT a::my_type FROM t", false),
        ("SELECT a::varchar(10) FROM t", false),
        ("SELECT a::\"int\" FROM t", false),
        ("SELECT a:: FROM t", false),
        ("SELECT a:b", false),
        // ---- statement forms not allowed ----
        ("EXPLAIN ANALYZE SELECT 1", false),
        ("EXPLAIN ANALYSE SELECT 1", false),
        ("EXPLAIN (ANALYZE) SELECT 1", false),
        ("EXPLAIN (FORMAT JSON) SELECT 1", false),
        ("EXPLAIN DELETE FROM t", false),
        ("EXPLAIN WITH x AS (SELECT 1) SELECT 1", false),
        ("SHOW", false),
        ("SHOW a b", false),
        ("SHOW TRANSACTION ISOLATION LEVEL", false),
        ("TABLE", false),
        ("TABLE ONLY t", false),
        ("TABLE t ORDER BY a", false),
        ("TABLE update", false),
        ("VALUES (1)", false),
        ("(SELECT 1)", false),
        ("SET search_path = x", false),
        ("RESET ALL", false),
        ("LISTEN x", false),
        ("NOTIFY x", false),
        ("VACUUM t", false),
        ("BEGIN", false),
        ("LOCK TABLE t", false),
        ("DECLARE c CURSOR FOR SELECT 1", false),
        ("FETCH c", false),
        ("PREPARE p AS SELECT 1", false),
        ("EXECUTE p", false),
        ("CREATE TABLE t (a int)", false),
        ("ALTER SYSTEM SET x = 1", false),
        ("INSERT INTO t VALUES (1)", false),
        ("UPDATE t SET a = 1", false),
        ("DELETE FROM t", false),
        (
            "MERGE INTO t USING u ON true WHEN MATCHED THEN DELETE",
            false,
        ),
        ("TRUNCATE t", false),
        // ---- characters ----
        ("SELECT a || b FROM t", false),
        ("SELECT a @> b FROM t", false),
        ("SELECT ?", false),
        ("SELECT a[1] FROM t", false),
        ("SELECT ~a", false),
        ("SELECT a # b", false),
        ("SELECT a ^ b", false),
        ("SELECT `a` FROM t", false),
        ("ＳＥＬＥＣＴ 1", false),
        ("SELECT\u{00a0}1", false),
        ("SELECT \"\" FROM t", false),
        ("SELECT \"unterminated", false),
        ("SELECT \"t\u{430}\"", false),
        ("SELECT a\"b\" FROM t", false),
        ("", false),
        (";", false),
    ];

    /// Oracle: (SQL text after `@c `, expected auto?).
    const ORACLE_TABLE: &[(&str, bool)] = &[
        // ---- allowed (auto) ----
        ("SELECT 1 FROM dual", true),
        ("SELECT 1 FROM DUAL;", true),
        ("SELECT 1 FROM dual\n/", true),
        ("SELECT 1 FROM dual\r\n  /  \r\n", true),
        ("SELECT id, status FROM orders WHERE ROWNUM <= 20", true),
        ("SELECT * FROM app.orders WHERE id = 5", true),
        ("SELECT \"Order Id\" FROM \"MixedCase\"", true),
        (
            "SELECT COUNT(*), SUM(a), MIN(a), MAX(a), AVG(a) FROM t",
            true,
        ),
        (
            "SELECT NVL(a, 0), COALESCE(b, 0), LOWER(c), UPPER(d), LENGTH(e) FROM t",
            true,
        ),
        ("SELECT q'[it's]' FROM dual", true),
        ("SELECT q'{a}b}' FROM dual", true),
        ("SELECT Q'(x)' FROM dual", true),
        ("SELECT q'<x>' FROM dual", true),
        ("SELECT q'!x!' FROM dual", true),
        ("SELECT nq'[x]' FROM dual", true),
        ("SELECT N'x' FROM dual", true),
        ("SELECT q'[x'; DELETE FROM t; --]' FROM dual", true),
        ("SELECT 'a\\b' FROM dual", true),
        ("SELECT * FROM all_tables", true),
        ("SELECT a / b FROM t", true),
        ("SELECT a\n/ b FROM t", true),
        ("SELECT * FROM t FETCH FIRST 5 ROWS ONLY", true),
        ("SELECT a FROM t MINUS SELECT a FROM u", true),
        ("SELECT * FROM t WHERE a IN (SELECT b FROM u)", true),
        ("SELECT sysdate, systimestamp FROM dual", true),
        ("SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t", true),
        ("SELECT name FROM t WHERE name = 'O''Brien'", true),
        ("SELECT name FROM t WHERE name = '한글'", true),
        (
            "select * from emp e join dept d on e.deptno = d.deptno",
            true,
        ),
        // ---- PL/SQL blocks, CALL, EXECUTE ----
        ("BEGIN NULL; END;", false),
        ("BEGIN\n  NULL;\nEND;\n/", false),
        ("DECLARE x NUMBER; BEGIN x := 1; END;", false),
        ("begin dbms_lock.sleep(5); end;", false),
        ("DECLARE\nBEGIN\nNULL;\nEND;", false),
        ("BEGIN NULL END", false),
        ("CALL p()", false),
        ("EXECUTE p", false),
        ("EXEC p", false),
        (
            "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual",
            false,
        ),
        ("WITH x AS (SELECT 1 FROM dual) SELECT * FROM x", false),
        ("SELECT * FROM t WHERE begin = 1", false),
        // ---- FOR UPDATE ----
        ("SELECT 1 FROM dual FOR UPDATE", false),
        ("SELECT * FROM t FOR UPDATE NOWAIT", false),
        ("SELECT * FROM t FOR UPDATE SKIP LOCKED", false),
        ("SELECT * FROM t FOR UPDATE OF a WAIT 5", false),
        // ---- DBMS_ / UTL_ / SYS. ----
        ("SELECT dbms_random.value FROM dual", false),
        ("SELECT DBMS_RANDOM.VALUE() FROM dual", false),
        ("SELECT dbms_pipe.receive_message('x') FROM dual", false),
        ("SELECT utl_http.request('http://x') FROM dual", false),
        ("SELECT utl_inaddr.get_host_address('x') FROM dual", false),
        ("SELECT sys.dbms_lock.sleep(5) FROM dual", false),
        ("SELECT * FROM sys.user$", false),
        ("SELECT * FROM SYS.dba_users", false),
        (
            "SELECT sys_context('USERENV', 'IP_ADDRESS') FROM dual",
            false,
        ),
        ("SELECT owa_util.get_cgi_env('x') FROM dual", false),
        ("SELECT htp.p('x') FROM dual", false),
        ("SELECT ctx_doc.x FROM dual", false),
        ("SELECT * FROM system.t", false),
        // ---- quoted identifiers get the same deny checks ----
        ("SELECT * FROM \"SYS\".\"USER$\"", false),
        ("SELECT \"SYS\".\"DBMS_RANDOM\".\"VALUE\" FROM dual", false),
        ("SELECT \"DBMS_RANDOM\".\"VALUE\" FROM dual", false),
        ("SELECT * FROM \"sys\".t", false),
        ("SELECT \"UPDATE\" FROM t", false),
        // ---- sequences: NEXTVAL advances the sequence (a write) ----
        ("SELECT s.nextval FROM dual", false),
        ("SELECT s.NEXTVAL FROM dual", false),
        ("SELECT app.s.nextval FROM dual", false),
        ("SELECT s.currval FROM dual", false),
        ("SELECT s.\"NEXTVAL\" FROM dual", false),
        ("SELECT \"S\".\"CURRVAL\" FROM dual", false),
        ("SELECT id FROM t WHERE id = s.nextval", false),
        // ---- hierarchical queries and MODEL ----
        ("SELECT level FROM dual CONNECT BY level <= 5", false),
        (
            "SELECT level FROM dual CONNECT BY level <= 1000000000",
            false,
        ),
        (
            "SELECT * FROM t START WITH a = 1 CONNECT BY PRIOR a = b",
            false,
        ),
        (
            "SELECT * FROM t MODEL DIMENSION BY (a) MEASURES (b) RULES ()",
            false,
        ),
        (
            "SELECT * FROM t WHERE a IN (WITH x AS (SELECT 1 FROM dual) SELECT * FROM x)",
            false,
        ),
        // ---- dictionary views ----
        ("SELECT * FROM v$session", false),
        ("SELECT * FROM V$SESSION", false),
        ("SELECT * FROM gv$session", false),
        ("SELECT * FROM v_$session", false),
        ("SELECT * FROM \"V$SESSION\"", false),
        ("SELECT * FROM x$ksppi", false),
        ("SELECT * FROM user$", false),
        ("SELECT name FROM \"USER$\"", false),
        ("SELECT * FROM dba_users", false),
        ("SELECT * FROM \"DBA_USERS\"", false),
        ("SELECT * FROM cdb_users", false),
        // ---- database links, binds, substitution ----
        ("SELECT * FROM t@remote", false),
        ("SELECT * FROM t @ remote", false),
        ("SELECT * FROM t WHERE a = :x", false),
        ("SELECT &col FROM t", false),
        // ---- terminators and multiple statements ----
        ("SELECT 1 FROM dual; SELECT 2 FROM dual", false),
        ("SELECT 1 FROM dual;\n/", false),
        ("SELECT 1 FROM dual\n/\nSELECT 2 FROM dual", false),
        ("SELECT a\n/\nb FROM t", false),
        ("SELECT 1 FROM dual;;", false),
        ("/", false),
        // ---- statement forms ----
        ("SELECT 1", false),
        ("SELECT sysdate", false),
        ("EXPLAIN PLAN FOR SELECT 1 FROM dual", false),
        ("INSERT INTO t VALUES (1)", false),
        ("UPDATE t SET a = 1", false),
        ("DELETE FROM t", false),
        (
            "MERGE INTO t USING u ON (1 = 1) WHEN MATCHED THEN UPDATE SET a = 1",
            false,
        ),
        ("CREATE TABLE x (a NUMBER)", false),
        ("DROP TABLE t", false),
        ("TRUNCATE TABLE t", false),
        ("GRANT SELECT ON t TO u", false),
        ("ALTER SESSION SET x = 1", false),
        ("LOCK TABLE t IN EXCLUSIVE MODE", false),
        ("COMMIT", false),
        ("ROLLBACK", false),
        ("SELECT * INTO x FROM t", false),
        ("SELECT a FROM t RETURNING a INTO b", false),
        // ---- functions outside the safe list ----
        ("SELECT my_func(1) FROM dual", false),
        ("SELECT app.my_func(1) FROM dual", false),
        ("SELECT \"NVL\"(a, 1) FROM t", false),
        ("SELECT TO_CHAR(sysdate) FROM dual", false),
        ("SELECT * FROM TABLE(f())", false),
        ("SELECT * FROM t SAMPLE (10)", false),
        ("SELECT XMLTYPE('x') FROM dual", false),
        ("SELECT nvl (a, 1), sleep(5) FROM t", false),
        // ---- comments and hints ----
        ("SELECT 'x' FROM dual WHERE 1 = 1 -- c", false),
        ("SELECT /*+ FULL(t) */ * FROM t", false),
        ("SELECT 1 FROM dual */", false),
        // ---- literals and characters ----
        ("SELECT 'unterminated FROM dual", false),
        ("SELECT q'[x' FROM dual", false),
        ("SELECT q' x ' FROM dual", false),
        ("SELECT q'' FROM dual", false),
        ("SELECT abc'x' FROM dual", false),
        ("SELECT 'a\u{1}' FROM dual", false),
        ("SELECT q'[a\u{1}]' FROM dual", false),
        ("SELECT \"a\"\"b\" FROM t", false),
        ("SELECT \"\" FROM t", false),
        ("SELECT a\"b\" FROM t", false),
        ("SELECT a || b FROM t", false),
        ("SELECT a FROM t WHERE a ^= b", false),
        ("SELECT [a] FROM t", false),
        ("SELECT #a FROM t", false),
        ("SELECT $a FROM t", false),
        ("SELECT * FROM t WHERE a = ?", false),
        ("SELECT `a` FROM t", false),
        ("ＳＥＬＥＣＴ 1 FROM dual", false),
        ("SELECT 1 FROM\u{00a0}dual", false),
        ("", false),
        (";", false),
    ];

    fn misclassified(dialect: DbDialect, table: &[(&str, bool)]) -> Vec<String> {
        let mut failures = Vec::new();
        for (text, auto) in table {
            let got = classify_sql_for(dialect, text);
            let ok = if *auto {
                got == Classification::AutoReadOnly
            } else {
                got.is_needs_approval()
            };
            if !ok {
                failures.push(format!("{dialect:?} {text:?} -> {got:?}"));
            }
        }
        failures
    }

    #[test]
    fn sql_table() {
        let mut failures = misclassified(DbDialect::MySql, TABLE);
        failures.extend(misclassified(DbDialect::MariaDb, TABLE));
        for (text, auto) in TABLE {
            if classify_sql(text).is_needs_approval() == *auto {
                failures.push(format!("compat {text:?}"));
            }
        }
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
    }

    #[test]
    fn mariadb_table() {
        let failures = misclassified(DbDialect::MariaDb, MARIADB_TABLE);
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
        // MariaDB is never looser than MySQL; the compat entry point takes the stricter one.
        assert_eq!(
            classify_sql_for(DbDialect::MySql, "SELECT skip FROM t"),
            Classification::AutoReadOnly
        );
        assert!(classify_sql_for(DbDialect::MariaDb, "SELECT skip FROM t").is_needs_approval());
        assert!(classify_sql("SELECT skip FROM t").is_needs_approval());
    }

    #[test]
    fn pg_table() {
        assert!(PG_TABLE.len() >= 60);
        let failures = misclassified(DbDialect::Postgres, PG_TABLE);
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
    }

    #[test]
    fn oracle_table() {
        assert!(ORACLE_TABLE.len() >= 60);
        let failures = misclassified(DbDialect::Oracle, ORACLE_TABLE);
        assert!(failures.is_empty(), "misclassified: {failures:#?}");
    }

    /// To the server `a$b$` is one identifier, so the `;` after it ends the statement. A
    /// tokenizer that opens a dollar quote there would see one statement.
    #[test]
    fn pg_dollar_quote_cannot_hide_a_second_statement() {
        for text in [
            "SELECT a$b$; DROP TABLE t; $b$",
            "SELECT 1$b$; DROP TABLE t; $b$",
            "SELECT \"x\"$b$; DROP TABLE t; $b$",
            "SELECT $$x$$$b$; DROP TABLE t; $b$",
        ] {
            assert!(
                classify_sql_for(DbDialect::Postgres, text).is_needs_approval(),
                "{text:?}"
            );
        }
        // A real dollar-quoted literal is one statement, with its tag matched exactly.
        assert_eq!(
            classify_sql_for(DbDialect::Postgres, "SELECT $a$ x $A$; y $a$"),
            Classification::AutoReadOnly
        );
    }

    #[test]
    fn pg_data_modifying_cte_needs_approval() {
        for text in [
            "WITH d AS (DELETE FROM t) SELECT 1",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "WITH i AS (INSERT INTO t VALUES (1)) SELECT 1",
            "WITH u AS (UPDATE t SET a = 1) SELECT 1",
        ] {
            assert!(
                classify_sql_for(DbDialect::Postgres, text).is_needs_approval(),
                "{text:?}"
            );
        }
    }

    #[test]
    fn oracle_plsql_block_needs_approval() {
        for text in [
            "BEGIN NULL; END;",
            "BEGIN\n  NULL;\nEND;\n/",
            "DECLARE x NUMBER; BEGIN x := 1; END;",
            "BEGIN NULL END",
            "DECLARE BEGIN NULL END",
            // A label hides `BEGIN` from a first-word rule; never auto (review finding).
            "<<l>> BEGIN NULL; END;",
            "<<x>> BEGIN COMMIT; INSERT INTO t VALUES (1); COMMIT; END;;",
            "ADMINISTER KEY MANAGEMENT SET KEYSTORE OPEN IDENTIFIED BY x",
            "ASSOCIATE STATISTICS WITH FUNCTIONS f USING s",
            "SELECT 1 FROM dual;;",
        ] {
            assert!(
                classify_sql_for(DbDialect::Oracle, text).is_needs_approval(),
                "{text:?}"
            );
        }
    }

    /// Oracle calls argument-less functions without `(`, so `DBMS_*` is refused as a word.
    #[test]
    fn oracle_dbms_call_needs_approval() {
        for text in [
            "SELECT dbms_random.value FROM dual",
            "SELECT DBMS_RANDOM.VALUE() FROM dual",
            "SELECT x FROM dual WHERE dbms_lock.sleep(5) = 1",
        ] {
            assert!(
                classify_sql_for(DbDialect::Oracle, text).is_needs_approval(),
                "{text:?}"
            );
        }
    }

    fn all_need_approval(d: DbDialect, texts: &[&str]) {
        for text in texts {
            assert!(
                classify_sql_for(d, text).is_needs_approval(),
                "{d:?} {text:?}"
            );
        }
    }

    /// `s.nextval` is a column-like read that advances the sequence.
    #[test]
    fn oracle_sequence_access_needs_approval() {
        all_need_approval(
            DbDialect::Oracle,
            &[
                "SELECT s.nextval FROM dual",
                "SELECT s.CURRVAL FROM dual",
                "SELECT s.\"NEXTVAL\" FROM dual",
            ],
        );
    }

    /// Quoted identifiers get the deny-word, deny-prefix, sensitive-name and function checks.
    #[test]
    fn quoted_identifiers_get_deny_checks() {
        all_need_approval(
            DbDialect::Oracle,
            &[
                "SELECT * FROM \"SYS\".\"USER$\"",
                "SELECT \"SYS\".\"DBMS_RANDOM\".\"VALUE\" FROM dual",
            ],
        );
        all_need_approval(
            DbDialect::Postgres,
            &[
                "SELECT * FROM \"pg_read_file\"",
                "SELECT \"pg_read_file\"('/etc/passwd')",
                "SELECT * FROM \"pg_authid\"",
            ],
        );
        for d in [DbDialect::MySql, DbDialect::MariaDb] {
            all_need_approval(
                d,
                &["SELECT * FROM `mysql`.`user`", "SELECT `update` FROM t"],
            );
        }
        // Ordinary quoted names stay auto.
        assert_eq!(
            classify_sql_for(DbDialect::Oracle, "SELECT \"Order Id\" FROM \"MixedCase\""),
            Classification::AutoReadOnly
        );
    }

    /// One plain SELECT only: no CTE anywhere, recursive or not, in any dialect.
    #[test]
    fn with_needs_approval_in_every_dialect() {
        for d in DbDialect::ALL {
            all_need_approval(
                d,
                &[
                    "WITH x AS (SELECT 1 FROM dual) SELECT * FROM x",
                    "WITH RECURSIVE r AS (SELECT 1 AS n FROM dual UNION ALL SELECT n + 1 FROM r) SELECT n FROM r",
                    "SELECT * FROM (WITH x AS (SELECT 1 FROM dual) SELECT * FROM x) y",
                ],
            );
        }
    }

    #[test]
    fn sql_into_outfile_needs_approval() {
        assert!(classify_sql("SELECT * FROM t INTO OUTFILE '/tmp/x'").is_needs_approval());
        assert!(classify_sql("SELECT a INTO DUMPFILE '/tmp/x' FROM t").is_needs_approval());
    }

    #[test]
    fn sql_length_limit() {
        for d in DbDialect::ALL {
            let ok = format!("SELECT a FROM {}", "t".repeat(MAX_SQL_BYTES - 14));
            assert_eq!(
                classify_sql_for(d, &ok),
                Classification::AutoReadOnly,
                "{d:?}"
            );
            let long = format!("SELECT a FROM {}", "t".repeat(MAX_SQL_BYTES));
            assert!(classify_sql_for(d, &long).is_needs_approval(), "{d:?}");
        }
    }
}
