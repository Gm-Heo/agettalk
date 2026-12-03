//! Plain (non-`@c`) query parser: a fixed, rule-based grammar (design §3.5, request §3).
//!
//! No LLM, no free-form interpretation and **no fallback to shell or SQL**: input that does not
//! match one of the phrases below is [`QueryParse::Unsupported`]. The parsed actions carry only
//! validated values (a path, a table name, a count) that the adapters use as SFTP paths or bound
//! SQL parameters. Nothing here is ever concatenated into a shell string.
//!
//! Grammar (tokens separated by whitespace, the fixed words are exact):
//!
//! | Room | Phrase | Action |
//! |---|---|---|
//! | SSH | `<path> 파일목록 보여줘` | [`SshQuery::ListDir`] |
//! | SSH | `<path>로 이동` / `<path>으로 이동` / `<path> 로 이동` | [`SshQuery::ChangeDir`] |
//! | SSH | `상위 폴더` | [`SshQuery::Parent`] |
//! | SSH | `현재 위치` | [`SshQuery::Pwd`] |
//! | SSH | `<file> 마지막 <N>줄 보여줘` (1..=1000) | [`SshQuery::TailLog`] |
//! | SSH | `<file> 실시간 로그 보여줘` | [`SshQuery::FollowLog`] |
//! | SSH | `로그 중지` | [`SshQuery::StopLog`] |
//! | DB | `테이블 목록 보여줘` | [`DbQuery::ListTables`] |
//! | DB | `<table> 구조 보여줘` | [`DbQuery::DescribeTable`] |
//! | DB | `<table> 처음 <N>개 보여줘` (1..=200) | [`DbQuery::FirstRows`] |
//!
//! `<path>`, `<file>` and `<table>` are one whitespace-free token. DB actions become fixed
//! metadata statements of the profile's dialect ([`db_statement_for`]): bound values, and a
//! table name only after it matched metadata ([`known_table`]) and was quoted per dialect.

use crate::error::RoomError;
use crate::profile::DbDialect;

pub const UNSUPPORTED_MESSAGE: &str = "이 표현은 지원하지 않습니다";
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_TAIL_LINES: u32 = 1000;
pub const MAX_FIRST_ROWS: u32 = 200;
pub const MAX_TABLE_NAME_CHARS: usize = 64;

pub const SSH_SUGGESTIONS: &[&str] = &[
    "<경로> 파일목록 보여줘",
    "<경로>로 이동",
    "상위 폴더",
    "현재 위치",
    "<파일> 마지막 <N>줄 보여줘",
    "<파일> 실시간 로그 보여줘",
    "로그 중지",
];

pub const DB_SUGGESTIONS: &[&str] = &[
    "테이블 목록 보여줘",
    "<테이블> 구조 보여줘",
    "<테이블> 처음 <N>개 보여줘",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshQuery {
    ListDir {
        path: String,
    },
    ChangeDir {
        path: String,
    },
    Parent,
    Pwd,
    /// `file` is the raw validated token; resolve it with [`registered_log`].
    TailLog {
        file: String,
        lines: u32,
    },
    FollowLog {
        file: String,
    },
    StopLog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbQuery {
    ListTables,
    /// `table` is the raw token; resolve it with [`known_table`] before building SQL.
    DescribeTable {
        table: String,
    },
    FirstRows {
        table: String,
        rows: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported {
    pub message: &'static str,
    pub suggestions: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryParse<T> {
    Parsed(T),
    Unsupported(Unsupported),
}

fn unsupported<T>(suggestions: &'static [&'static str]) -> QueryParse<T> {
    QueryParse::Unsupported(Unsupported {
        message: UNSUPPORTED_MESSAGE,
        suggestions,
    })
}

/// Characters never accepted in a plain-query value: control characters and invisible
/// formatting characters (bidi marks and overrides, zero-width, deprecated format controls)
/// that make a path look like another.
fn bad_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}')
}

/// A path token: non-empty, at most 1024 bytes, no control/invisible characters, no `~`
/// (SFTP does not expand it).
pub fn check_path(p: &str) -> Result<(), RoomError> {
    if p.is_empty() || p.len() > MAX_PATH_BYTES || p.chars().any(bad_char) || p.starts_with('~') {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

fn parse_count(s: &str, max: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = s.parse().ok()?;
    (1..=max).contains(&n).then_some(n)
}

fn tokens(text: &str) -> Option<Vec<&str>> {
    if text.chars().any(|c| bad_char(c) && !c.is_whitespace()) {
        return None;
    }
    Some(text.split_whitespace().collect())
}

/// Parse a plain query in an SSH room.
pub fn parse_ssh(text: &str) -> QueryParse<SshQuery> {
    let Some(t) = tokens(text) else {
        return unsupported(SSH_SUGGESTIONS);
    };
    let path = |p: &str| check_path(p).ok().map(|()| p.to_owned());
    let parsed = match t.as_slice() {
        ["상위", "폴더"] => Some(SshQuery::Parent),
        ["현재", "위치"] => Some(SshQuery::Pwd),
        ["로그", "중지"] => Some(SshQuery::StopLog),
        [p, "파일목록", "보여줘"] => path(p).map(|path| SshQuery::ListDir { path }),
        [p, "로", "이동"] | [p, "으로", "이동"] => {
            path(p).map(|path| SshQuery::ChangeDir { path })
        }
        [p, "이동"] => p
            .strip_suffix("으로")
            .or_else(|| p.strip_suffix("로"))
            .and_then(path)
            .map(|path| SshQuery::ChangeDir { path }),
        [f, "마지막", n, "보여줘"] => n
            .strip_suffix("줄")
            .and_then(|n| parse_count(n, MAX_TAIL_LINES))
            .and_then(|lines| path(f).map(|file| SshQuery::TailLog { file, lines })),
        [f, "실시간", "로그", "보여줘"] => path(f).map(|file| SshQuery::FollowLog { file }),
        _ => None,
    };
    match parsed {
        Some(q) => QueryParse::Parsed(q),
        None => unsupported(SSH_SUGGESTIONS),
    }
}

/// Parse a plain query in a DB room.
pub fn parse_db(text: &str) -> QueryParse<DbQuery> {
    let Some(t) = tokens(text) else {
        return unsupported(DB_SUGGESTIONS);
    };
    let table = |s: &str| {
        (!s.is_empty() && s.chars().count() <= MAX_TABLE_NAME_CHARS && !s.chars().any(bad_char))
            .then(|| s.to_owned())
    };
    let parsed = match t.as_slice() {
        ["테이블", "목록", "보여줘"] => Some(DbQuery::ListTables),
        [name, "구조", "보여줘"] => table(name).map(|table| DbQuery::DescribeTable { table }),
        [name, "처음", n, "보여줘"] => n
            .strip_suffix("개")
            .and_then(|n| parse_count(n, MAX_FIRST_ROWS))
            .and_then(|rows| table(name).map(|table| DbQuery::FirstRows { table, rows })),
        _ => None,
    };
    match parsed {
        Some(q) => QueryParse::Parsed(q),
        None => unsupported(DB_SUGGESTIONS),
    }
}

/// Resolve `input` against the managed cwd (an absolute path) lexically: `.` and empty
/// segments are dropped, `..` pops (never above `/`). The result is absolute and normalised.
/// This is for SFTP only; it is never put into a shell string.
pub fn normalize_path(cwd: &str, input: &str) -> Result<String, RoomError> {
    check_path(input)?;
    if !cwd.starts_with('/') {
        return Err(RoomError::Invalid);
    }
    check_path(cwd)?;
    let mut parts: Vec<&str> = Vec::new();
    let joined: [&str; 2] = if input.starts_with('/') {
        ["", input]
    } else {
        [cwd, input]
    };
    for seg in joined.iter().flat_map(|s| s.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let out = format!("/{}", parts.join("/"));
    check_path(&out)?;
    Ok(out)
}

/// The log file must be one of the room's registered absolute log paths
/// ([`crate::profile::ConnectionProfile::registered_logs`], set on the PC), compared after
/// normalisation. Anything else is refused (`perm.denied`), never read.
pub fn registered_log<'a>(
    cwd: &str,
    file: &str,
    registered: &'a [String],
) -> Result<&'a str, RoomError> {
    let wanted = normalize_path(cwd, file)?;
    registered
        .iter()
        .find(|r| r.as_str() == wanted)
        .map(String::as_str)
        .ok_or(RoomError::PermDenied)
}

/// The name the server would look up for the plain-query token `name`. A token wrapped in
/// double quotes is taken literally (PostgreSQL `""` stands for `"`; Oracle names cannot hold
/// `"`). An unquoted token is case-folded the way the server folds an unquoted identifier:
/// PostgreSQL to lower case, Oracle to upper case. MySQL/MariaDB names are compared exactly
/// (their case rules depend on `lower_case_table_names`, so no guessing). `None` = malformed.
fn lookup_name(dialect: DbDialect, name: &str) -> Option<String> {
    if dialect.is_mysql_family() {
        return Some(name.to_owned());
    }
    if let Some(inner) = name
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .filter(|s| !s.is_empty())
    {
        return match dialect {
            DbDialect::Postgres => {
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '"' && chars.next() != Some('"') {
                        return None;
                    }
                    out.push(c);
                }
                Some(out)
            }
            _ => (!inner.contains('"')).then(|| inner.to_owned()),
        };
    }
    if name.contains('"') {
        return None;
    }
    Some(match dialect {
        DbDialect::Oracle => name.to_ascii_uppercase(),
        _ => name.to_ascii_lowercase(),
    })
}

/// The table must be exactly (case-sensitively) one of the names read from the dialect's
/// metadata (`tables`, from [`DbQuery::ListTables`]), after the dialect's identifier folding
/// (see `lookup_name`): PostgreSQL `orders` and `ORDERS` mean `orders`, `"Orders"` means
/// `Orders`; Oracle `orders` means `ORDERS`; MySQL/MariaDB compare the token as typed.
pub fn known_table<'a>(
    dialect: DbDialect,
    name: &str,
    tables: &'a [String],
) -> Result<&'a str, RoomError> {
    let wanted = lookup_name(dialect, name).ok_or(RoomError::NotFound)?;
    tables
        .iter()
        .find(|t| **t == wanted)
        .map(String::as_str)
        .ok_or(RoomError::NotFound)
}

/// A bound SQL parameter value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    Str(String),
    U64(u64),
}

/// A fixed statement plus bound parameters for a DB adapter. Placeholders follow the dialect:
/// `?` (MySQL/MariaDB), `$1, $2` (PostgreSQL), `:1, :2` (Oracle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbStatement {
    pub sql: String,
    pub params: Vec<SqlParam>,
}

/// Quote a metadata name as an identifier of `dialect`: MySQL/MariaDB backticks (doubled
/// inside), PostgreSQL double quotes (doubled inside), Oracle double quotes (the name is used
/// exactly, so the case stored in the dictionary is kept; Oracle names cannot contain `"`).
/// Only call this with a name returned by [`known_table`]. Empty names and NUL are refused.
fn quote_ident(dialect: DbDialect, name: &str) -> Result<String, RoomError> {
    if name.is_empty() || name.contains('\0') {
        return Err(RoomError::Invalid);
    }
    Ok(match dialect {
        DbDialect::MySql | DbDialect::MariaDb => format!("`{}`", name.replace('`', "``")),
        DbDialect::Postgres => format!("\"{}\"", name.replace('"', "\"\"")),
        DbDialect::Oracle => {
            if name.contains('"') {
                return Err(RoomError::Invalid);
            }
            format!("\"{name}\"")
        }
    })
}

/// Fixed metadata statements per dialect. Only `FirstRows` splices anything into the text, and
/// only a [`known_table`] name through `quote_ident`.
const MYSQL_LIST_TABLES: &str = "SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES \
     WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME";
const MYSQL_DESCRIBE: &str = "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, EXTRA \
     FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? \
     ORDER BY ORDINAL_POSITION";
const PG_LIST_TABLES: &str = "SELECT table_name, table_type FROM information_schema.tables \
     WHERE table_catalog = $1 AND table_schema = current_schema() ORDER BY table_name";
const PG_DESCRIBE: &str = "SELECT column_name, data_type, is_nullable, column_default \
     FROM information_schema.columns WHERE table_catalog = $1 \
     AND table_schema = current_schema() AND table_name = $2 ORDER BY ordinal_position";
const ORACLE_LIST_TABLES: &str = "SELECT TABLE_NAME, 'TABLE' FROM ALL_TABLES \
     WHERE OWNER = SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AND DROPPED = 'NO' \
     UNION ALL SELECT VIEW_NAME, 'VIEW' FROM ALL_VIEWS \
     WHERE OWNER = SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') ORDER BY 1";
const ORACLE_DESCRIBE: &str = "SELECT COLUMN_NAME, DATA_TYPE, DATA_LENGTH, DATA_PRECISION, DATA_SCALE, NULLABLE \
     FROM ALL_TAB_COLUMNS WHERE OWNER = SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') \
     AND TABLE_NAME = :1 ORDER BY COLUMN_ID";

/// [`db_statement_for`] with MySQL rules, for callers that predate dialects (the MySQL and
/// MariaDB statements are identical).
pub fn db_statement(
    q: &DbQuery,
    database: &str,
    tables: &[String],
) -> Result<DbStatement, RoomError> {
    db_statement_for(DbDialect::MySql, q, database, tables)
}

/// Build the fixed statement for a DB plain query in `dialect`. `tables` is the metadata
/// table list (from [`DbQuery::ListTables`]); table names not in it are refused before any SQL
/// is built. Values are always bound; the user's text never becomes SQL.
///
/// | Query | MySQL/MariaDB | PostgreSQL | Oracle |
/// |---|---|---|---|
/// | tables | `information_schema.TABLES`, schema `?` = database | `information_schema.tables`, catalog `$1` = database, `current_schema()` | `ALL_TABLES` + `ALL_VIEWS` of `CURRENT_SCHEMA` (no parameter) |
/// | structure | `information_schema.COLUMNS` (`?`, `?`) | `information_schema.columns` (`$1`, `$2`) | `ALL_TAB_COLUMNS` (`:1` = table) |
/// | first N | ``SELECT * FROM `t` LIMIT ?`` | `SELECT * FROM "t" LIMIT $1` | `SELECT * FROM "T" FETCH FIRST :1 ROWS ONLY` |
pub fn db_statement_for(
    dialect: DbDialect,
    q: &DbQuery,
    database: &str,
    tables: &[String],
) -> Result<DbStatement, RoomError> {
    let db = || SqlParam::Str(database.to_owned());
    let fixed = |sql: &str, params: Vec<SqlParam>| DbStatement {
        sql: sql.to_owned(),
        params,
    };
    Ok(match q {
        DbQuery::ListTables => match dialect {
            DbDialect::MySql | DbDialect::MariaDb => fixed(MYSQL_LIST_TABLES, vec![db()]),
            DbDialect::Postgres => fixed(PG_LIST_TABLES, vec![db()]),
            DbDialect::Oracle => fixed(ORACLE_LIST_TABLES, Vec::new()),
        },
        DbQuery::DescribeTable { table } => {
            let t = SqlParam::Str(known_table(dialect, table, tables)?.to_owned());
            match dialect {
                DbDialect::MySql | DbDialect::MariaDb => fixed(MYSQL_DESCRIBE, vec![db(), t]),
                DbDialect::Postgres => fixed(PG_DESCRIBE, vec![db(), t]),
                DbDialect::Oracle => fixed(ORACLE_DESCRIBE, vec![t]),
            }
        }
        DbQuery::FirstRows { table, rows } => {
            let t = quote_ident(dialect, known_table(dialect, table, tables)?)?;
            let sql = match dialect {
                DbDialect::MySql | DbDialect::MariaDb => format!("SELECT * FROM {t} LIMIT ?"),
                DbDialect::Postgres => format!("SELECT * FROM {t} LIMIT $1"),
                DbDialect::Oracle => format!("SELECT * FROM {t} FETCH FIRST :1 ROWS ONLY"),
            };
            DbStatement {
                sql,
                params: vec![SqlParam::U64(u64::from(*rows))],
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh(text: &str) -> Option<SshQuery> {
        match parse_ssh(text) {
            QueryParse::Parsed(q) => Some(q),
            QueryParse::Unsupported(u) => {
                assert_eq!(u.message, UNSUPPORTED_MESSAGE);
                assert_eq!(u.suggestions, SSH_SUGGESTIONS);
                None
            }
        }
    }

    fn db(text: &str) -> Option<DbQuery> {
        match parse_db(text) {
            QueryParse::Parsed(q) => Some(q),
            QueryParse::Unsupported(u) => {
                assert_eq!(u.message, UNSUPPORTED_MESSAGE);
                assert_eq!(u.suggestions, DB_SUGGESTIONS);
                None
            }
        }
    }

    fn s(x: &str) -> String {
        x.to_owned()
    }

    #[test]
    fn ssh_grammar_table() {
        use SshQuery::*;
        let table: &[(&str, Option<SshQuery>)] = &[
            (
                "/home/test 파일목록 보여줘",
                Some(ListDir {
                    path: s("/home/test"),
                }),
            ),
            (
                "  logs   파일목록 보여줘\n",
                Some(ListDir { path: s("logs") }),
            ),
            (
                "/var/log로 이동",
                Some(ChangeDir {
                    path: s("/var/log"),
                }),
            ),
            (
                "/var/log 로 이동",
                Some(ChangeDir {
                    path: s("/var/log"),
                }),
            ),
            ("app으로 이동", Some(ChangeDir { path: s("app") })),
            ("상위 폴더", Some(Parent)),
            ("현재 위치", Some(Pwd)),
            (
                "app.log 마지막 100줄 보여줘",
                Some(TailLog {
                    file: s("app.log"),
                    lines: 100,
                }),
            ),
            (
                "app.log 마지막 1000줄 보여줘",
                Some(TailLog {
                    file: s("app.log"),
                    lines: 1000,
                }),
            ),
            (
                "app.log 실시간 로그 보여줘",
                Some(FollowLog { file: s("app.log") }),
            ),
            ("로그 중지", Some(StopLog)),
            // a literal path with shell characters is still just an SFTP path
            (
                "/tmp;rm 파일목록 보여줘",
                Some(ListDir { path: s("/tmp;rm") }),
            ),
            // ---- unsupported: never shell ----
            ("ls -al", None),
            ("ls", None),
            ("rm -rf /", None),
            ("cat /etc/passwd", None),
            ("SELECT 1", None),
            ("tail -f app.log", None),
            ("/tmp; rm -rf / 파일목록 보여줘", None),
            ("파일목록 보여줘", None),
            ("/home test 파일목록 보여줘", None),
            ("/home/test 파일 목록 보여줘", None),
            ("app.log 마지막 0줄 보여줘", None),
            ("app.log 마지막 1001줄 보여줘", None),
            ("app.log 마지막 -5줄 보여줘", None),
            ("app.log 마지막 100 줄 보여줘", None),
            ("app.log 마지막 １００줄 보여줘", None),
            ("~/.ssh 파일목록 보여줘", None),
            ("/tmp\u{202e}gol 파일목록 보여줘", None),
            ("/tmp\u{061c}x 파일목록 보여줘", None),
            ("/tmp\u{206a}x 파일목록 보여줘", None),
            ("/tmp\u{206f}x 파일목록 보여줘", None),
            ("/tmp\u{0}x 파일목록 보여줘", None),
            ("로이동", None),
            ("이동", None),
            ("@c ls", None),
            ("상위 폴더 rm", None),
            ("", None),
        ];
        for (text, want) in table {
            assert_eq!(&ssh(text), want, "{text:?}");
        }
        let long = format!("{} 파일목록 보여줘", "a".repeat(MAX_PATH_BYTES + 1));
        assert_eq!(ssh(&long), None);
    }

    #[test]
    fn db_grammar_table() {
        use DbQuery::*;
        let table: &[(&str, Option<DbQuery>)] = &[
            ("테이블 목록 보여줘", Some(ListTables)),
            (
                "orders 구조 보여줘",
                Some(DescribeTable { table: s("orders") }),
            ),
            (
                "orders 처음 20개 보여줘",
                Some(FirstRows {
                    table: s("orders"),
                    rows: 20,
                }),
            ),
            ("orders 처음 201개 보여줘", None),
            ("orders 처음 0개 보여줘", None),
            ("SELECT * FROM orders", None),
            ("DROP TABLE orders", None),
            ("show tables", None),
            ("orders; DROP TABLE x 구조 보여줘", None),
            ("테이블 목록", None),
            ("", None),
        ];
        for (text, want) in table {
            assert_eq!(&db(text), want, "{text:?}");
        }
    }

    #[test]
    fn db_identifiers_checked_against_metadata_and_values_bound() {
        let tables = vec![s("orders"), s("we`ird")];
        let q = DbQuery::DescribeTable { table: s("orders") };
        let st = db_statement(&q, "shop", &tables).unwrap();
        assert!(!st.sql.contains("orders") && !st.sql.contains("shop"));
        assert_eq!(
            st.params,
            vec![SqlParam::Str(s("shop")), SqlParam::Str(s("orders"))]
        );

        let q = DbQuery::DescribeTable {
            table: s("orders`; DROP TABLE x; --"),
        };
        assert_eq!(db_statement(&q, "shop", &tables), Err(RoomError::NotFound));
        let q = DbQuery::FirstRows {
            table: s("Orders"),
            rows: 5,
        };
        assert_eq!(db_statement(&q, "shop", &tables), Err(RoomError::NotFound));

        let q = DbQuery::FirstRows {
            table: s("we`ird"),
            rows: 5,
        };
        let st = db_statement(&q, "shop", &tables).unwrap();
        assert_eq!(st.sql, "SELECT * FROM `we``ird` LIMIT ?");
        assert_eq!(st.params, vec![SqlParam::U64(5)]);

        let st = db_statement(&DbQuery::ListTables, "shop", &[]).unwrap();
        assert_eq!(st.params, vec![SqlParam::Str(s("shop"))]);
    }

    fn first_rows(table: &str) -> DbQuery {
        DbQuery::FirstRows {
            table: s(table),
            rows: 7,
        }
    }

    #[test]
    fn identifier_quoting_per_dialect() {
        let tables = vec![s("orders"), s("Mixed\"Case"), s("we`ird"), s("ORDERS")];
        let cases: &[(DbDialect, &str, &str)] = &[
            (DbDialect::MySql, "orders", "SELECT * FROM `orders` LIMIT ?"),
            (
                DbDialect::MariaDb,
                "we`ird",
                "SELECT * FROM `we``ird` LIMIT ?",
            ),
            (
                DbDialect::MySql,
                "Mixed\"Case",
                "SELECT * FROM `Mixed\"Case` LIMIT ?",
            ),
            (
                DbDialect::Postgres,
                "orders",
                "SELECT * FROM \"orders\" LIMIT $1",
            ),
            (
                DbDialect::Postgres,
                "ORDERS",
                "SELECT * FROM \"orders\" LIMIT $1",
            ),
            (
                DbDialect::Postgres,
                "\"ORDERS\"",
                "SELECT * FROM \"ORDERS\" LIMIT $1",
            ),
            (
                DbDialect::Postgres,
                "\"Mixed\"\"Case\"",
                "SELECT * FROM \"Mixed\"\"Case\" LIMIT $1",
            ),
            (
                DbDialect::Postgres,
                "we`ird",
                "SELECT * FROM \"we`ird\" LIMIT $1",
            ),
            (
                DbDialect::Oracle,
                "orders",
                "SELECT * FROM \"ORDERS\" FETCH FIRST :1 ROWS ONLY",
            ),
            (
                DbDialect::Oracle,
                "\"orders\"",
                "SELECT * FROM \"orders\" FETCH FIRST :1 ROWS ONLY",
            ),
        ];
        for (d, input, want) in cases {
            let st = db_statement_for(*d, &first_rows(input), "shop", &tables).unwrap();
            assert_eq!(st.sql, *want, "{d:?} {input:?}");
            assert_eq!(st.params, vec![SqlParam::U64(7)]);
        }
        // Oracle names cannot hold `"`: never quoted, even if metadata claimed one.
        assert_eq!(
            db_statement_for(
                DbDialect::Oracle,
                &first_rows("\"Mixed\"Case\""),
                "x",
                &tables
            ),
            Err(RoomError::NotFound)
        );
        assert_eq!(
            quote_ident(DbDialect::Oracle, "a\"b"),
            Err(RoomError::Invalid)
        );
        for d in DbDialect::ALL {
            assert_eq!(quote_ident(d, ""), Err(RoomError::Invalid));
            assert_eq!(quote_ident(d, "a\0b"), Err(RoomError::Invalid));
        }
    }

    #[test]
    fn known_table_case_rules_per_dialect() {
        let pg = vec![s("orders"), s("Orders")];
        assert_eq!(
            known_table(DbDialect::Postgres, "orders", &pg),
            Ok("orders")
        );
        assert_eq!(
            known_table(DbDialect::Postgres, "ORDERS", &pg),
            Ok("orders")
        );
        assert_eq!(
            known_table(DbDialect::Postgres, "\"Orders\"", &pg),
            Ok("Orders")
        );
        assert_eq!(
            known_table(DbDialect::Postgres, "\"ORDERS\"", &pg),
            Err(RoomError::NotFound)
        );
        let ora = vec![s("ORDERS"), s("orders")];
        assert_eq!(known_table(DbDialect::Oracle, "orders", &ora), Ok("ORDERS"));
        assert_eq!(
            known_table(DbDialect::Oracle, "\"orders\"", &ora),
            Ok("orders")
        );
        for d in DbDialect::ALL {
            for bad in ["\"\"", "\"a", "a\"", "\"a\"b\"", "x\"; DROP TABLE t; --"] {
                assert_eq!(
                    known_table(d, bad, &pg),
                    Err(RoomError::NotFound),
                    "{d:?} {bad}"
                );
            }
        }
        // MySQL/MariaDB: exact as typed.
        assert_eq!(known_table(DbDialect::MySql, "Orders", &pg), Ok("Orders"));
        assert_eq!(
            known_table(DbDialect::MariaDb, "ORDERS", &pg),
            Err(RoomError::NotFound)
        );
    }

    /// Plain queries only ever produce the fixed statements: the database name and table
    /// names are bound values, the only spliced text is a metadata name in dialect quoting,
    /// and anything not in metadata never produces SQL.
    #[test]
    fn plain_query_never_runs_raw_sql() {
        let db_name = "shop'; DROP DATABASE x; --";
        let hostile = [
            "orders; DROP TABLE x",
            "orders` UNION SELECT 1 --",
            "\"orders\"; DELETE FROM t",
            "SELECT * FROM orders",
            "orders$$; DROP TABLE x; $$",
            "q'[x]'",
            "orders@link",
        ];
        let tables = vec![s("orders"), s("ORDERS")];
        for d in DbDialect::ALL {
            for text in hostile {
                for q in [DbQuery::DescribeTable { table: s(text) }, first_rows(text)] {
                    assert_eq!(
                        db_statement_for(d, &q, db_name, &tables),
                        Err(RoomError::NotFound),
                        "{d:?} {text:?}"
                    );
                }
            }
            let list = db_statement_for(d, &DbQuery::ListTables, db_name, &tables).unwrap();
            let desc = db_statement_for(
                d,
                &DbQuery::DescribeTable { table: s("orders") },
                db_name,
                &tables,
            )
            .unwrap();
            let rows = db_statement_for(d, &first_rows("orders"), db_name, &tables).unwrap();
            let (want_list, want_desc) = match d {
                DbDialect::MySql | DbDialect::MariaDb => (MYSQL_LIST_TABLES, MYSQL_DESCRIBE),
                DbDialect::Postgres => (PG_LIST_TABLES, PG_DESCRIBE),
                DbDialect::Oracle => (ORACLE_LIST_TABLES, ORACLE_DESCRIBE),
            };
            assert_eq!(list.sql, want_list);
            assert_eq!(desc.sql, want_desc);
            for st in [&list, &desc, &rows] {
                assert!(!st.sql.contains(db_name) && !st.sql.contains("--"), "{d:?}");
            }
            let name = if d == DbDialect::Oracle {
                "ORDERS"
            } else {
                "orders"
            };
            assert!(desc.params.contains(&SqlParam::Str(s(name))));
            if d == DbDialect::Oracle {
                assert!(list.params.is_empty());
            } else {
                assert_eq!(list.params, vec![SqlParam::Str(s(db_name))]);
            }
            // Values are bound with the dialect's placeholder.
            let ph = match d {
                DbDialect::MySql | DbDialect::MariaDb => "?",
                DbDialect::Postgres => "$1",
                DbDialect::Oracle => ":1",
            };
            for st in [&desc, &rows] {
                assert!(st.sql.contains(ph), "{d:?} {}", st.sql);
            }
        }
    }

    #[test]
    fn paths_normalise_and_logs_must_be_registered() {
        assert_eq!(
            normalize_path("/home/test", "logs/../app.log").unwrap(),
            "/home/test/app.log"
        );
        assert_eq!(
            normalize_path("/home/test", "/var//log/./x").unwrap(),
            "/var/log/x"
        );
        assert_eq!(normalize_path("/", "../../..").unwrap(), "/");
        assert_eq!(normalize_path("relative", "x"), Err(RoomError::Invalid));
        assert_eq!(normalize_path("/a", "x\u{1}"), Err(RoomError::Invalid));

        let reg = vec![s("/var/log/app.log")];
        assert_eq!(
            registered_log("/var/log", "app.log", &reg),
            Ok("/var/log/app.log")
        );
        assert_eq!(
            registered_log("/tmp", "../var/log/app.log", &reg),
            Ok("/var/log/app.log")
        );
        assert_eq!(
            registered_log("/var/log", "other.log", &reg),
            Err(RoomError::PermDenied)
        );
        assert_eq!(
            registered_log("/var/log", "/etc/shadow", &reg),
            Err(RoomError::PermDenied)
        );
    }
}
