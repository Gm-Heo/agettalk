//! Typed result cells (design §4 "DB 셀", request §7 "데이터 타입").
//!
//! Tags follow the design: `null`, `int`, `dec`, `str`, `bytes`, `dt`, `json`.
//! - NULL, empty string, `0` and `false` never collapse: NULL is [`Cell::Null`], `''` is
//!   `Str("")`, `0` is `Int("0")`. MySQL has no boolean type: `TRUE`/`BOOL` columns are
//!   `TINYINT(1)` and arrive as `Int("0")`/`Int("1")`; `BIT(n)` is shown as its unsigned value.
//! - Numbers are strings: integers in full (`BIGINT UNSIGNED` too), `DECIMAL` exactly as the
//!   server sent it, `FLOAT`/`DOUBLE` as the shortest round-trip decimal. Number text above
//!   [`MAX_NUMBER_TEXT`] characters (impossible for real MySQL types) is a `str` preview.
//! - Temporal values are not converted: `DATETIME`/`TIMESTAMP` are printed as the server
//!   returned them (TIMESTAMP in the session time zone, which we do not change), with the
//!   column's fractional digits. Zero dates stay `0000-00-00`.
//! - Binary data (`BLOB`, `BINARY`, `VARBINARY`, binary-collation strings, `GEOMETRY`,
//!   `VECTOR`) is reported as type and size only.
//! - Long strings and JSON keep a preview of [`super::ResultLimits::cell_preview_bytes`] with
//!   `trunc` and the full length.
//!
//! `Debug` of cells and rows never shows values (result values must not reach logs).

use mysql_async::Column;
use mysql_async::Value;
use mysql_async::consts::{ColumnFlags, ColumnType};

/// MySQL `binary` character set id.
const BINARY_CHARSET: u16 = 63;

#[derive(Clone, PartialEq, Eq)]
pub enum Cell {
    Null,
    Int(String),
    Dec(String),
    Str {
        v: String,
        len: usize,
        trunc: bool,
    },
    /// Binary value: size and column type only, never the bytes.
    Bytes {
        len: usize,
        kind: &'static str,
    },
    Dt(String),
    Json {
        v: String,
        len: usize,
        trunc: bool,
    },
}

impl std::fmt::Debug for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Cell::Null => f.write_str("null"),
            Cell::Bytes { len, kind } => write!(f, "bytes({kind}, {len})"),
            other => write!(f, "{}(<{} bytes>)", other.tag(), other.text_len()),
        }
    }
}

impl Cell {
    pub fn tag(&self) -> &'static str {
        match self {
            Cell::Null => "null",
            Cell::Int(_) => "int",
            Cell::Dec(_) => "dec",
            Cell::Str { .. } => "str",
            Cell::Bytes { .. } => "bytes",
            Cell::Dt(_) => "dt",
            Cell::Json { .. } => "json",
        }
    }

    fn text_len(&self) -> usize {
        match self {
            Cell::Null | Cell::Bytes { .. } => 0,
            Cell::Int(s) | Cell::Dec(s) | Cell::Dt(s) => s.len(),
            Cell::Str { v, .. } | Cell::Json { v, .. } => v.len(),
        }
    }

    /// Bytes this cell counts against the result size limit (text plus a fixed overhead for
    /// the tag and framing).
    pub(crate) fn budget(&self) -> usize {
        self.text_len() + 16
    }
}

/// Column description sent with `db.result.schema`. Names are metadata, not values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnMeta {
    pub name: String,
    pub type_name: &'static str,
    pub nullable: bool,
    pub unsigned: bool,
    pub binary: bool,
    pub decimals: u8,
}

/// What the value mapping needs to know about a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ColInfo {
    pub ty: ColumnType,
    pub binary: bool,
    pub decimals: u8,
}

impl ColInfo {
    pub(crate) fn of(c: &Column) -> Self {
        ColInfo {
            ty: c.column_type(),
            binary: c.character_set() == BINARY_CHARSET,
            decimals: c.decimals(),
        }
    }
}

impl ColumnMeta {
    pub(crate) fn of(c: &Column) -> Self {
        let flags = c.flags();
        let type_name = type_name(c.column_type(), c.character_set() == BINARY_CHARSET);
        ColumnMeta {
            name: c.name_str().into_owned(),
            type_name,
            nullable: !flags.contains(ColumnFlags::NOT_NULL_FLAG),
            unsigned: flags.contains(ColumnFlags::UNSIGNED_FLAG),
            binary: matches!(
                type_name,
                "blob" | "varbinary" | "binary" | "geometry" | "vector"
            ),
            decimals: c.decimals(),
        }
    }
}

pub(crate) fn type_name(ty: ColumnType, binary: bool) -> &'static str {
    use ColumnType::*;
    match ty {
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => "decimal",
        MYSQL_TYPE_TINY => "tinyint",
        MYSQL_TYPE_SHORT => "smallint",
        MYSQL_TYPE_INT24 => "mediumint",
        MYSQL_TYPE_LONG => "int",
        MYSQL_TYPE_LONGLONG => "bigint",
        MYSQL_TYPE_FLOAT => "float",
        MYSQL_TYPE_DOUBLE => "double",
        MYSQL_TYPE_NULL => "null",
        MYSQL_TYPE_TIMESTAMP | MYSQL_TYPE_TIMESTAMP2 => "timestamp",
        MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE => "date",
        MYSQL_TYPE_TIME | MYSQL_TYPE_TIME2 => "time",
        MYSQL_TYPE_DATETIME | MYSQL_TYPE_DATETIME2 => "datetime",
        MYSQL_TYPE_YEAR => "year",
        MYSQL_TYPE_BIT => "bit",
        MYSQL_TYPE_JSON => "json",
        MYSQL_TYPE_ENUM => "enum",
        MYSQL_TYPE_SET => "set",
        MYSQL_TYPE_GEOMETRY => "geometry",
        MYSQL_TYPE_VECTOR => "vector",
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB => {
            if binary {
                "blob"
            } else {
                "text"
            }
        }
        MYSQL_TYPE_VARCHAR | MYSQL_TYPE_VAR_STRING => {
            if binary {
                "varbinary"
            } else {
                "varchar"
            }
        }
        MYSQL_TYPE_STRING => {
            if binary {
                "binary"
            } else {
                "char"
            }
        }
        _ => "unknown",
    }
}

fn preview(s: &str, max: usize) -> (String, usize, bool) {
    if s.len() <= max {
        return (s.to_owned(), s.len(), false);
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (s[..cut].to_owned(), s.len(), true)
}

fn str_cell(s: &str, max: usize) -> Cell {
    let (v, len, trunc) = preview(s, max);
    Cell::Str { v, len, trunc }
}

/// Fractional seconds as the column declares them (`decimals` 1..=6). For expressions whose
/// precision is unknown (`decimals` > 6) the microseconds are kept when non-zero.
fn fraction(us: u32, decimals: u8) -> String {
    let digits = match decimals {
        1..=6 => usize::from(decimals),
        _ if us == 0 => 0,
        _ => 6,
    };
    if digits == 0 {
        return String::new();
    }
    let all = format!("{us:06}");
    format!(".{}", &all[..digits])
}

/// Longest number text kept as `int`/`dec`. A real `DECIMAL` has at most 65 digits (`-`, `.`
/// included: 67 characters) and a double prints in about 25; a longer "number" from the server
/// is kept as a `str` preview (cut at the cell preview size), never as unbounded text.
pub(crate) const MAX_NUMBER_TEXT: usize = 128;

fn is_int_text(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
}

fn is_num_text(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
}

fn bytes_kind(ty: ColumnType, binary: bool) -> &'static str {
    type_name(ty, binary)
}

/// Map one value of a column to a cell. Works for both protocols: the binary protocol sends
/// typed values, the text protocol sends every value as text bytes.
pub(crate) fn map_value(col: ColInfo, value: Option<Value>, preview_max: usize) -> Cell {
    use ColumnType::*;
    let Some(value) = value else {
        return Cell::Null;
    };
    match value {
        Value::NULL => Cell::Null,
        Value::Int(i) => Cell::Int(i.to_string()),
        Value::UInt(u) => Cell::Int(u.to_string()),
        Value::Float(f) => Cell::Dec(f.to_string()),
        Value::Double(d) => Cell::Dec(d.to_string()),
        Value::Date(y, mo, d, h, mi, s, us) => {
            if matches!(col.ty, MYSQL_TYPE_DATE | MYSQL_TYPE_NEWDATE) {
                Cell::Dt(format!("{y:04}-{mo:02}-{d:02}"))
            } else {
                Cell::Dt(format!(
                    "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}{}",
                    fraction(us, col.decimals)
                ))
            }
        }
        Value::Time(neg, days, h, mi, s, us) => {
            let hours = u64::from(days) * 24 + u64::from(h);
            let sign = if neg { "-" } else { "" };
            Cell::Dt(format!(
                "{sign}{hours:02}:{mi:02}:{s:02}{}",
                fraction(us, col.decimals)
            ))
        }
        Value::Bytes(b) => map_bytes(col, b, preview_max),
    }
}

fn map_bytes(col: ColInfo, b: Vec<u8>, preview_max: usize) -> Cell {
    use ColumnType::*;
    let len = b.len();
    let binary_kind = || Cell::Bytes {
        len,
        kind: bytes_kind(col.ty, col.binary),
    };
    match col.ty {
        MYSQL_TYPE_GEOMETRY | MYSQL_TYPE_VECTOR => return binary_kind(),
        MYSQL_TYPE_BIT => {
            return if len <= 8 {
                let v = b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
                Cell::Int(v.to_string())
            } else {
                binary_kind()
            };
        }
        _ => {}
    }
    let text = match String::from_utf8(b) {
        Ok(t) => t,
        Err(_) => return binary_kind(),
    };
    match col.ty {
        MYSQL_TYPE_TINY | MYSQL_TYPE_SHORT | MYSQL_TYPE_LONG | MYSQL_TYPE_LONGLONG
        | MYSQL_TYPE_INT24 | MYSQL_TYPE_YEAR
            if text.len() <= MAX_NUMBER_TEXT && is_int_text(&text) =>
        {
            Cell::Int(text)
        }
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL | MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE
            if text.len() <= MAX_NUMBER_TEXT && is_num_text(&text) =>
        {
            Cell::Dec(text)
        }
        MYSQL_TYPE_DATE
        | MYSQL_TYPE_NEWDATE
        | MYSQL_TYPE_DATETIME
        | MYSQL_TYPE_DATETIME2
        | MYSQL_TYPE_TIMESTAMP
        | MYSQL_TYPE_TIMESTAMP2
        | MYSQL_TYPE_TIME
        | MYSQL_TYPE_TIME2
            if text.len() <= 64 =>
        {
            Cell::Dt(text)
        }
        MYSQL_TYPE_JSON => {
            let (v, len, trunc) = preview(&text, preview_max);
            Cell::Json { v, len, trunc }
        }
        _ if col.binary => binary_kind(),
        _ => str_cell(&text, preview_max),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ColumnType::*;

    fn col(ty: ColumnType, binary: bool, decimals: u8) -> ColInfo {
        ColInfo {
            ty,
            binary,
            decimals,
        }
    }

    fn txt(s: &str) -> Option<Value> {
        Some(Value::Bytes(s.as_bytes().to_vec()))
    }

    #[test]
    fn null_empty_zero_stay_distinct_in_both_protocols() {
        let vc = col(MYSQL_TYPE_VAR_STRING, false, 0);
        let int = col(MYSQL_TYPE_TINY, false, 0);
        let null_bin = map_value(vc, Some(Value::NULL), 4096);
        let null_txt = map_value(vc, None, 4096);
        let empty = map_value(vc, txt(""), 4096);
        let zero_txt = map_value(int, txt("0"), 4096);
        let zero_bin = map_value(int, Some(Value::Int(0)), 4096);
        let zero_str = map_value(vc, txt("0"), 4096);
        assert_eq!(null_bin, Cell::Null);
        assert_eq!(null_txt, Cell::Null);
        assert_eq!(
            empty,
            Cell::Str {
                v: String::new(),
                len: 0,
                trunc: false
            }
        );
        assert_eq!(zero_txt, Cell::Int("0".into()));
        assert_eq!(zero_bin, Cell::Int("0".into()));
        assert_eq!(zero_str.tag(), "str", "'0' in a varchar is a string");
        assert_ne!(empty, Cell::Null);
        assert_ne!(zero_txt, Cell::Null);
        // BOOL/TRUE is TINYINT(1); BIT(1) b'0' is its value 0, not NULL or "".
        assert_eq!(
            map_value(
                col(MYSQL_TYPE_BIT, true, 0),
                Some(Value::Bytes(vec![0])),
                4096
            ),
            Cell::Int("0".into())
        );
    }

    #[test]
    fn numbers_keep_precision() {
        let dec = col(MYSQL_TYPE_NEWDECIMAL, false, 30);
        assert_eq!(
            map_value(
                dec,
                txt("12345678901234567890.123456789012345678901234567890"),
                64
            ),
            Cell::Dec("12345678901234567890.123456789012345678901234567890".into())
        );
        assert_eq!(
            map_value(dec, txt("-0.000"), 64),
            Cell::Dec("-0.000".into()),
            "trailing zeros kept"
        );
        // A "decimal" or integer text far beyond MySQL's 65 digits is a cut preview only.
        let huge = "9".repeat(1_000_000);
        for c in [dec, col(MYSQL_TYPE_LONGLONG, false, 0)] {
            assert_eq!(
                map_value(c, txt(&huge), 64),
                Cell::Str {
                    v: "9".repeat(64),
                    len: 1_000_000,
                    trunc: true
                }
            );
        }
        let max = "1".repeat(MAX_NUMBER_TEXT);
        assert_eq!(map_value(dec, txt(&max), 64), Cell::Dec(max.clone()));
        assert_eq!(
            map_value(
                col(MYSQL_TYPE_LONGLONG, false, 0),
                Some(Value::UInt(u64::MAX)),
                64
            ),
            Cell::Int("18446744073709551615".into())
        );
        assert_eq!(
            map_value(
                col(MYSQL_TYPE_LONGLONG, false, 0),
                Some(Value::Int(i64::MIN)),
                64
            ),
            Cell::Int("-9223372036854775808".into())
        );
        assert_eq!(
            map_value(
                col(MYSQL_TYPE_DOUBLE, false, 31),
                Some(Value::Double(0.1)),
                64
            ),
            Cell::Dec("0.1".into())
        );
        assert_eq!(
            map_value(
                col(MYSQL_TYPE_FLOAT, false, 31),
                Some(Value::Float(0.1)),
                64
            ),
            Cell::Dec("0.1".into()),
            "f32 printed as itself, not widened to 0.100000001"
        );
    }

    #[test]
    fn temporal_values_are_not_converted() {
        let dt = col(MYSQL_TYPE_DATETIME, false, 3);
        assert_eq!(
            map_value(dt, Some(Value::Date(2026, 12, 2, 23, 59, 58, 120_000)), 64),
            Cell::Dt("2026-12-02 23:59:58.120".into())
        );
        let ts0 = col(MYSQL_TYPE_TIMESTAMP, false, 0);
        assert_eq!(
            map_value(ts0, Some(Value::Date(2026, 1, 2, 3, 4, 5, 0)), 64),
            Cell::Dt("2026-01-02 03:04:05".into())
        );
        let d = col(MYSQL_TYPE_DATE, false, 0);
        assert_eq!(
            map_value(d, Some(Value::Date(0, 0, 0, 0, 0, 0, 0)), 64),
            Cell::Dt("0000-00-00".into())
        );
        let t = col(MYSQL_TYPE_TIME, false, 6);
        assert_eq!(
            map_value(t, Some(Value::Time(true, 1, 2, 3, 4, 5)), 64),
            Cell::Dt("-26:03:04.000005".into())
        );
        assert_eq!(
            map_value(dt, txt("2026-12-02 23:59:58.120"), 64),
            Cell::Dt("2026-12-02 23:59:58.120".into()),
            "text protocol: verbatim"
        );
    }

    #[test]
    fn blobs_are_size_only_and_long_strings_preview() {
        let blob = col(MYSQL_TYPE_BLOB, true, 0);
        let c = map_value(blob, Some(Value::Bytes(vec![0xff; 5000])), 4096);
        assert_eq!(
            c,
            Cell::Bytes {
                len: 5000,
                kind: "blob"
            }
        );
        // A binary-collation string that happens to be valid UTF-8 is still bytes.
        let vb = col(MYSQL_TYPE_VAR_STRING, true, 0);
        assert_eq!(map_value(vb, txt("secret"), 4096).tag(), "bytes");
        // TEXT comes as BLOB type with a text charset.
        let text = col(MYSQL_TYPE_BLOB, false, 0);
        let long = "가".repeat(2000); // 6000 bytes
        let Cell::Str { v, len, trunc } = map_value(text, txt(&long), 4096) else {
            panic!("str")
        };
        assert!(trunc && len == 6000 && v.len() <= 4096 && v.len() > 4090);
        let j = col(MYSQL_TYPE_JSON, true, 0);
        assert_eq!(map_value(j, txt("{\"a\":null}"), 4096).tag(), "json");
        // Debug never shows values.
        let dbg = format!("{:?}", map_value(text, txt("top secret value"), 4096));
        assert!(!dbg.contains("secret"), "{dbg}");
    }
}
