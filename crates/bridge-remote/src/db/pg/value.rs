//! Typed PostgreSQL result cells (design §4 "DB 셀", request §7 "데이터 타입").
//!
//! tokio-postgres asks the server for **binary** results; every value is decoded here by type
//! OID, never through a lossy Rust type:
//! - NULL, `''`, `0` and `false` never collapse: [`PgCell::Null`], `Str("")`, `Int("0")` and
//!   [`PgCell::Bool`]`(false)` (PostgreSQL has a real boolean, unlike MySQL).
//! - Numbers are strings: integers in full, `numeric` decoded digit by digit with its display
//!   scale (trailing zeros kept, `NaN`/`Infinity` as PostgreSQL prints them), `float4`/`float8`
//!   as the shortest round-trip decimal.
//! - Time values are not shifted: `timestamp`/`date`/`time` as stored; `timestamptz` is an
//!   absolute instant and is printed in UTC **with its offset** (`+00`); `timetz` keeps its own
//!   offset; `interval` in ISO 8601 (`P1Y2M3DT4H5M6.5S`). `infinity` and BC dates as PostgreSQL
//!   prints them.
//! - `bytea` is reported as size only ([`PgCell::Bytes`]).
//! - Types without a decoder here (arrays, composites, ranges, `money`, geometric, extension
//!   types, ...) are [`PgCell::Other`] with the type name and size, never their bytes.
//! - Long strings, `json`, `jsonb` and `xml` keep a preview with `trunc` and the full length.
//!
//! `Debug` of cells never shows values (result values must not reach logs).

use std::fmt::Write as _;

use tokio_postgres::types::{FromSql, Kind, Type};

#[derive(Clone, PartialEq, Eq)]
pub enum PgCell {
    Null,
    Bool(bool),
    Int(String),
    Dec(String),
    Str {
        v: String,
        len: usize,
        trunc: bool,
    },
    /// `bytea`: size only, never the bytes.
    Bytes {
        len: usize,
    },
    Dt(String),
    Json {
        v: String,
        len: usize,
        trunc: bool,
    },
    /// A type this adapter does not decode: its name and binary size only.
    Other {
        type_name: String,
        len: usize,
    },
}

impl std::fmt::Debug for PgCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PgCell::Null => f.write_str("null"),
            PgCell::Bytes { len } => write!(f, "bytes({len})"),
            PgCell::Other { type_name, len } => write!(f, "other({type_name}, {len})"),
            other => write!(f, "{}(<{} bytes>)", other.tag(), other.text_len()),
        }
    }
}

impl PgCell {
    pub fn tag(&self) -> &'static str {
        match self {
            PgCell::Null => "null",
            PgCell::Bool(_) => "bool",
            PgCell::Int(_) => "int",
            PgCell::Dec(_) => "dec",
            PgCell::Str { .. } => "str",
            PgCell::Bytes { .. } => "bytes",
            PgCell::Dt(_) => "dt",
            PgCell::Json { .. } => "json",
            PgCell::Other { .. } => "other",
        }
    }

    fn text_len(&self) -> usize {
        match self {
            PgCell::Null | PgCell::Bytes { .. } => 0,
            PgCell::Bool(_) => 5,
            PgCell::Other { type_name, .. } => type_name.len(),
            PgCell::Int(s) | PgCell::Dec(s) | PgCell::Dt(s) => s.len(),
            PgCell::Str { v, .. } | PgCell::Json { v, .. } => v.len(),
        }
    }

    /// Bytes this cell counts against the result size limit (same rule as MySQL cells).
    pub(crate) fn budget(&self) -> usize {
        self.text_len() + 16
    }
}

/// Column description sent with `db.result.schema`. Names are metadata, not values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgColumn {
    pub name: String,
    /// PostgreSQL type name (`int4`, `timestamptz`, an enum's name, ...).
    pub type_name: String,
    pub type_oid: u32,
}

impl PgColumn {
    pub(crate) fn of(c: &tokio_postgres::Column) -> Self {
        PgColumn {
            name: c.name().to_owned(),
            type_name: c.type_().name().to_owned(),
            type_oid: c.type_().oid(),
        }
    }
}

/// The raw binary value of any column (`None` for SQL NULL).
pub(crate) struct Raw<'a>(pub(crate) Option<&'a [u8]>);

impl<'a> FromSql<'a> for Raw<'a> {
    fn from_sql(_: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Raw(Some(raw)))
    }

    fn from_sql_null(_: &Type) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Raw(None))
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

// Built-in type OIDs (pg_type.dat). Domains arrive as their base type.
const BOOL: u32 = 16;
const BYTEA: u32 = 17;
const CHAR: u32 = 18;
const NAME: u32 = 19;
const INT8: u32 = 20;
const INT2: u32 = 21;
const INT4: u32 = 23;
const TEXT: u32 = 25;
const OID: u32 = 26;
const JSON: u32 = 114;
const XML: u32 = 142;
const CIDR: u32 = 650;
const FLOAT4: u32 = 700;
const FLOAT8: u32 = 701;
const UNKNOWN: u32 = 705;
const MACADDR: u32 = 829;
const INET: u32 = 869;
const BPCHAR: u32 = 1042;
const VARCHAR: u32 = 1043;
const DATE: u32 = 1082;
const TIME: u32 = 1083;
const TIMESTAMP: u32 = 1114;
const TIMESTAMPTZ: u32 = 1184;
const INTERVAL: u32 = 1186;
const TIMETZ: u32 = 1266;
const BIT: u32 = 1560;
const VARBIT: u32 = 1562;
const NUMERIC: u32 = 1700;
const UUID: u32 = 2950;
const JSONB: u32 = 3802;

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

fn str_cell(s: &str, max: usize) -> PgCell {
    let (v, len, trunc) = preview(s, max);
    PgCell::Str { v, len, trunc }
}

fn json_cell(s: &str, max: usize) -> PgCell {
    let (v, len, trunc) = preview(s, max);
    PgCell::Json { v, len, trunc }
}

fn be<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.try_into().ok()
}

/// Map one binary value of a column of type `ty` to a cell.
pub(crate) fn map_value(ty: &Type, raw: Option<&[u8]>, preview_max: usize) -> PgCell {
    let Some(b) = raw else {
        return PgCell::Null;
    };
    decode(ty, b, preview_max).unwrap_or_else(|| PgCell::Other {
        type_name: ty.name().to_owned(),
        len: b.len(),
    })
}

fn decode(ty: &Type, b: &[u8], preview_max: usize) -> Option<PgCell> {
    let text = || std::str::from_utf8(b).ok();
    Some(match ty.oid() {
        BOOL => match b {
            [0] => PgCell::Bool(false),
            [1] => PgCell::Bool(true),
            _ => return None,
        },
        INT2 => PgCell::Int(i16::from_be_bytes(be(b)?).to_string()),
        INT4 => PgCell::Int(i32::from_be_bytes(be(b)?).to_string()),
        INT8 => PgCell::Int(i64::from_be_bytes(be(b)?).to_string()),
        OID => PgCell::Int(u32::from_be_bytes(be(b)?).to_string()),
        FLOAT4 => {
            let v = f32::from_be_bytes(be(b)?);
            PgCell::Dec(float_text(f64::from(v), || v.to_string()))
        }
        FLOAT8 => {
            let v = f64::from_be_bytes(be(b)?);
            PgCell::Dec(float_text(v, || v.to_string()))
        }
        NUMERIC => PgCell::Dec(numeric_text(b)?),
        BYTEA => PgCell::Bytes { len: b.len() },
        TEXT | VARCHAR | BPCHAR | NAME | CHAR | UNKNOWN | XML => str_cell(text()?, preview_max),
        JSON => json_cell(text()?, preview_max),
        JSONB => match b.split_first() {
            Some((1, rest)) => json_cell(std::str::from_utf8(rest).ok()?, preview_max),
            _ => return None,
        },
        DATE => PgCell::Dt(date_text(i32::from_be_bytes(be(b)?))),
        TIME => PgCell::Dt(time_text(i64::from_be_bytes(be(b)?))),
        TIMETZ => {
            if b.len() != 12 {
                return None;
            }
            let us = i64::from_be_bytes(be(&b[..8])?);
            let west = i32::from_be_bytes(be(&b[8..])?);
            PgCell::Dt(format!(
                "{}{}",
                time_text(us),
                offset_text(-i64::from(west))
            ))
        }
        TIMESTAMP => PgCell::Dt(timestamp_text(i64::from_be_bytes(be(b)?), "")),
        TIMESTAMPTZ => PgCell::Dt(timestamp_text(i64::from_be_bytes(be(b)?), "+00")),
        INTERVAL => {
            if b.len() != 16 {
                return None;
            }
            let us = i64::from_be_bytes(be(&b[..8])?);
            let days = i32::from_be_bytes(be(&b[8..12])?);
            let months = i32::from_be_bytes(be(&b[12..])?);
            PgCell::Dt(interval_text(us, days, months))
        }
        UUID => {
            let u: [u8; 16] = be(b)?;
            let mut s = String::with_capacity(36);
            for (i, x) in u.iter().enumerate() {
                if matches!(i, 4 | 6 | 8 | 10) {
                    s.push('-');
                }
                let _ = write!(s, "{x:02x}");
            }
            str_cell(&s, preview_max)
        }
        INET | CIDR => str_cell(&inet_text(b, ty.oid() == CIDR)?, preview_max),
        MACADDR => {
            let m: [u8; 6] = be(b)?;
            let parts: Vec<String> = m.iter().map(|x| format!("{x:02x}")).collect();
            str_cell(&parts.join(":"), preview_max)
        }
        BIT | VARBIT => bits_cell(b, preview_max)?,
        // An enum's binary form is its label.
        _ if matches!(ty.kind(), Kind::Enum(_)) => str_cell(text()?, preview_max),
        _ => return None,
    })
}

fn float_text(v: f64, shortest: impl FnOnce() -> String) -> String {
    if v.is_nan() {
        "NaN".to_owned()
    } else if v.is_infinite() {
        if v > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else {
        shortest()
    }
}

/// Longest `numeric` text built. PostgreSQL allows 131072 digits before the point and 16383
/// after; a value whose text would be longer than this is [`PgCell::Other`] (type name and
/// binary size), and its text is never built.
pub(crate) const MAX_NUMERIC_TEXT: usize = 1024;

/// Binary `numeric`: ndigits, weight, sign, dscale, then base-10000 digits. `None` if malformed
/// or longer than [`MAX_NUMERIC_TEXT`].
pub(crate) fn numeric_text(b: &[u8]) -> Option<String> {
    if b.len() < 8 {
        return None;
    }
    let ndigits = i16::from_be_bytes([b[0], b[1]]);
    let weight = i16::from_be_bytes([b[2], b[3]]);
    let sign = u16::from_be_bytes([b[4], b[5]]);
    let dscale = u16::from_be_bytes([b[6], b[7]]);
    let n = usize::try_from(ndigits).ok()?;
    if b.len() != 8 + 2 * n || dscale > 0x3FFF {
        return None;
    }
    let digits: Vec<u16> = b[8..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    if digits.iter().any(|d| *d > 9999) {
        return None;
    }
    match sign {
        0xC000 => return Some("NaN".to_owned()),
        0xD000 => return Some("Infinity".to_owned()),
        0xF000 => return Some("-Infinity".to_owned()),
        0x0000 | 0x4000 => {}
        _ => return None,
    }
    let digit = |i: i32| -> u16 {
        usize::try_from(i)
            .ok()
            .and_then(|i| digits.get(i).copied())
            .unwrap_or(0)
    };
    // Exact text length, checked before anything is built.
    let int_len = match usize::try_from(weight) {
        Err(_) => 1,
        Ok(w) => digit(0).to_string().len() + 4 * w,
    };
    let frac_len = if dscale > 0 {
        1 + usize::from(dscale)
    } else {
        0
    };
    if usize::from(sign == 0x4000) + int_len + frac_len > MAX_NUMERIC_TEXT {
        return None;
    }
    let mut s = String::with_capacity(MAX_NUMERIC_TEXT.min(1 + int_len + frac_len));
    if sign == 0x4000 {
        s.push('-');
    }
    if weight < 0 {
        s.push('0');
    } else {
        for i in 0..=i32::from(weight) {
            if i == 0 {
                let _ = write!(s, "{}", digit(i));
            } else {
                let _ = write!(s, "{:04}", digit(i));
            }
        }
    }
    if dscale > 0 {
        let mut frac = String::new();
        let mut i = i32::from(weight) + 1;
        while frac.len() < usize::from(dscale) {
            let _ = write!(frac, "{:04}", digit(i));
            i += 1;
        }
        frac.truncate(usize::from(dscale));
        s.push('.');
        s.push_str(&frac);
    }
    Some(s)
}

/// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days between 1970-01-01 and the PostgreSQL epoch 2000-01-01.
const PG_EPOCH_DAYS: i64 = 10_957;
const US_PER_DAY: i64 = 86_400_000_000;

/// `YYYY-MM-DD` and whether the year is BC (PostgreSQL prints year 0 as 1 BC).
fn ymd(days_since_2000: i64) -> (String, bool) {
    let (y, m, d) = civil_from_days(days_since_2000 + PG_EPOCH_DAYS);
    if y <= 0 {
        (format!("{:04}-{m:02}-{d:02}", 1 - y), true)
    } else {
        (format!("{y:04}-{m:02}-{d:02}"), false)
    }
}

pub(crate) fn date_text(days: i32) -> String {
    match days {
        i32::MAX => "infinity".to_owned(),
        i32::MIN => "-infinity".to_owned(),
        _ => {
            let (s, bc) = ymd(i64::from(days));
            if bc { format!("{s} BC") } else { s }
        }
    }
}

/// `HH:MM:SS[.ffffff]` with trailing fractional zeros removed (as PostgreSQL prints).
pub(crate) fn time_text(us: i64) -> String {
    let us = us.max(0);
    let secs = us / 1_000_000;
    let frac = us % 1_000_000;
    let mut s = format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    );
    if frac != 0 {
        let f = format!("{frac:06}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s
}

/// `+HH`, `+HH:MM` or `+HH:MM:SS` east of UTC.
fn offset_text(east_secs: i64) -> String {
    let sign = if east_secs < 0 { '-' } else { '+' };
    let a = east_secs.unsigned_abs();
    let (h, m, s) = (a / 3600, (a / 60) % 60, a % 60);
    match (m, s) {
        (0, 0) => format!("{sign}{h:02}"),
        (_, 0) => format!("{sign}{h:02}:{m:02}"),
        _ => format!("{sign}{h:02}:{m:02}:{s:02}"),
    }
}

/// `timestamp` (`zone` empty) or `timestamptz` in UTC (`zone` = `+00`).
pub(crate) fn timestamp_text(us: i64, zone: &str) -> String {
    match us {
        i64::MAX => return "infinity".to_owned(),
        i64::MIN => return "-infinity".to_owned(),
        _ => {}
    }
    let days = us.div_euclid(US_PER_DAY);
    let (date, bc) = ymd(days);
    let t = time_text(us.rem_euclid(US_PER_DAY));
    let bc = if bc { " BC" } else { "" };
    format!("{date} {t}{zone}{bc}")
}

/// ISO 8601 duration with PostgreSQL's per-field signs (`intervalstyle = iso_8601`).
pub(crate) fn interval_text(us: i64, days: i32, months: i32) -> String {
    let mut s = String::from("P");
    let (y, mo) = (months / 12, months % 12);
    for (v, unit) in [
        (i64::from(y), 'Y'),
        (i64::from(mo), 'M'),
        (i64::from(days), 'D'),
    ] {
        if v != 0 {
            let _ = write!(s, "{v}{unit}");
        }
    }
    if us != 0 {
        s.push('T');
        let sign = if us < 0 { "-" } else { "" };
        let a = us.unsigned_abs();
        let (h, mi, sec, frac) = (
            a / 3_600_000_000,
            (a / 60_000_000) % 60,
            (a / 1_000_000) % 60,
            a % 1_000_000,
        );
        if h != 0 {
            let _ = write!(s, "{sign}{h}H");
        }
        if mi != 0 {
            let _ = write!(s, "{sign}{mi}M");
        }
        if sec != 0 || frac != 0 {
            let _ = write!(s, "{sign}{sec}");
            if frac != 0 {
                let f = format!("{frac:06}");
                s.push('.');
                s.push_str(f.trim_end_matches('0'));
            }
            s.push('S');
        }
    }
    if s == "P" {
        s.push_str("T0S");
    }
    s
}

/// Binary `inet`/`cidr`: family, bits, is_cidr, length, address.
fn inet_text(b: &[u8], cidr: bool) -> Option<String> {
    let (&family, rest) = b.split_first()?;
    let (&bits, rest) = rest.split_first()?;
    let (_, rest) = rest.split_first()?;
    let (&nb, addr) = rest.split_first()?;
    if usize::from(nb) != addr.len() {
        return None;
    }
    let (ip, full) = match (family, addr.len()) {
        (2, 4) => (std::net::IpAddr::from(<[u8; 4]>::try_from(addr).ok()?), 32),
        (3, 16) => (
            std::net::IpAddr::from(<[u8; 16]>::try_from(addr).ok()?),
            128,
        ),
        _ => return None,
    };
    Some(if cidr || bits != full {
        format!("{ip}/{bits}")
    } else {
        ip.to_string()
    })
}

/// Binary `bit`/`varbit`: bit count, then the bits packed MSB first. Only the preview is built
/// (one character per bit: 1 MB of bits would otherwise become 8 MB of text).
fn bits_cell(b: &[u8], max: usize) -> Option<PgCell> {
    let n = usize::try_from(i32::from_be_bytes(be(b.get(..4)?)?)).ok()?;
    let data = &b[4..];
    if data.len() != n.div_ceil(8) {
        return None;
    }
    let v = (0..n.min(max))
        .map(|i| {
            if data[i / 8] & (0x80 >> (i % 8)) != 0 {
                '1'
            } else {
                '0'
            }
        })
        .collect();
    Some(PgCell::Str {
        v,
        len: n,
        trunc: n > max,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn num(ndigits: i16, weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ndigits.to_be_bytes());
        v.extend_from_slice(&weight.to_be_bytes());
        v.extend_from_slice(&sign.to_be_bytes());
        v.extend_from_slice(&dscale.to_be_bytes());
        for d in digits {
            v.extend_from_slice(&d.to_be_bytes());
        }
        v
    }

    #[test]
    fn null_empty_zero_and_false_stay_distinct() {
        let cells = [
            map_value(&Type::TEXT, None, 64),
            map_value(&Type::TEXT, Some(b""), 64),
            map_value(&Type::INT4, Some(&0i32.to_be_bytes()), 64),
            map_value(&Type::BOOL, Some(&[0]), 64),
            map_value(&Type::TEXT, Some(b"0"), 64),
            map_value(&Type::TEXT, Some(b"false"), 64),
        ];
        for (i, a) in cells.iter().enumerate() {
            for b in &cells[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(cells[3], PgCell::Bool(false));
        assert_eq!(cells[2], PgCell::Int("0".into()));
        assert_eq!(cells[0], PgCell::Null);
        // Debug never shows values.
        let dbg = format!("{:?}", map_value(&Type::TEXT, Some(b"top secret"), 64));
        assert!(!dbg.contains("secret"), "{dbg}");
    }

    #[test]
    fn numbers_keep_precision() {
        // 12345678901234567890.1234500 (dscale 7, trailing zeros kept)
        let n = num(7, 4, 0, 7, &[1234, 5678, 9012, 3456, 7890, 1234, 5000]);
        assert_eq!(numeric_text(&n).unwrap(), "12345678901234567890.1234500");
        assert_eq!(
            numeric_text(&num(1, -1, 0x4000, 4, &[1])).unwrap(),
            "-0.0001"
        );
        assert_eq!(numeric_text(&num(1, -2, 0, 8, &[5])).unwrap(), "0.00000005");
        assert_eq!(numeric_text(&num(0, 0, 0, 2, &[])).unwrap(), "0.00");
        assert_eq!(numeric_text(&num(1, 1, 0, 0, &[7])).unwrap(), "70000");
        assert_eq!(numeric_text(&num(0, 0, 0xC000, 0, &[])).unwrap(), "NaN");
        assert_eq!(
            numeric_text(&num(0, 0, 0xF000, 0, &[])).unwrap(),
            "-Infinity"
        );
        assert!(
            numeric_text(&num(1, 0, 0, 0, &[10_000])).is_none(),
            "bad digit"
        );
        assert_eq!(
            map_value(&Type::INT8, Some(&i64::MIN.to_be_bytes()), 64),
            PgCell::Int("-9223372036854775808".into())
        );
        assert_eq!(
            map_value(&Type::FLOAT4, Some(&0.1f32.to_be_bytes()), 64),
            PgCell::Dec("0.1".into()),
            "f32 printed as itself"
        );
        assert_eq!(
            map_value(&Type::FLOAT8, Some(&f64::NEG_INFINITY.to_be_bytes()), 64),
            PgCell::Dec("-Infinity".into())
        );
    }

    #[test]
    fn time_values_keep_their_zone_and_are_not_shifted() {
        // 2026-12-03 01:02:03.5 UTC, as microseconds since 2000-01-01.
        let days = (civil_days(2026, 12, 3) - PG_EPOCH_DAYS) * US_PER_DAY;
        let us = days + 3_723_500_000;
        assert_eq!(timestamp_text(us, "+00"), "2026-12-03 01:02:03.5+00");
        assert_eq!(timestamp_text(us, ""), "2026-12-03 01:02:03.5");
        assert_eq!(timestamp_text(i64::MAX, "+00"), "infinity");
        assert_eq!(date_text(0), "2000-01-01");
        assert_eq!(date_text(-730_119), "0001-01-01", "first AD day");
        assert_eq!(date_text(-730_120), "0001-12-31 BC");
        // timetz 12:00:00 at UTC+05:30 (PostgreSQL sends seconds west).
        let mut tz = (12 * 3_600_000_000i64).to_be_bytes().to_vec();
        tz.extend_from_slice(&(-19_800i32).to_be_bytes());
        assert_eq!(
            map_value(&Type::TIMETZ, Some(&tz), 64),
            PgCell::Dt("12:00:00+05:30".into())
        );
        assert_eq!(interval_text(14_706_500_000, 3, 14), "P1Y2M3DT4H5M6.5S");
        assert_eq!(interval_text(-1_500_000, 0, 0), "PT-1.5S");
        assert_eq!(interval_text(0, 0, 0), "PT0S");
    }

    fn civil_days(y: i64, m: i64, d: i64) -> i64 {
        // Inverse of civil_from_days, for the test only.
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    #[test]
    fn binary_and_undecoded_types_are_size_only() {
        assert_eq!(
            map_value(&Type::BYTEA, Some(&[0xff; 5000]), 4096),
            PgCell::Bytes { len: 5000 }
        );
        assert_eq!(
            map_value(&Type::INT4_ARRAY, Some(&[0; 20]), 4096),
            PgCell::Other {
                type_name: "_int4".into(),
                len: 20
            }
        );
        // Malformed fixed-size values never panic.
        assert_eq!(map_value(&Type::INT4, Some(&[1, 2]), 64).tag(), "other");
        let long = "가".repeat(2000); // 6000 bytes
        let PgCell::Str { v, len, trunc } = map_value(&Type::TEXT, Some(long.as_bytes()), 4096)
        else {
            panic!("str")
        };
        assert!(trunc && len == 6000 && v.len() <= 4096 && v.len() > 4090);
        let mut jsonb = vec![1u8];
        jsonb.extend_from_slice(b"{\"a\": null}");
        assert_eq!(map_value(&Type::JSONB, Some(&jsonb), 64).tag(), "json");
        // A huge numeric (weight 32767: 131072 digits) is never built: type and size only.
        let huge = num(1, i16::MAX, 0, 0x3FFF, &[1]);
        assert_eq!(numeric_text(&huge), None);
        assert_eq!(
            map_value(&Type::NUMERIC, Some(&huge), 4096),
            PgCell::Other {
                type_name: "numeric".into(),
                len: 10
            }
        );
        // Exactly at the cap (1 + 4 * 255 digits + ".00" = 1024 chars) is still a number.
        let at_cap = num(1, 255, 0, 2, &[1]);
        assert_eq!(numeric_text(&at_cap).unwrap().len(), MAX_NUMERIC_TEXT);
        let over = num(1, 255, 0x4000, 2, &[1]);
        assert_eq!(numeric_text(&over), None, "sign makes it 1025");
        // A long bit string: only the preview is built.
        let mut bits = 80_000i32.to_be_bytes().to_vec();
        bits.extend_from_slice(&[0xA5; 10_000]);
        let PgCell::Str { v, len, trunc } = map_value(&Type::VARBIT, Some(&bits), 64) else {
            panic!("str")
        };
        assert_eq!((v.len(), len, trunc), (64, 80_000, true));
        assert!(v.starts_with("10100101"));
        let inet = [2u8, 32, 0, 4, 10, 0, 0, 5];
        assert_eq!(
            map_value(&Type::INET, Some(&inet), 64),
            str_cell("10.0.0.5", 64)
        );
    }
}
