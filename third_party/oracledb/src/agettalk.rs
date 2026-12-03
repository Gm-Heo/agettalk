//-----------------------------------------------------------------------------
// agettalk.rs
//
// AGETTALK addition (not upstream; see AGETTALK_PATCHES.md, O6): a borrowed,
// conversion-free view of one fetched column value, so the caller can map
// cells against its own result budget one by one. LOBs are never read: only
// the size the server sent with the locator is shown.
//-----------------------------------------------------------------------------

use crate::db_value::DbValue;

/// One column value of a fetched row.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum CellView<'a> {
    Null,
    /// `VARCHAR2`, `CHAR`, `NVARCHAR2`, `NCHAR`, `LONG` (text as decoded).
    Str(&'a str),
    /// `RAW`, `LONG RAW`: the bytes (the caller shows the size only).
    Bytes(&'a [u8]),
    /// `NUMBER` (decimal text, at most about 40 digits plus sign and point).
    Number(String),
    /// `BINARY_FLOAT`, `BINARY_DOUBLE`.
    Float(f64),
    Bool(bool),
    /// `DATE`, `TIMESTAMP [WITH [LOCAL] TIME ZONE]` as text.
    DateTime(String),
    /// `INTERVAL ...`, `ROWID` as text.
    Text(String),
    /// `CLOB`, `NCLOB`, `BLOB`, `BFILE`: type name and the size from the
    /// locator (`None` for BFILE). The contents are never fetched.
    Lob {
        type_name: &'static str,
        size: Option<usize>,
    },
    /// Anything else (JSON, VECTOR, objects, collections, cursors): the kind
    /// only.
    Other(&'static str),
}

/// The view of one stored value.
pub(crate) fn view(value: &Option<DbValue>) -> CellView<'_> {
    match value {
        None => CellView::Null,
        Some(DbValue::String(s)) => CellView::Str(s),
        Some(DbValue::Bytes(b)) => CellView::Bytes(b),
        Some(DbValue::Number(n)) => CellView::Number(n.to_string()),
        Some(DbValue::BinaryDouble(f)) => CellView::Float(*f),
        Some(DbValue::BinaryFloat(f)) => CellView::Float(f64::from(*f)),
        Some(DbValue::Boolean(b)) => CellView::Bool(*b),
        Some(DbValue::Timestamp(t)) => CellView::DateTime(t.to_string()),
        Some(DbValue::IntervalDS(i)) => CellView::Text(i.to_string()),
        Some(DbValue::IntervalYM(i)) => CellView::Text(i.to_string()),
        Some(DbValue::Rowid(r)) => CellView::Text(r.to_string()),
        Some(DbValue::Lob(lob)) => CellView::Lob {
            type_name: lob.db_type().name(),
            size: lob.known_size(),
        },
        Some(DbValue::Json(_)) => CellView::Other("json"),
        Some(DbValue::Vector(_)) => CellView::Other("vector"),
        Some(DbValue::DbObject(_)) => CellView::Other("object"),
        Some(DbValue::DbCollection(_)) => CellView::Other("collection"),
        Some(DbValue::Cursor(_)) => CellView::Other("cursor"),
        Some(DbValue::Array(_)) => CellView::Other("array"),
    }
}
