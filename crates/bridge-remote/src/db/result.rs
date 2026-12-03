//! Result limits (design §3.4 "결과", request §7 "조회량과 페이지 처리").
//!
//! The SQL is never rewritten (no `LIMIT`, no `COUNT`). Rows are fetched one at a time and the
//! collector refuses the first row that would pass a limit; fetching stops there and the result
//! is marked truncated. "Truncated" therefore means a further row really existed. The rows the
//! server still sends after that point are read and discarded so the connection stays usable:
//! stopping the fetch bounds Bridge memory and what the phone receives, not the server's work
//! (that is `max_execution_time`, the timeout and `KILL QUERY`).
//!
//! The byte budget is checked after each mapped cell, so the rest of a row that passes it is
//! never mapped. The driver itself holds one whole row packet while it reads it, at most
//! `max_allowed_packet` (16 MiB on our connections; a larger packet ends the session).

use std::time::Duration;

use super::value::{Cell, ColumnMeta};

/// Server-enforced result policy. The phone cannot raise it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultLimits {
    pub max_rows: usize,
    /// Budget over all kept cells (text plus a fixed per-cell and per-row overhead).
    pub max_bytes: usize,
    /// Longest string/JSON preview per cell.
    pub cell_preview_bytes: usize,
}

impl Default for ResultLimits {
    fn default() -> Self {
        Self {
            max_rows: 200,
            max_bytes: 2 * 1024 * 1024,
            cell_preview_bytes: 4 * 1024,
        }
    }
}

/// Budget of a row before its first cell.
pub(crate) const ROW_OVERHEAD: usize = 8;

/// Which limit stopped the fetch (`result.truncated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truncation {
    Rows,
    Bytes,
}

/// Rows kept so far, under the limits.
pub(crate) struct Collector {
    limits: ResultLimits,
    rows: Vec<Vec<Cell>>,
    bytes: usize,
    truncated: Option<Truncation>,
}

impl Collector {
    pub(crate) fn new(limits: ResultLimits) -> Self {
        Self {
            limits,
            rows: Vec::new(),
            bytes: 0,
            truncated: None,
        }
    }

    /// Keep `row` if it fits. Returns `false` when fetching must stop (the row was not kept and
    /// the result is now truncated).
    #[cfg(test)]
    pub(crate) fn offer(&mut self, row: Vec<Cell>) -> bool {
        let size = row.iter().map(Cell::budget).sum::<usize>() + ROW_OVERHEAD;
        if !self.wants_more() || !self.fits(size) {
            return false;
        }
        self.push_sized(row, size);
        true
    }

    /// `false` once a row is refused, or when the row limit is reached (checked before a row
    /// is mapped).
    pub(crate) fn wants_more(&mut self) -> bool {
        if self.truncated.is_some() {
            return false;
        }
        if self.rows.len() >= self.limits.max_rows {
            self.truncated = Some(Truncation::Rows);
            return false;
        }
        true
    }

    /// Whether a row of `row_bytes` so far still fits the byte budget. Called after **each**
    /// mapped cell, so a row is abandoned at the first cell that passes the budget and its
    /// remaining columns are never mapped. `false` marks the result truncated.
    pub(crate) fn fits(&mut self, row_bytes: usize) -> bool {
        if self.bytes.saturating_add(row_bytes) > self.limits.max_bytes {
            self.truncated = Some(Truncation::Bytes);
            return false;
        }
        true
    }

    /// Keep a row whose size already passed [`Collector::fits`].
    pub(crate) fn push_sized(&mut self, row: Vec<Cell>, size: usize) {
        self.bytes += size;
        self.rows.push(row);
    }

    pub(crate) fn truncated(&self) -> Option<Truncation> {
        self.truncated
    }

    pub(crate) fn into_rows(self) -> Vec<Vec<Cell>> {
        self.rows
    }
}

/// How the statement ended. `Unknown` means the Bridge could not tell (connection lost, no
/// answer after `KILL QUERY` within the grace period); the session is then closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbStatus {
    /// The server finished the statement (even if a cancel was requested too late).
    Completed,
    /// Interrupted by our `KILL QUERY` after `command.cancel` (MySQL error 1317 / 3024).
    Cancelled,
    /// Interrupted by the server's `max_execution_time` or by our `KILL QUERY` at the timeout.
    TimedOut,
    /// The server refused or failed the statement; MySQL error code only (no message).
    Failed {
        code: u16,
    },
    Unknown,
}

/// One statement's result. `Debug` shows counts, never values.
#[derive(Clone, PartialEq, Eq)]
pub struct DbResult {
    pub status: DbStatus,
    /// Empty for statements without a result set.
    pub columns: Vec<ColumnMeta>,
    pub rows: Vec<Vec<Cell>>,
    pub truncated: Option<Truncation>,
    /// Statements without a result set: rows changed, as MySQL reports them (matched rows are
    /// not counted: `CLIENT_FOUND_ROWS` is off). `None` when a result set was returned.
    pub affected_rows: Option<u64>,
    pub warnings: u16,
    pub elapsed: Duration,
    /// A `KILL QUERY` was delivered on the control connection for this statement.
    pub kill_sent: bool,
}

impl std::fmt::Debug for DbResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbResult")
            .field("status", &self.status)
            .field("columns", &self.columns.len())
            .field("rows", &self.rows.len())
            .field("truncated", &self.truncated)
            .field("affected_rows", &self.affected_rows)
            .field("warnings", &self.warnings)
            .field("elapsed", &self.elapsed)
            .field("kill_sent", &self.kill_sent)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: usize) -> Cell {
        Cell::Str {
            v: "x".repeat(n),
            len: n,
            trunc: false,
        }
    }

    #[test]
    fn row_limit_truncates_only_when_a_further_row_exists() {
        let mut c = Collector::new(ResultLimits::default());
        for _ in 0..200 {
            assert!(c.offer(vec![Cell::Int("1".into())]));
        }
        assert_eq!(c.truncated(), None, "exactly 200 rows is complete");
        assert!(!c.offer(vec![Cell::Int("1".into())]));
        assert_eq!(c.truncated(), Some(Truncation::Rows));
        assert!(!c.offer(vec![Cell::Null]), "stays stopped");
        assert_eq!(c.into_rows().len(), 200);
    }

    #[test]
    fn byte_limit_stops_before_the_row_that_would_pass_it() {
        let limits = ResultLimits::default();
        let mut c = Collector::new(limits);
        let mut kept = 0;
        while c.offer(vec![s(4096), s(4096), s(4096)]) {
            kept += 1;
            assert!(kept < 1000, "byte limit never hit");
        }
        assert_eq!(c.truncated(), Some(Truncation::Bytes));
        let per_row = 3 * (4096 + 16) + ROW_OVERHEAD;
        assert_eq!(kept, limits.max_bytes / per_row);
        assert!(kept < limits.max_rows);
    }
}
