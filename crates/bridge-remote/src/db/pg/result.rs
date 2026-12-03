//! PostgreSQL results under the same limits as MySQL (see [`crate::db::ResultLimits`]: 200 rows,
//! 2 MiB, 4 KiB cell preview). The SQL is never rewritten. Rows are taken one at a time; the
//! first row that would pass a limit is refused, fetching stops, and the result is marked
//! truncated (so "truncated" means a further row really existed). The byte budget is checked
//! after every decoded cell, so the remaining columns of a refused row are never decoded; the
//! driver holds the row's raw bytes (at most one 16 MiB message) meanwhile. The driver keeps reading and
//! discarding the rest of that response in its connection task, so the session stays usable;
//! this bounds Bridge memory and what the phone receives, not the server's work (that is
//! `statement_timeout`, the client timeout and the cancel request).

use std::time::Duration;

use super::SqlState;
use super::value::{PgCell, PgColumn};
use crate::db::{ResultLimits, Truncation};

/// Budget of a row before its first cell.
pub(crate) const ROW_OVERHEAD: usize = 8;

/// Rows kept so far, under the limits.
pub(crate) struct Collector {
    limits: ResultLimits,
    rows: Vec<Vec<PgCell>>,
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

    /// `false` once a row is refused; checked **before** a row is decoded, so a row past the
    /// row limit is never even mapped.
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

    /// Keep `row` if it fits. Returns `false` when fetching must stop.
    #[cfg(test)]
    pub(crate) fn offer(&mut self, row: Vec<PgCell>) -> bool {
        let size = row.iter().map(PgCell::budget).sum::<usize>() + ROW_OVERHEAD;
        if !self.wants_more() || !self.fits(size) {
            return false;
        }
        self.push_sized(row, size);
        true
    }

    /// Whether a row of `row_bytes` so far still fits the byte budget. Called after **each**
    /// decoded cell, so a row is abandoned at the first cell that passes the budget and its
    /// remaining columns are never decoded. `false` marks the result truncated.
    pub(crate) fn fits(&mut self, row_bytes: usize) -> bool {
        if self.bytes.saturating_add(row_bytes) > self.limits.max_bytes {
            self.truncated = Some(Truncation::Bytes);
            return false;
        }
        true
    }

    /// Keep a row whose size already passed [`Collector::fits`].
    pub(crate) fn push_sized(&mut self, row: Vec<PgCell>, size: usize) {
        self.bytes += size;
        self.rows.push(row);
    }

    pub(crate) fn truncated(&self) -> Option<Truncation> {
        self.truncated
    }

    pub(crate) fn into_rows(self) -> Vec<Vec<PgCell>> {
        self.rows
    }
}

/// How the statement ended. `Unknown` means the Bridge could not tell (connection lost, no
/// answer within the grace period after a cancel request); the session is then closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgStatus {
    /// The server finished the statement (even if a cancel was requested too late).
    Completed,
    /// Interrupted (SQLSTATE 57014) after our cancel request for `command.cancel`.
    Cancelled,
    /// Interrupted by the server's `statement_timeout` or by our cancel request at the client
    /// timeout (SQLSTATE 57014).
    TimedOut,
    /// The server refused or failed the statement; SQLSTATE only (no message).
    Failed {
        sqlstate: SqlState,
    },
    Unknown,
}

/// One statement's result. `Debug` shows counts, never values.
#[derive(Clone, PartialEq, Eq)]
pub struct PgResult {
    pub status: PgStatus,
    /// Empty for statements without a result set.
    pub columns: Vec<PgColumn>,
    pub rows: Vec<Vec<PgCell>>,
    pub truncated: Option<Truncation>,
    /// Statements without a result set: the row count of the server's command tag
    /// (`UPDATE 3` → 3; 0 for DDL and `SET`). `None` when a result set was returned or the
    /// statement did not complete.
    pub affected_rows: Option<u64>,
    pub elapsed: Duration,
    /// A cancel request was delivered (over its own verified TLS connection) for this
    /// statement. Delivery is not proof of cancellation: see `status`.
    pub cancel_sent: bool,
}

impl std::fmt::Debug for PgResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgResult")
            .field("status", &self.status)
            .field("columns", &self.columns.len())
            .field("rows", &self.rows.len())
            .field("truncated", &self.truncated)
            .field("affected_rows", &self.affected_rows)
            .field("elapsed", &self.elapsed)
            .field("cancel_sent", &self.cancel_sent)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_and_byte_limits_match_mysql() {
        let mut c = Collector::new(ResultLimits::default());
        for _ in 0..200 {
            assert!(c.offer(vec![PgCell::Int("1".into())]));
        }
        assert_eq!(c.truncated(), None, "exactly 200 rows is complete");
        assert!(!c.wants_more());
        assert_eq!(c.truncated(), Some(Truncation::Rows));
        assert_eq!(c.into_rows().len(), 200);

        let mut c = Collector::new(ResultLimits::default());
        let cell = || PgCell::Str {
            v: "x".repeat(4096),
            len: 4096,
            trunc: false,
        };
        let mut kept = 0;
        while c.offer(vec![cell(), cell(), cell()]) {
            kept += 1;
        }
        assert_eq!(c.truncated(), Some(Truncation::Bytes));
        assert_eq!(kept, (2 * 1024 * 1024) / (3 * (4096 + 16) + ROW_OVERHEAD));
    }
}
