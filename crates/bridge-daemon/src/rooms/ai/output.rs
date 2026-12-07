//! The output side of a room's actor (design §6.1, §6.2; slice S8): the limit on what one room
//! may store, and the prompt candidates' bookkeeping (no repeats, stale when gone).
//!
//! The text rules themselves are bridge-pty's (`assemble`, `detect`); this is what the daemon
//! adds around them. Nothing here writes to the child.

use std::time::{Duration, Instant};

use bridge_pty::detect::Candidate;

/// What one room may store of its output (`message.output`), on average and at once. Past it the
/// block is not stored: `stream.gap{droppedBytes}` and the next stored block is `truncated`.
pub const OUTPUT_BYTES_PER_SEC: u64 = 64 * 1024;
pub const OUTPUT_BYTES_BURST: u64 = 512 * 1024;
/// `message.output` events one room may store, on average and at once.
pub const OUTPUTS_PER_SEC: u64 = 8;
pub const OUTPUTS_BURST: u64 = 32;
/// The screen is looked at for a prompt once the output was quiet for this long.
pub const DETECT_SETTLE: Duration = Duration::from_millis(500);

/// A token bucket over bytes and events (room clock).
pub(super) struct Budget {
    bytes: f64,
    events: f64,
    at: Instant,
}

impl Budget {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            bytes: OUTPUT_BYTES_BURST as f64,
            events: OUTPUTS_BURST as f64,
            at: now,
        }
    }

    /// Whether a block of `len` bytes may be stored now (and count it if so).
    pub(super) fn take(&mut self, now: Instant, len: usize) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        if now > self.at {
            self.at = now;
        }
        self.bytes = (self.bytes + dt * OUTPUT_BYTES_PER_SEC as f64).min(OUTPUT_BYTES_BURST as f64);
        self.events = (self.events + dt * OUTPUTS_PER_SEC as f64).min(OUTPUTS_BURST as f64);
        let need = len.max(1) as f64;
        if self.bytes >= need && self.events >= 1.0 {
            self.bytes -= need;
            self.events -= 1.0;
            true
        } else {
            false
        }
    }
}

/// `sha256:<hex>` of the screen region `[first, last]` (`rows` as the converter gives them):
/// what a later answer is checked against (S9: stale when the region changed).
pub fn region_digest(rows: &[String], first: u16, last: u16) -> String {
    let (a, b) = (usize::from(first), usize::from(last));
    let mut data = format!("{first}:{last}\n").into_bytes();
    for r in rows
        .get(a..=b.min(rows.len().saturating_sub(1)))
        .unwrap_or(&[])
    {
        data.extend_from_slice(r.trim_end().as_bytes());
        data.push(b'\n');
    }
    let d = bridge_security::rng::sha256(&data);
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// What changed about the prompt on the screen.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PromptChange {
    /// The request that is no longer on the screen.
    pub(super) stale: Option<String>,
    /// A new request: its id, the candidate and its region digest.
    pub(super) new: Option<(String, Candidate, String)>,
}

/// The prompt candidate shown now (at most one per room). The same region (same digest) is
/// never reported twice in a row; a changed or vanished one is stale.
#[derive(Default)]
pub(super) struct Prompts {
    current: Option<(String, String)>,
}

impl Prompts {
    /// The screen was looked at: `found` is what is there now (with its digest).
    pub(super) fn seen(
        &mut self,
        found: Option<(Candidate, String)>,
        new_id: impl FnOnce() -> String,
    ) -> PromptChange {
        let mut change = PromptChange::default();
        match (found, self.current.take()) {
            (Some((_, digest)), Some((id, d))) if d == digest => {
                // Still the same prompt: nothing new.
                self.current = Some((id, d));
            }
            (found, previous) => {
                change.stale = previous.map(|(id, _)| id);
                if let Some((c, digest)) = found {
                    let id = new_id();
                    self.current = Some((id.clone(), digest.clone()));
                    change.new = Some((id, c, digest));
                }
            }
        }
        change
    }

    /// The process ended: the prompt shown, if any, is stale.
    pub(super) fn end(&mut self) -> Option<String> {
        self.current.take().map(|(id, _)| id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_pty::detect::InteractionKind;

    fn cand(title: &str) -> Candidate {
        Candidate {
            kind: InteractionKind::YesNo,
            title: title.into(),
            excerpt: title.into(),
            options: vec![],
            rows: (0, 0),
        }
    }

    #[test]
    fn the_budget_refills_with_time() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        assert!(b.take(t0, OUTPUT_BYTES_BURST as usize));
        assert!(!b.take(t0, 1), "empty");
        assert!(b.take(t0 + Duration::from_secs(1), 60 * 1024));
        // The count too: at most the burst of events at once.
        let mut b = Budget::new(t0);
        for _ in 0..OUTPUTS_BURST {
            assert!(b.take(t0, 1));
        }
        assert!(!b.take(t0, 1));
        assert!(b.take(t0 + Duration::from_millis(200), 1));
    }

    #[test]
    fn a_prompt_is_reported_once_and_goes_stale() {
        let mut p = Prompts::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("int-{n}")
        };
        let c = p.seen(Some((cand("a"), "d1".into())), &mut id);
        assert_eq!(c.new.as_ref().map(|x| x.0.as_str()), Some("int-1"));
        assert_eq!(c.stale, None);
        // The same region again: nothing.
        assert_eq!(
            p.seen(Some((cand("a"), "d1".into())), &mut id),
            PromptChange::default()
        );
        // Another one: the first is stale, the second new.
        let c = p.seen(Some((cand("b"), "d2".into())), &mut id);
        assert_eq!(c.stale.as_deref(), Some("int-1"));
        assert_eq!(c.new.as_ref().map(|x| x.0.as_str()), Some("int-2"));
        // Gone from the screen: stale.
        let c = p.seen(None, &mut id);
        assert_eq!((c.stale.as_deref(), c.new.is_none()), (Some("int-2"), true));
        assert_eq!(p.seen(None, &mut id), PromptChange::default());
        p.seen(Some((cand("c"), "d3".into())), &mut id);
        assert_eq!(p.end().as_deref(), Some("int-3"));
        assert_eq!(p.end(), None);
    }

    #[test]
    fn the_digest_covers_the_region_only() {
        let rows: Vec<String> = ["x", "Continue? (y/n)", "  "].map(String::from).to_vec();
        let a = region_digest(&rows, 1, 1);
        assert!(a.starts_with("sha256:") && a.len() == 71);
        let mut other = rows.clone();
        other[0] = "changed above".into();
        assert_eq!(region_digest(&other, 1, 1), a);
        other[1] = "Continue? [y/N]".into();
        assert_ne!(region_digest(&other, 1, 1), a);
        // Out of range: no panic.
        let _ = region_digest(&rows, 5, 9);
    }
}
