//! (deviceId, clientRequestId) de-duplication with bounded memory (PROTOCOL.md §3).
//! Keyed by the *authenticated* device id, so one device cannot poison another's ids.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupeOutcome {
    Fresh,
    Duplicate,
    /// Per-device capacity exhausted within the retention window: reject (fail closed) rather
    /// than forgetting ids that could then be replayed.
    Full,
}

struct PerDevice {
    seen: HashMap<String, OffsetDateTime>,
    order: VecDeque<(OffsetDateTime, String)>,
}

pub struct RequestDeduper {
    retention: Duration,
    max_per_device: usize,
    inner: Mutex<HashMap<String, PerDevice>>,
}

impl RequestDeduper {
    pub fn new(retention: Duration, max_per_device: usize) -> Self {
        Self {
            retention,
            max_per_device,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(
        &self,
        device_id: &str,
        client_request_id: &str,
        now: OffsetDateTime,
    ) -> DedupeOutcome {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let d = g.entry(device_id.to_string()).or_insert_with(|| PerDevice {
            seen: HashMap::new(),
            order: VecDeque::new(),
        });
        while let Some((t, _)) = d.order.front() {
            if now - *t >= self.retention {
                let (_, id) = d.order.pop_front().unwrap_or_else(|| unreachable!());
                d.seen.remove(&id);
            } else {
                break;
            }
        }
        if d.seen.contains_key(client_request_id) {
            return DedupeOutcome::Duplicate;
        }
        if d.seen.len() >= self.max_per_device {
            return DedupeOutcome::Full;
        }
        d.seen.insert(client_request_id.to_string(), now);
        d.order.push_back((now, client_request_id.to_string()));
        DedupeOutcome::Fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-REPLAY-01: duplicate clientRequestId rejected; isolated per device; expires.
    #[test]
    fn sec_replay_01_duplicate_request_rejected() {
        let now = OffsetDateTime::now_utc();
        let d = RequestDeduper::new(Duration::from_secs(86400), 3);
        assert_eq!(d.check_and_record("a", "r1", now), DedupeOutcome::Fresh);
        assert_eq!(d.check_and_record("a", "r1", now), DedupeOutcome::Duplicate);
        assert_eq!(
            d.check_and_record("b", "r1", now),
            DedupeOutcome::Fresh,
            "per device"
        );
        assert_eq!(d.check_and_record("a", "r2", now), DedupeOutcome::Fresh);
        assert_eq!(d.check_and_record("a", "r3", now), DedupeOutcome::Fresh);
        assert_eq!(
            d.check_and_record("a", "r4", now),
            DedupeOutcome::Full,
            "bounded, fail closed"
        );
        assert_eq!(d.check_and_record("a", "r1", now), DedupeOutcome::Duplicate);
        let later = now + time::Duration::hours(25);
        assert_eq!(
            d.check_and_record("a", "r1", later),
            DedupeOutcome::Fresh,
            "after retention"
        );
    }
}
