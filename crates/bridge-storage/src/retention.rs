//! How long the PC keeps AI room history and audit entries (H4), and when each paired device was
//! last seen (J1). Two optional state rows of schema 5: a store that has never had them encodes
//! exactly as before, and a build without them refuses a store that has them (fail closed, like
//! `NetworkSettings::external_access`).
//!
//! Only the PC owner changes the retention (admin channel). `None` keeps the built-in limits:
//! the history's own size budget and the audit log's row limit; nothing is ever deleted by age
//! unless the owner set a period.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Shortest period the owner may set, in days.
pub const MIN_DAYS: u32 = 1;
/// Longest period the owner may set, in days (ten years).
pub const MAX_DAYS: u32 = 3650;
/// Most devices a last-seen row holds (far above any real pairing count).
pub const MAX_LAST_SEEN: usize = 1024;

/// The owner's retention periods. The default (both `None`) is what every store had before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Retention {
    /// AI room conversation history older than this many days is deleted. `None`: kept until
    /// the history's size budget drops it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_days: Option<u32>,
    /// Audit entries older than this many days are pruned. `None`: only the row limit applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_days: Option<u32>,
}

impl Retention {
    /// Each period, if set, is within [`MIN_DAYS`]..=[`MAX_DAYS`].
    pub fn well_formed(&self) -> bool {
        [self.history_days, self.audit_days]
            .into_iter()
            .flatten()
            .all(|d| (MIN_DAYS..=MAX_DAYS).contains(&d))
    }

    pub fn is_default(&self) -> bool {
        *self == Retention::default()
    }
}

/// When each device was last seen connected, in unix seconds, by device id. Not a secret: only
/// ids and times.
pub type LastSeen = BTreeMap<String, i64>;

/// A stored last-seen row: at most [`MAX_LAST_SEEN`] entries, ids of 1 to 128 printable ASCII
/// characters, times not before 1970.
pub fn last_seen_well_formed(seen: &LastSeen) -> bool {
    seen.len() <= MAX_LAST_SEEN
        && seen.iter().all(|(id, at)| {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().all(|b| b.is_ascii_graphic())
                && *at >= 0
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_encodes_as_an_empty_object_and_bounds_are_checked() {
        assert_eq!(serde_json::to_string(&Retention::default()).unwrap(), "{}");
        assert!(Retention::default().well_formed());
        let ok = Retention {
            history_days: Some(30),
            audit_days: Some(MAX_DAYS),
        };
        assert!(ok.well_formed());
        let back: Retention = serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert_eq!(back, ok);
        for bad in [0, MAX_DAYS + 1] {
            let r = Retention {
                history_days: Some(bad),
                audit_days: None,
            };
            assert!(!r.well_formed(), "{bad}");
        }
        assert!(serde_json::from_str::<Retention>(r#"{"other":1}"#).is_err());
    }

    #[test]
    fn a_last_seen_row_holds_ids_and_times_only() {
        let mut seen = LastSeen::new();
        seen.insert("dev-1".into(), 1_700_000_000);
        assert!(last_seen_well_formed(&seen));
        seen.insert("bad id".into(), 1);
        assert!(!last_seen_well_formed(&seen));
        let mut neg = LastSeen::new();
        neg.insert("dev-2".into(), -1);
        assert!(!last_seen_well_formed(&neg));
    }
}
