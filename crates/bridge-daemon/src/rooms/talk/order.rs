//! Same-folder order (SEC-TALK-09, design §6): several agents that work in one folder get one
//! message one after another, in target order. The next one's input goes when the one before
//! is `idle`, after [`SAME_FOLDER_WAIT`], or on the owner's `participant.next`, or when the one
//! before ends. Pure: the caller delivers what is handed back.
//!
//! P1 has no `readOnly` pairing and no "parallel allowed" setting: every lane in one folder
//! waits its turn.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use super::SAME_FOLDER_WAIT;

/// Most deliveries that wait for one folder; one more is handed back by [`FolderOrder::offer`]
/// ([`Offer::Full`]) and refused (`busy`) by the caller: each waiting one holds the message
/// text in memory, possibly for [`SAME_FOLDER_WAIT`].
pub(crate) const MAX_WAITING_PER_FOLDER: usize = 8;

/// What [`FolderOrder::offer`] did with a delivery.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Offer<T> {
    /// It may go now: the lane holds the folder from now on.
    Go(Waiting<T>),
    /// It waits (handed back later by a release).
    Waits,
    /// [`MAX_WAITING_PER_FOLDER`] wait already: handed back, not kept (the caller refuses it).
    Full(Waiting<T>),
}

/// A delivery that waits for its folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Waiting<T> {
    pub(crate) lane: String,
    pub(crate) group_message_id: String,
    pub(crate) item: T,
}

#[derive(Debug)]
struct Hold {
    lane: String,
    since: Instant,
}

#[derive(Debug)]
struct Folder<T> {
    holder: Option<Hold>,
    waiting: VecDeque<Waiting<T>>,
}

impl<T> Default for Folder<T> {
    fn default() -> Self {
        Self {
            holder: None,
            waiting: VecDeque::new(),
        }
    }
}

/// Every folder with a lane that holds it or waits for it.
#[derive(Debug)]
pub(crate) struct FolderOrder<T> {
    folders: HashMap<String, Folder<T>>,
}

impl<T> Default for FolderOrder<T> {
    fn default() -> Self {
        Self {
            folders: HashMap::new(),
        }
    }
}

impl<T> FolderOrder<T> {
    /// A delivery to `lane` in `cwd`: see [`Offer`]. The limit of [`MAX_WAITING_PER_FOLDER`]
    /// is enforced here, whatever the caller checked before.
    pub(crate) fn offer(&mut self, cwd: &str, w: Waiting<T>, now: Instant) -> Offer<T> {
        if self.full(cwd, &w.lane) {
            return Offer::Full(w);
        }
        let f = self.folders.entry(cwd.to_owned()).or_default();
        match &f.holder {
            // The holder itself gets its next message at once: its own queue keeps the order.
            Some(h) if h.lane != w.lane => {
                f.waiting.push_back(w);
                Offer::Waits
            }
            _ => {
                f.holder = Some(Hold {
                    lane: w.lane.clone(),
                    since: now,
                });
                Offer::Go(w)
            }
        }
    }

    /// Whether `lane` holds a folder now (tests).
    #[cfg(test)]
    pub(crate) fn holds(&self, lane: &str) -> bool {
        self.folders
            .values()
            .any(|f| f.holder.as_ref().is_some_and(|h| h.lane == lane))
    }

    /// Whether a delivery to `lane` in `cwd` would have to wait behind
    /// [`MAX_WAITING_PER_FOLDER`] others (refuse it then). The holder's own delivery never
    /// waits, so it is never full for it.
    pub(crate) fn full(&self, cwd: &str, lane: &str) -> bool {
        self.folders.get(cwd).is_some_and(|f| {
            f.holder.as_ref().is_some_and(|h| h.lane != lane)
                && f.waiting.len() >= MAX_WAITING_PER_FOLDER
        })
    }

    /// The lane `lane` waits for in its folder (the holder), if it waits.
    pub(crate) fn waiting_for(&self, lane: &str) -> Option<&str> {
        self.folders.values().find_map(|f| {
            f.waiting
                .iter()
                .any(|w| w.lane == lane)
                .then(|| f.holder.as_ref().map(|h| h.lane.as_str()))
                .flatten()
        })
    }

    /// `lane` is idle (or `participant.next` for its folder): the next waiting delivery of each
    /// folder it holds goes, and that lane holds the folder.
    pub(crate) fn release(&mut self, lane: &str, now: Instant) -> Vec<Waiting<T>> {
        let mut out = Vec::new();
        for f in self.folders.values_mut() {
            if f.holder.as_ref().is_some_and(|h| h.lane == lane) {
                f.holder = None;
                out.extend(next(f, now));
            }
        }
        self.folders
            .retain(|_, f| f.holder.is_some() || !f.waiting.is_empty());
        out
    }

    /// `participant.next` for the folder where `lane` waits: its holder lets go now.
    pub(crate) fn next_for(&mut self, lane: &str, now: Instant) -> Vec<Waiting<T>> {
        match self.waiting_for(lane).map(str::to_owned) {
            Some(holder) => self.release(&holder, now),
            None => Vec::new(),
        }
    }

    /// Holders older than [`SAME_FOLDER_WAIT`] let go.
    pub(crate) fn expired(&mut self, now: Instant) -> Vec<Waiting<T>> {
        let old: Vec<String> = self
            .folders
            .values()
            .filter_map(|f| f.holder.as_ref())
            .filter(|h| now.saturating_duration_since(h.since) >= SAME_FOLDER_WAIT)
            .map(|h| h.lane.clone())
            .collect();
        old.into_iter()
            .flat_map(|l| self.release(&l, now))
            .collect()
    }

    /// `lane` ended: what waited for it is handed back as failed (first), and its folders go
    /// to the next ones (second).
    pub(crate) fn drop_lane(
        &mut self,
        lane: &str,
        now: Instant,
    ) -> (Vec<Waiting<T>>, Vec<Waiting<T>>) {
        let mut failed = Vec::new();
        for f in self.folders.values_mut() {
            let (gone, keep): (VecDeque<_>, VecDeque<_>) =
                f.waiting.drain(..).partition(|w| w.lane == lane);
            f.waiting = keep;
            failed.extend(gone);
        }
        let next = self.release(lane, now);
        (failed, next)
    }

    /// The emergency lock or a history lock: everything that waits is handed back to fail, but
    /// every holder stays. Its lane still runs (a lock does not end it), so a later message to
    /// another lane in that folder still waits until it is idle, `participant.next` or
    /// [`SAME_FOLDER_WAIT`] (SEC-TALK-09).
    pub(crate) fn clear_waiting(&mut self) -> Vec<Waiting<T>> {
        let out: Vec<Waiting<T>> = self
            .folders
            .values_mut()
            .flat_map(|f| f.waiting.drain(..))
            .collect();
        self.folders.retain(|_, f| f.holder.is_some());
        out
    }

    /// Everything, holders too (every lane ends: a root change): what waits is handed back to
    /// fail.
    pub(crate) fn clear(&mut self) -> Vec<Waiting<T>> {
        self.folders
            .drain()
            .flat_map(|(_, f)| f.waiting.into_iter())
            .collect()
    }
}

/// The first waiting delivery of a free folder, which then holds it. Several in a row for the
/// same lane go together (its own queue keeps their order).
fn next<T>(f: &mut Folder<T>, now: Instant) -> Vec<Waiting<T>> {
    let Some(first) = f.waiting.pop_front() else {
        return Vec::new();
    };
    f.holder = Some(Hold {
        lane: first.lane.clone(),
        since: now,
    });
    let mut out = vec![first];
    while f.waiting.front().is_some_and(|w| w.lane == out[0].lane) {
        out.extend(f.waiting.pop_front());
    }
    out
}
