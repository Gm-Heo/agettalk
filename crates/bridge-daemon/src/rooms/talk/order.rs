//! Same-folder order (SEC-TALK-09, design §6): several agents that work in one folder get one
//! message one after another, in target order. The next one's input goes when the one before
//! is `idle`, after [`SAME_FOLDER_WAIT`], or on the owner's `participant.next`, or when the one
//! before ends. Pure: the caller delivers what is handed back.
//!
//! P1 has no `readOnly` pairing and no "parallel allowed" setting: every lane in one folder
//! waits its turn. A lane that holds its folder gets its own next delivery at once only if that
//! one [`Waiting::joins`] (a raw CLI command or secret: its lane's own queue keeps the order);
//! any other (a relay step, a single `@x` message) waits like the others, so the lane answers
//! its current message fully first (design §6.1).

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
    /// Input: it may go at once to its lane while that lane holds the folder (its turn is
    /// open), behind it in the lane's own queue.
    pub(crate) joins: bool,
    /// Output: it went to a lane that held the folder already ([`Self::joins`]): it does not
    /// own the folder, so its failure must not let the folder go (the open turn is not its).
    pub(crate) joined: bool,
}

impl<T> Waiting<T> {
    pub(crate) fn new(lane: String, group_message_id: String, item: T, joins: bool) -> Self {
        Self {
            lane,
            group_message_id,
            item,
            joins,
            joined: false,
        }
    }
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
    pub(crate) fn offer(&mut self, cwd: &str, mut w: Waiting<T>, now: Instant) -> Offer<T> {
        if self.full(cwd, &w.lane, w.joins) {
            return Offer::Full(w);
        }
        let f = self.folders.entry(cwd.to_owned()).or_default();
        match &f.holder {
            // The holder itself gets a joining delivery at once (its own queue keeps the
            // order); the open turn stays the one it was.
            Some(h) if h.lane == w.lane && w.joins => {
                w.joined = true;
                Offer::Go(w)
            }
            // Anything else waits while the folder is held, the holder's own next message too:
            // it answers the current one fully first.
            Some(_) => {
                f.waiting.push_back(w);
                Offer::Waits
            }
            None => {
                f.holder = Some(Hold {
                    lane: w.lane.clone(),
                    since: now,
                });
                w.joined = false;
                Offer::Go(w)
            }
        }
    }

    /// A step put in right after the folder's holder (design §6.2: an agent's ask, its answer
    /// back): first in line behind the turn under way, or at once when nobody holds the folder.
    /// Never [`Offer::Full`]: the caller bounds what it puts in (one open ask per agent; a new
    /// ask is checked with [`Self::full`] first). A step handed back [`Offer::Go`] holds the
    /// folder from now on: one that is then not written must be released.
    pub(crate) fn offer_front(&mut self, cwd: &str, mut w: Waiting<T>, now: Instant) -> Offer<T> {
        let f = self.folders.entry(cwd.to_owned()).or_default();
        if f.holder.is_some() {
            w.joined = false;
            f.waiting.push_front(w);
            return Offer::Waits;
        }
        f.holder = Some(Hold {
            lane: w.lane.clone(),
            since: now,
        });
        w.joined = false;
        Offer::Go(w)
    }

    /// Whether `lane` holds a folder now (its turn is open).
    pub(crate) fn holds(&self, lane: &str) -> bool {
        self.folders
            .values()
            .any(|f| f.holder.as_ref().is_some_and(|h| h.lane == lane))
    }

    /// Whether a delivery to `lane` in `cwd` would have to wait behind
    /// [`MAX_WAITING_PER_FOLDER`] others (refuse it then). The holder's own joining delivery
    /// (`joins`) never waits, so it is never full for it.
    pub(crate) fn full(&self, cwd: &str, lane: &str, joins: bool) -> bool {
        self.folders.get(cwd).is_some_and(|f| {
            f.holder
                .as_ref()
                .is_some_and(|h| !(h.lane == lane && joins))
                && f.waiting.len() >= MAX_WAITING_PER_FOLDER
        })
    }

    /// The lane `lane` waits for in its folder (the holder: possibly `lane` itself, whose next
    /// message waits for its current turn), if it waits.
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

    /// The first delivery to `lane` that `pred` takes and that waits in a folder, with that
    /// folder's holder (`None`: nobody holds it, a moment between a release and the next).
    pub(crate) fn find_waiting(
        &self,
        lane: &str,
        pred: impl Fn(&Waiting<T>) -> bool,
    ) -> Option<(&Waiting<T>, Option<&str>)> {
        self.folders.values().find_map(|f| {
            f.waiting
                .iter()
                .find(|w| w.lane == lane && pred(w))
                .map(|w| (w, f.holder.as_ref().map(|h| h.lane.as_str())))
        })
    }

    /// The owner's "바로 전달" (`participant.next{groupMessageId}`, 2026-12-17): the first
    /// delivery to `lane` that `pred` takes leaves its folder's queue to go now, the others keep
    /// their places. To the folder's holder itself it joins the open turn ([`Waiting::joined`]:
    /// that turn still holds the folder until the lane settles); otherwise `lane` holds the
    /// folder from now on (the caller ended the earlier holder's turn first) and what else
    /// waits there waits for it. Never handed back twice: a later release cannot find it.
    pub(crate) fn take_now(
        &mut self,
        lane: &str,
        pred: impl Fn(&Waiting<T>) -> bool,
        now: Instant,
    ) -> Option<Waiting<T>> {
        let f = self
            .folders
            .values_mut()
            .find(|f| f.waiting.iter().any(|w| w.lane == lane && pred(w)))?;
        let i = f.waiting.iter().position(|w| w.lane == lane && pred(w))?;
        let mut w = f.waiting.remove(i)?;
        if f.holder.as_ref().is_some_and(|h| h.lane == lane) {
            w.joined = true;
        } else {
            f.holder = Some(Hold {
                lane: lane.to_owned(),
                since: now,
            });
            w.joined = false;
        }
        Some(w)
    }

    /// Holders older than [`SAME_FOLDER_WAIT`] let go, except those `timed(lane)` says are
    /// timed by their lane's own estimate (a turn that runs until it settles, `no_reply`,
    /// the owner or its lane's end; no time limit since 2026-12-14). What is handed back, with
    /// the lanes that let go.
    #[cfg(test)]
    pub(crate) fn expired(
        &mut self,
        now: Instant,
        timed: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<Waiting<T>>) {
        let old = self.stale(now, timed);
        let next = old.iter().flat_map(|l| self.release(l, now)).collect();
        (old, next)
    }

    /// The holders [`Self::expired`] lets go, without letting go yet: the caller ends their
    /// turns first (which may put a step in right behind them) and then [`Self::release`]s.
    pub(crate) fn stale(&self, now: Instant, timed: impl Fn(&str) -> bool) -> Vec<String> {
        self.folders
            .values()
            .filter_map(|f| f.holder.as_ref())
            .filter(|h| now.saturating_duration_since(h.since) >= SAME_FOLDER_WAIT)
            .filter(|h| !timed(&h.lane))
            .map(|h| h.lane.clone())
            .collect()
    }

    /// A new message to the room of folder `cwd` (design §6.1 "이어 답하기"): every delivery
    /// that waits there and `pred` takes is handed back (the caller fails it `superseded`); the
    /// holder keeps its turn (the lane that answers now finishes).
    pub(crate) fn cancel_waiting(
        &mut self,
        cwd: &str,
        pred: impl Fn(&Waiting<T>) -> bool,
    ) -> Vec<Waiting<T>> {
        let Some(f) = self.folders.get_mut(cwd) else {
            return Vec::new();
        };
        let (gone, keep): (VecDeque<_>, VecDeque<_>) = f.waiting.drain(..).partition(|w| pred(w));
        f.waiting = keep;
        self.folders
            .retain(|_, f| f.holder.is_some() || !f.waiting.is_empty());
        gone.into_iter().collect()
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

/// The first waiting delivery of a free folder, which then holds it. Joining ones for the same
/// lane right behind it go too (its own queue keeps their order); a non-joining one waits for
/// the turn just started.
fn next<T>(f: &mut Folder<T>, now: Instant) -> Vec<Waiting<T>> {
    let Some(mut first) = f.waiting.pop_front() else {
        return Vec::new();
    };
    f.holder = Some(Hold {
        lane: first.lane.clone(),
        since: now,
    });
    first.joined = false;
    let mut out = vec![first];
    while f
        .waiting
        .front()
        .is_some_and(|w| w.lane == out[0].lane && w.joins)
    {
        if let Some(mut w) = f.waiting.pop_front() {
            w.joined = true;
            out.push(w);
        }
    }
    out
}
