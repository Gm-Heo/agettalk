//! What the AI rooms need from the conversation history (`bridge_storage::history`, S7), as a
//! trait so the sequencer and the replay can be tested with a fake one (fault injection, damaged
//! rows, held commits) and keep working, fail closed, when `history.db` could not be opened.

use std::collections::HashSet;

use bridge_storage::history::{
    History, HistoryCheckpoint, HistoryError, HistoryEvent, NewEvent, Page, RangeFrame,
};

use super::BoxFut;

/// The history as the AI rooms use it. See [`History`] for what each call means; in short:
/// `append_many` answers once the commit is on disk (only then may an event be sent), `range`
/// leaves damaged rooms out and names them, `replay_complete` is `false` whenever in doubt.
pub(crate) trait EventLog: Send + Sync {
    /// The epoch and the last committed sequence; `None`: no history (nothing is ever stored).
    fn progress(&self) -> Option<HistoryCheckpoint>;
    fn append_many(&self, events: Vec<NewEvent>) -> BoxFut<Vec<Result<u64, HistoryError>>>;
    fn range(
        &self,
        after_seq: u64,
        up_to_seq: u64,
        rooms: HashSet<String>,
    ) -> BoxFut<Result<RangeFrame, HistoryError>>;
    fn page(
        &self,
        room: String,
        before_seq: Option<u64>,
        limit: usize,
    ) -> BoxFut<Result<Page, HistoryError>>;
    fn replay_complete(&self, after_seq: u64, rooms: HashSet<String>) -> BoxFut<bool>;
    fn room_tail(
        &self,
        room: String,
        kinds: &'static [&'static str],
        n: usize,
    ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>>;
    fn clear_room(&self, room: String) -> BoxFut<Result<u64, HistoryError>>;
}

impl EventLog for History {
    fn progress(&self) -> Option<HistoryCheckpoint> {
        History::progress(self)
    }

    fn append_many(&self, events: Vec<NewEvent>) -> BoxFut<Vec<Result<u64, HistoryError>>> {
        let h = self.clone();
        Box::pin(async move { h.append_many(events).await })
    }

    fn range(
        &self,
        after_seq: u64,
        up_to_seq: u64,
        rooms: HashSet<String>,
    ) -> BoxFut<Result<RangeFrame, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.range(after_seq, up_to_seq, rooms).await })
    }

    fn page(
        &self,
        room: String,
        before_seq: Option<u64>,
        limit: usize,
    ) -> BoxFut<Result<Page, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.page(&room, before_seq, limit).await })
    }

    fn replay_complete(&self, after_seq: u64, rooms: HashSet<String>) -> BoxFut<bool> {
        let h = self.clone();
        Box::pin(async move { h.replay_complete(after_seq, &rooms).await })
    }

    fn room_tail(
        &self,
        room: String,
        kinds: &'static [&'static str],
        n: usize,
    ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.room_tail(&room, kinds, n).await })
    }

    fn clear_room(&self, room: String) -> BoxFut<Result<u64, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.clear_room(&room).await })
    }
}

/// `history.db` could not be opened: every append fails (the rooms' input locks, fail closed,
/// `history.unavailable`), every read fails, every sync is a snapshot.
pub(crate) struct Unavailable;

fn stopped() -> HistoryError {
    HistoryError::Stopped("the conversation history is not available".into())
}

impl EventLog for Unavailable {
    fn progress(&self) -> Option<HistoryCheckpoint> {
        None
    }

    fn append_many(&self, events: Vec<NewEvent>) -> BoxFut<Vec<Result<u64, HistoryError>>> {
        let n = events.len();
        Box::pin(async move { (0..n).map(|_| Err(stopped())).collect() })
    }

    fn range(
        &self,
        _: u64,
        _: u64,
        _: HashSet<String>,
    ) -> BoxFut<Result<RangeFrame, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }

    fn page(&self, _: String, _: Option<u64>, _: usize) -> BoxFut<Result<Page, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }

    fn replay_complete(&self, _: u64, _: HashSet<String>) -> BoxFut<bool> {
        Box::pin(async { false })
    }

    fn room_tail(
        &self,
        _: String,
        _: &'static [&'static str],
        _: usize,
    ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }

    fn clear_room(&self, _: String) -> BoxFut<Result<u64, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
}

/// An in-memory history for tests, with the semantics of [`History`] that the AI rooms rely on
/// (commit before answer, floors, `ahead`, damaged rooms) and ways to make it fail.
#[cfg(test)]
pub(crate) mod mem {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use bridge_storage::history::{
        HistoryCheckpoint, HistoryEpoch, HistoryError, HistoryEvent, MAX_FRAME_BYTES, NewEvent,
        Page, RangeFrame, is_persistent_kind,
    };
    use tokio::sync::Notify;

    use super::{BoxFut, EventLog};

    #[derive(Default)]
    pub(crate) struct State {
        pub events: Vec<HistoryEvent>,
        pub last: u64,
        pub oldest: u64,
        pub floors: BTreeMap<String, u64>,
        /// Sequence numbers whose row "fails its seal".
        pub corrupt: BTreeSet<u64>,
        pub epoch: [u8; 16],
    }

    #[derive(Default)]
    pub(crate) struct MemLog {
        pub state: Mutex<State>,
        /// Appends fail (`NotSaved`) while set.
        pub fail: AtomicBool,
        /// Appends wait for this (a commit that takes its time) while `hold` is set.
        pub hold: AtomicBool,
        pub release: Notify,
        /// Concurrent reads seen (the most at once).
        pub reads: Mutex<(usize, usize)>,
    }

    impl MemLog {
        pub(crate) fn new() -> Arc<Self> {
            let log = Arc::new(Self::default());
            {
                let mut s = log.state.lock().unwrap();
                s.epoch = [7; 16];
                s.oldest = 1;
            }
            log
        }

        pub(crate) fn epoch_hex(&self) -> String {
            HistoryEpoch::from_bytes(self.state.lock().unwrap().epoch).to_hex()
        }

        pub(crate) fn events(&self) -> Vec<HistoryEvent> {
            self.state.lock().unwrap().events.clone()
        }

        pub(crate) fn last(&self) -> u64 {
            self.state.lock().unwrap().last
        }

        fn read_start(&self) {
            let mut r = self.reads.lock().unwrap();
            r.0 += 1;
            r.1 = r.1.max(r.0);
        }

        fn read_end(&self) {
            self.reads.lock().unwrap().0 -= 1;
        }
    }

    fn floor(s: &State, room: &str) -> u64 {
        s.oldest.max(s.floors.get(room).copied().unwrap_or(0))
    }

    impl EventLog for Arc<MemLog> {
        fn progress(&self) -> Option<HistoryCheckpoint> {
            let s = self.state.lock().unwrap();
            Some(HistoryCheckpoint {
                epoch: HistoryEpoch::from_bytes(s.epoch),
                seq: s.last,
            })
        }

        fn append_many(&self, events: Vec<NewEvent>) -> BoxFut<Vec<Result<u64, HistoryError>>> {
            let me = self.clone();
            Box::pin(async move {
                while me.hold.load(Ordering::SeqCst) {
                    let notified = me.release.notified();
                    if !me.hold.load(Ordering::SeqCst) {
                        break;
                    }
                    notified.await;
                }
                let mut s = me.state.lock().unwrap();
                events
                    .into_iter()
                    .map(|e| {
                        if !is_persistent_kind(&e.kind) {
                            return Err(HistoryError::Refused("kind is not persistent"));
                        }
                        if me.fail.load(Ordering::SeqCst) {
                            return Err(HistoryError::NotSaved("injected".into()));
                        }
                        s.last += 1;
                        let seq = s.last;
                        s.events.push(HistoryEvent {
                            seq,
                            room_id: e.room_id,
                            kind: e.kind,
                            redacted: e.redacted,
                            body: e.body,
                        });
                        Ok(seq)
                    })
                    .collect()
            })
        }

        fn range(
            &self,
            after_seq: u64,
            up_to_seq: u64,
            rooms: HashSet<String>,
        ) -> BoxFut<Result<RangeFrame, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                me.read_start();
                tokio::task::yield_now().await;
                let s = me.state.lock().unwrap();
                let mut frame = RangeFrame {
                    events: Vec::new(),
                    scanned_to: up_to_seq.min(s.last),
                    done: true,
                    ahead: after_seq > s.last,
                    damaged: BTreeSet::new(),
                };
                if !frame.ahead {
                    let mut bytes = 0;
                    for e in s
                        .events
                        .iter()
                        .filter(|e| e.seq > after_seq && e.seq <= up_to_seq)
                    {
                        if !rooms.contains(&e.room_id) || frame.damaged.contains(&e.room_id) {
                            continue;
                        }
                        if s.corrupt.contains(&e.seq) {
                            frame.events.retain(|x| x.room_id != e.room_id);
                            frame.damaged.insert(e.room_id.clone());
                            continue;
                        }
                        if bytes + e.frame_size() > MAX_FRAME_BYTES && !frame.events.is_empty() {
                            frame.scanned_to = e.seq - 1;
                            frame.done = false;
                            break;
                        }
                        bytes += e.frame_size();
                        frame.events.push(e.clone());
                    }
                }
                drop(s);
                me.read_end();
                Ok(frame)
            })
        }

        fn page(
            &self,
            room: String,
            before_seq: Option<u64>,
            limit: usize,
        ) -> BoxFut<Result<Page, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                me.read_start();
                tokio::task::yield_now().await;
                let s = me.state.lock().unwrap();
                let mut all: Vec<&HistoryEvent> = s
                    .events
                    .iter()
                    .filter(|e| e.room_id == room && before_seq.is_none_or(|b| e.seq < b))
                    .collect();
                let more = all.len() > limit;
                let from = all.len().saturating_sub(limit);
                all.drain(..from);
                let out = if all.iter().any(|e| s.corrupt.contains(&e.seq)) {
                    Err(HistoryError::Corrupt("injected".into()))
                } else {
                    Ok(Page {
                        events: all.into_iter().cloned().collect(),
                        more,
                    })
                };
                drop(s);
                me.read_end();
                out
            })
        }

        fn replay_complete(&self, after_seq: u64, rooms: HashSet<String>) -> BoxFut<bool> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                after_seq <= s.last
                    && after_seq + 1 >= s.oldest
                    && rooms.iter().all(|r| after_seq + 1 >= floor(&s, r))
            })
        }

        fn room_tail(
            &self,
            room: String,
            kinds: &'static [&'static str],
            n: usize,
        ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                let mut out: Vec<HistoryEvent> = s
                    .events
                    .iter()
                    .rev()
                    .filter(|e| e.room_id == room && kinds.contains(&e.kind.as_str()))
                    .take(n)
                    .cloned()
                    .collect();
                if out.iter().any(|e| s.corrupt.contains(&e.seq)) {
                    return Err(HistoryError::Corrupt("injected".into()));
                }
                out.reverse();
                Ok(out)
            })
        }

        fn clear_room(&self, room: String) -> BoxFut<Result<u64, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let mut s = me.state.lock().unwrap();
                s.events.retain(|e| e.room_id != room);
                let first = s.last + 1;
                s.floors.insert(room, first);
                Ok(first)
            })
        }
    }
}
