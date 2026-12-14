//! What the AI rooms need from the conversation history (`bridge_storage::history`, S7), as a
//! trait so the sequencer and the replay can be tested with a fake one (fault injection, damaged
//! rows, held commits) and keep working, fail closed, when `history.db` could not be opened.

use std::collections::HashSet;

use bridge_storage::history::{
    AttachmentRecord, History, HistoryCheckpoint, HistoryError, HistoryEvent, ImagePart,
    NewAttachment, NewEvent, NewImage, Page, RangeFrame,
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
    /// The room's events deleted and `events` appended in one transaction
    /// ([`History::clear_room_with`]): both or neither. The first event's sequence.
    fn clear_room_with(
        &self,
        room: String,
        events: Vec<NewEvent>,
    ) -> BoxFut<Result<u64, HistoryError>>;
    /// A commit that stores nothing: whether appends work now ([`History::probe`]).
    fn probe(&self) -> BoxFut<Result<(), HistoryError>>;
    /// Rooms that have events ([`History::room_ids`]).
    fn room_ids(&self) -> BoxFut<Result<Vec<String>, HistoryError>>;
    /// The AI talk group's page over several rooms (the group and its lanes, G8a
    /// `History::page_rooms`): **newest first**, `limit` 1..=100, and whether older ones exist.
    /// Room floors are not applied. Default: unavailable (fail closed).
    fn page_rooms(
        &self,
        _rooms: Vec<String>,
        _before_seq: Option<u64>,
        _limit: usize,
    ) -> BoxFut<Result<(Vec<HistoryEvent>, bool), HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// The newest `limit` (1..=50) events of several rooms, oldest first (G8a
    /// `History::recent_rooms`): the AI talk group's snapshot. Default: unavailable.
    fn recent_rooms(
        &self,
        _rooms: Vec<String>,
        _limit: usize,
    ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// Store an image an agent posted ([`History::put_image`]): sealed, before its event.
    /// Default: unavailable (fail closed).
    fn put_image(&self, _image: NewImage) -> BoxFut<Result<u64, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// Delete a stored image of `room` whose event was never sent ([`History::delete_image`]).
    /// Default: unavailable.
    fn delete_image(&self, _room: String, _image_id: String) -> BoxFut<Result<bool, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// One part of a stored image of `room` ([`History::image_part`]); `None`: no such image
    /// in that room. Default: unavailable.
    fn image_part(
        &self,
        _room: String,
        _image_id: String,
        _part: u32,
    ) -> BoxFut<Result<Option<ImagePart>, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// Index an attachment the Bridge placed in a room folder ([`History::put_attachment`]):
    /// sealed, before the `message.user` naming it. Default: unavailable (fail closed).
    fn put_attachment(&self, _a: NewAttachment) -> BoxFut<Result<(), HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// An attachment of `room` ([`History::attachment`]); `None`: not in that room.
    /// Default: unavailable.
    fn attachment(
        &self,
        _room: String,
        _id: String,
    ) -> BoxFut<Result<Option<AttachmentRecord>, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// The thumbnail of an attachment of `room` ([`History::attachment_thumb`]). Default:
    /// unavailable.
    fn attachment_thumb(
        &self,
        _room: String,
        _id: String,
    ) -> BoxFut<Result<Option<Vec<u8>>, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
    /// Delete an attachment row of `room` whose message was never sent
    /// ([`History::delete_attachment`]). Default: unavailable.
    fn delete_attachment(&self, _room: String, _id: String) -> BoxFut<Result<bool, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }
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

    fn clear_room_with(
        &self,
        room: String,
        events: Vec<NewEvent>,
    ) -> BoxFut<Result<u64, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.clear_room_with(&room, events).await })
    }

    fn probe(&self) -> BoxFut<Result<(), HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.probe().await })
    }

    fn room_ids(&self) -> BoxFut<Result<Vec<String>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.room_ids().await })
    }

    fn page_rooms(
        &self,
        rooms: Vec<String>,
        before_seq: Option<u64>,
        limit: usize,
    ) -> BoxFut<Result<(Vec<HistoryEvent>, bool), HistoryError>> {
        let h = self.clone();
        Box::pin(async move {
            let refs: Vec<&str> = rooms.iter().map(String::as_str).collect();
            h.page_rooms(&refs, before_seq, limit).await
        })
    }

    fn recent_rooms(
        &self,
        rooms: Vec<String>,
        limit: usize,
    ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move {
            let refs: Vec<&str> = rooms.iter().map(String::as_str).collect();
            h.recent_rooms(&refs, limit).await
        })
    }

    fn put_image(&self, image: NewImage) -> BoxFut<Result<u64, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.put_image(image).await })
    }

    fn delete_image(&self, room: String, image_id: String) -> BoxFut<Result<bool, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.delete_image(&room, &image_id).await })
    }

    fn image_part(
        &self,
        room: String,
        image_id: String,
        part: u32,
    ) -> BoxFut<Result<Option<ImagePart>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.image_part(&room, &image_id, part).await })
    }

    fn put_attachment(&self, a: NewAttachment) -> BoxFut<Result<(), HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.put_attachment(a).await })
    }

    fn attachment(
        &self,
        room: String,
        id: String,
    ) -> BoxFut<Result<Option<AttachmentRecord>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.attachment(&room, &id).await })
    }

    fn attachment_thumb(
        &self,
        room: String,
        id: String,
    ) -> BoxFut<Result<Option<Vec<u8>>, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.attachment_thumb(&room, &id).await })
    }

    fn delete_attachment(&self, room: String, id: String) -> BoxFut<Result<bool, HistoryError>> {
        let h = self.clone();
        Box::pin(async move { h.delete_attachment(&room, &id).await })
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

    fn clear_room_with(&self, _: String, _: Vec<NewEvent>) -> BoxFut<Result<u64, HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }

    fn probe(&self) -> BoxFut<Result<(), HistoryError>> {
        Box::pin(async { Err(stopped()) })
    }

    fn room_ids(&self) -> BoxFut<Result<Vec<String>, HistoryError>> {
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
        HistoryCheckpoint, HistoryEpoch, HistoryError, HistoryEvent, IMAGE_PART_BYTES, ImagePart,
        AttachmentRecord, MAX_FRAME_BYTES, NewAttachment, NewEvent, NewImage, Page, RangeFrame,
        is_persistent_kind,
    };
    use tokio::sync::Notify;

    use super::{BoxFut, EventLog};

    #[derive(Default)]
    pub(crate) struct State {
        pub events: Vec<HistoryEvent>,
        /// Stored images by id (`put_image`); a room's clear drops its own.
        pub images: BTreeMap<String, NewImage>,
        /// Indexed attachments by id (`put_attachment`); a room's clear drops its own.
        pub attachments: BTreeMap<String, NewAttachment>,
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
        /// Appends (and probes) wait for this (a commit that takes its time) while `hold` is set.
        pub hold: AtomicBool,
        pub release: Notify,
        /// Concurrent reads seen (the most at once).
        pub reads: Mutex<(usize, usize)>,
        /// Appends of these rooms fail (`NotSaved`), the others of the same call go through.
        pub fail_rooms: Mutex<HashSet<String>>,
        /// Once set, the first append in which some event fails sets `hold` before it answers
        /// (the appends after it wait): the state right after that batch can be looked at.
        pub hold_after_failure: AtomicBool,
        /// `page`, `range` and `replay_complete` wait for `read_release` while this is set (a
        /// slow history).
        pub hold_reads: AtomicBool,
        pub read_release: Notify,
        /// `clear_room` fails while set.
        pub fail_clear: AtomicBool,
        /// Probes asked for.
        pub probes: std::sync::atomic::AtomicUsize,
        /// `append_many` calls begun (before they wait for `hold`).
        pub appends_started: std::sync::atomic::AtomicUsize,
        /// `clear_room_with` calls begun (before they wait for `hold`).
        pub clears_started: std::sync::atomic::AtomicUsize,
        /// Runs once, on the state, when the next `range` is read (a trim during a replay).
        #[allow(clippy::type_complexity)]
        pub on_range: Mutex<Option<Box<dyn FnOnce(&mut State) + Send>>>,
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

        /// Let held appends (and probes) go on.
        pub(crate) fn release_hold(&self) {
            self.hold.store(false, Ordering::SeqCst);
            self.release.notify_waiters();
        }

        /// Let held reads go on.
        pub(crate) fn release_reads(&self) {
            self.hold_reads.store(false, Ordering::SeqCst);
            self.read_release.notify_waiters();
        }

        async fn wait_writes(&self) {
            while self.hold.load(Ordering::SeqCst) {
                let notified = self.release.notified();
                if !self.hold.load(Ordering::SeqCst) {
                    break;
                }
                notified.await;
            }
        }

        async fn wait_reads(&self) {
            while self.hold_reads.load(Ordering::SeqCst) {
                let notified = self.read_release.notified();
                if !self.hold_reads.load(Ordering::SeqCst) {
                    break;
                }
                notified.await;
            }
        }
    }

    /// Ends a read (counted in `reads`) also when its future is dropped while it waits.
    struct Reading<'a>(&'a MemLog);

    impl<'a> Reading<'a> {
        fn new(log: &'a MemLog) -> Self {
            log.read_start();
            Self(log)
        }
    }

    impl Drop for Reading<'_> {
        fn drop(&mut self) {
            self.0.read_end();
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
                me.appends_started.fetch_add(1, Ordering::SeqCst);
                me.wait_writes().await;
                let failing = me.fail_rooms.lock().unwrap().clone();
                let mut s = me.state.lock().unwrap();
                let results: Vec<Result<u64, HistoryError>> = events
                    .into_iter()
                    .map(|e| {
                        if !is_persistent_kind(&e.kind) {
                            return Err(HistoryError::Refused("kind is not persistent"));
                        }
                        if me.fail.load(Ordering::SeqCst) || failing.contains(&e.room_id) {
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
                    .collect();
                if results.iter().any(Result::is_err)
                    && me.hold_after_failure.swap(false, Ordering::SeqCst)
                {
                    me.hold.store(true, Ordering::SeqCst);
                }
                results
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
                let reading = Reading::new(&me);
                me.wait_reads().await;
                tokio::task::yield_now().await;
                let hook = me.on_range.lock().unwrap().take();
                let mut s = me.state.lock().unwrap();
                if let Some(f) = hook {
                    f(&mut s);
                }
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
                drop(reading);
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
                let reading = Reading::new(&me);
                me.wait_reads().await;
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
                drop(reading);
                out
            })
        }

        fn replay_complete(&self, after_seq: u64, rooms: HashSet<String>) -> BoxFut<bool> {
            let me = self.clone();
            Box::pin(async move {
                me.wait_reads().await;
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
                if me.fail_clear.load(Ordering::SeqCst) {
                    return Err(HistoryError::NotSaved("injected".into()));
                }
                let mut s = me.state.lock().unwrap();
                s.events.retain(|e| e.room_id != room);
                s.images.retain(|_, i| i.room_id != room);
                s.attachments.retain(|_, a| a.record.room_id != room);
                let first = s.last + 1;
                s.floors.insert(room, first);
                Ok(first)
            })
        }

        /// As the real one: one step, both or neither. Waits while `hold` is set (a commit that
        /// takes its time); `fail_clear` fails it with nothing changed.
        fn clear_room_with(
            &self,
            room: String,
            events: Vec<NewEvent>,
        ) -> BoxFut<Result<u64, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                me.clears_started.fetch_add(1, Ordering::SeqCst);
                me.wait_writes().await;
                if me.fail_clear.load(Ordering::SeqCst) || me.fail.load(Ordering::SeqCst) {
                    return Err(HistoryError::NotSaved("injected".into()));
                }
                let mut s = me.state.lock().unwrap();
                s.events.retain(|e| e.room_id != room);
                s.images.retain(|_, i| i.room_id != room);
                s.attachments.retain(|_, a| a.record.room_id != room);
                let first = s.last + 1;
                s.floors.insert(room, first);
                for e in events {
                    s.last += 1;
                    let seq = s.last;
                    s.events.push(HistoryEvent {
                        seq,
                        room_id: e.room_id,
                        kind: e.kind,
                        redacted: e.redacted,
                        body: e.body,
                    });
                }
                Ok(first)
            })
        }

        fn probe(&self) -> BoxFut<Result<(), HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                me.probes.fetch_add(1, Ordering::SeqCst);
                me.wait_writes().await;
                if me.fail.load(Ordering::SeqCst) {
                    return Err(HistoryError::NotSaved("injected".into()));
                }
                Ok(())
            })
        }

        fn room_ids(&self) -> BoxFut<Result<Vec<String>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                let ids: BTreeSet<String> = s.events.iter().map(|e| e.room_id.clone()).collect();
                Ok(ids.into_iter().collect())
            })
        }

        /// As the real one (G8a): the set's events before `before_seq`, newest first, at most
        /// `limit`, and whether older ones exist. A damaged row in the page fails it.
        fn page_rooms(
            &self,
            rooms: Vec<String>,
            before_seq: Option<u64>,
            limit: usize,
        ) -> BoxFut<Result<(Vec<HistoryEvent>, bool), HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let reading = Reading::new(&me);
                me.wait_reads().await;
                tokio::task::yield_now().await;
                let s = me.state.lock().unwrap();
                let all: Vec<&HistoryEvent> = s
                    .events
                    .iter()
                    .rev()
                    .filter(|e| rooms.contains(&e.room_id) && before_seq.is_none_or(|b| e.seq < b))
                    .collect();
                let more = all.len() > limit;
                let page: Vec<HistoryEvent> = all.into_iter().take(limit).cloned().collect();
                let out = if page.iter().any(|e| s.corrupt.contains(&e.seq)) {
                    Err(HistoryError::Corrupt("injected".into()))
                } else {
                    Ok((page, more))
                };
                drop(s);
                drop(reading);
                out
            })
        }

        /// As the real one (G8a): the set's newest `limit` events, oldest first. A damaged row
        /// among them fails it.
        fn recent_rooms(
            &self,
            rooms: Vec<String>,
            limit: usize,
        ) -> BoxFut<Result<Vec<HistoryEvent>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let reading = Reading::new(&me);
                me.wait_reads().await;
                tokio::task::yield_now().await;
                let s = me.state.lock().unwrap();
                let mut out: Vec<HistoryEvent> = s
                    .events
                    .iter()
                    .rev()
                    .filter(|e| rooms.contains(&e.room_id))
                    .take(limit)
                    .cloned()
                    .collect();
                let corrupt = out.iter().any(|e| s.corrupt.contains(&e.seq));
                drop(s);
                drop(reading);
                if corrupt {
                    return Err(HistoryError::Corrupt("injected".into()));
                }
                out.reverse();
                Ok(out)
            })
        }

        /// As the real one: refused while appends fail, else kept (no limits here).
        fn put_image(&self, image: NewImage) -> BoxFut<Result<u64, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                if me.fail.load(Ordering::SeqCst) {
                    return Err(HistoryError::NotSaved("injected".into()));
                }
                let mut s = me.state.lock().unwrap();
                if s.images.contains_key(&image.image_id) {
                    return Err(HistoryError::Refused("the image id is taken"));
                }
                s.images.insert(image.image_id.clone(), image);
                Ok(0)
            })
        }

        /// As the real one: only an image of that room goes.
        fn delete_image(
            &self,
            room: String,
            image_id: String,
        ) -> BoxFut<Result<bool, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let mut s = me.state.lock().unwrap();
                if s.images.get(&image_id).is_some_and(|i| i.room_id == room) {
                    s.images.remove(&image_id);
                    return Ok(true);
                }
                Ok(false)
            })
        }

        fn image_part(
            &self,
            room: String,
            image_id: String,
            part: u32,
        ) -> BoxFut<Result<Option<ImagePart>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                let Some(i) = s.images.get(&image_id).filter(|i| i.room_id == room) else {
                    return Ok(None);
                };
                let parts = i.bytes.len().div_ceil(IMAGE_PART_BYTES) as u32;
                let Some(data) = i.bytes.chunks(IMAGE_PART_BYTES).nth(part as usize) else {
                    return Err(HistoryError::Refused("no such part"));
                };
                Ok(Some(ImagePart {
                    mime: i.mime.clone(),
                    bytes: i.bytes.len() as u64,
                    parts,
                    part,
                    data: data.to_vec(),
                }))
            })
        }

        /// As the real one: refused while appends fail or for a taken id, else kept.
        fn put_attachment(&self, a: NewAttachment) -> BoxFut<Result<(), HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                if me.fail.load(Ordering::SeqCst) {
                    return Err(HistoryError::NotSaved("injected".into()));
                }
                let mut s = me.state.lock().unwrap();
                if s.attachments.contains_key(&a.record.attachment_id) {
                    return Err(HistoryError::Refused("the attachment id is taken"));
                }
                let mut a = a;
                a.record.thumb = a.thumb.is_some();
                s.attachments.insert(a.record.attachment_id.clone(), a);
                Ok(())
            })
        }

        fn attachment(
            &self,
            room: String,
            id: String,
        ) -> BoxFut<Result<Option<AttachmentRecord>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                Ok(s.attachments
                    .get(&id)
                    .filter(|a| a.record.room_id == room)
                    .map(|a| a.record.clone()))
            })
        }

        fn attachment_thumb(
            &self,
            room: String,
            id: String,
        ) -> BoxFut<Result<Option<Vec<u8>>, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let s = me.state.lock().unwrap();
                Ok(s.attachments
                    .get(&id)
                    .filter(|a| a.record.room_id == room)
                    .and_then(|a| a.thumb.clone()))
            })
        }

        fn delete_attachment(
            &self,
            room: String,
            id: String,
        ) -> BoxFut<Result<bool, HistoryError>> {
            let me = self.clone();
            Box::pin(async move {
                let mut s = me.state.lock().unwrap();
                if s.attachments.get(&id).is_some_and(|a| a.record.room_id == room) {
                    s.attachments.remove(&id);
                    return Ok(true);
                }
                Ok(false)
            })
        }
    }
}
