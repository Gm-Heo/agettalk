//! `history.db` tests. Real SQLCipher files in fresh private directories ([`TestRoot`]).

use std::fs;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bridge_security::update::Version;

use super::*;
use crate::test_support::TestRoot;

const MARKER: &str = "ZQXMARKER-history-body-81f3";
const ROOM_MARKER: &str = "room-ZQXROOM-5527";

pub(super) fn key() -> HistoryKey {
    HistoryKey::derive(&[7; KEY_LEN], [1; STORE_ID_LEN]).unwrap()
}

/// A private directory; the data directory below it does not exist yet.
pub(super) struct Dir {
    pub(super) data: PathBuf,
    _root: TestRoot,
}

impl Dir {
    pub(super) fn new() -> Self {
        let root = TestRoot::new();
        Self {
            data: root.data(),
            _root: root,
        }
    }

    pub(super) fn file(&self) -> PathBuf {
        self.data.join(HISTORY_FILE)
    }

    pub(super) fn opts(&self, cp: Option<HistoryCheckpoint>) -> HistoryOptions {
        HistoryOptions::new(self.data.clone(), key(), cp)
    }

    pub(super) async fn open(&self, cp: Option<HistoryCheckpoint>) -> (History, OpenReport) {
        History::open_with(self.opts(cp)).await.unwrap()
    }

    /// Edit the closed file behind the history's back, as someone with the SQLCipher key could.
    pub(super) fn raw<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        assert!(!side_file(&self.file(), "-wal").exists(), "not closed");
        let c = Connection::open(self.file()).unwrap();
        db::unlock(&c, &key().cipher).unwrap();
        let r = f(&c);
        c.close().map_err(|(_, e)| e).unwrap();
        r
    }
}

fn body(i: u64) -> Vec<u8> {
    format!(r#"{{"i":{i}}}"#).into_bytes()
}

fn ev(room: &str, i: u64) -> NewEvent {
    NewEvent::new(room, "message.output", body(i))
}

/// A body of exactly `len` bytes.
fn sized(len: usize) -> Vec<u8> {
    let mut b = br#"{"t":""#.to_vec();
    b.resize(len - 2, b'a');
    b.extend_from_slice(br#""}"#);
    b
}

fn seqs(events: &[HistoryEvent]) -> Vec<u64> {
    events.iter().map(|e| e.seq).collect()
}

fn rooms(names: &[&str]) -> HashSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

async fn append_all(h: &History, room: &str, from: u64, n: u64) -> Vec<u64> {
    let mut out = Vec::new();
    for i in from..from + n {
        out.push(h.append(ev(room, i)).await.unwrap());
    }
    out
}

/// A hook that fails at `point` while the switch is on.
pub(super) fn switch(point: HistoryFault) -> (Arc<AtomicBool>, HistoryFaultHook) {
    let on = Arc::new(AtomicBool::new(false));
    let o = on.clone();
    let hook: HistoryFaultHook = Arc::new(move |p| {
        if p == point && o.load(Ordering::SeqCst) {
            Err(io::Error::other("injected"))
        } else {
            Ok(())
        }
    });
    (on, hook)
}

// ------------------------------------------------------------------ key, epoch, checkpoint

#[test]
fn the_key_depends_on_the_store_key_and_id_and_is_never_printed() {
    let a = key();
    let b = HistoryKey::derive(&[8; KEY_LEN], [1; STORE_ID_LEN]).unwrap();
    let c = HistoryKey::derive(&[7; KEY_LEN], [2; STORE_ID_LEN]).unwrap();
    assert_eq!(*a.cipher, *key().cipher, "deterministic");
    assert_ne!(*a.cipher, *a.seal, "two separate keys");
    for other in [&b, &c] {
        assert_ne!(*a.cipher, *other.cipher);
        assert_ne!(*a.seal, *other.seal);
    }
    // Not the store key itself.
    assert_ne!(*a.cipher, [7; KEY_LEN]);
    assert_eq!(format!("{a:?}"), "HistoryKey(..)");
}

#[test]
fn epochs_and_checkpoint_records_round_trip_and_refuse_malformed_ones() {
    let e = HistoryEpoch::from_bytes([0xab; 16]);
    assert_eq!(e.to_hex(), "ab".repeat(16));
    assert_eq!(HistoryEpoch::from_hex(&e.to_hex()), Some(e));
    for bad in [
        "",
        "AB".repeat(16).as_str(),
        &"ab".repeat(15),
        &"zz".repeat(16),
    ] {
        assert_eq!(HistoryEpoch::from_hex(bad), None, "{bad}");
    }
    let cp = HistoryCheckpoint { epoch: e, seq: 42 };
    assert_eq!(HistoryCheckpointRow::of(&cp).checkpoint(), Some(cp));
    let too_big = HistoryCheckpointRow {
        epoch: e.to_hex(),
        seq: u64::MAX,
    };
    assert_eq!(too_big.checkpoint(), None);
}

// ------------------------------------------------------------------ sequence (SEC-SYNC-01)

#[tokio::test]
async fn the_sequence_goes_on_across_restarts_and_never_goes_back() {
    let d = Dir::new();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.reason, Some(NewEpochReason::Created));
    assert!(!rep.rolled_back);
    assert_eq!((rep.last_seq, rep.oldest_seq), (0, 1));
    assert_eq!(append_all(&h, "room-a", 1, 3).await, [1, 2, 3]);
    let cp = h.checkpoint().await.unwrap();
    assert_eq!(
        cp,
        HistoryCheckpoint {
            epoch: rep.epoch,
            seq: 3
        }
    );
    h.close().await.unwrap();
    assert!(
        !side_file(&d.file(), "-wal").exists(),
        "the WAL is folded in on close"
    );
    assert!(
        !side_file(&d.file(), "-shm").exists(),
        "exclusive locking has no -shm"
    );

    let (h, rep) = d.open(Some(cp)).await;
    assert_eq!(rep.reason, None);
    assert!(!rep.rolled_back);
    assert_eq!((rep.epoch, rep.last_seq), (cp.epoch, 3));
    assert_eq!(h.append(ev("room-a", 4)).await.unwrap(), 4);
    // Even with every event gone, the counter does not start over.
    h.clear_room("room-a").await.unwrap();
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    let (h, rep) = d.open(Some(cp)).await;
    assert_eq!(rep.reason, None);
    assert_eq!(h.append(ev("room-a", 5)).await.unwrap(), 5);
    h.close().await.unwrap();
    // Without a checkpoint the file is accepted as it is.
    let (h, rep) = d.open(None).await;
    assert_eq!((rep.reason, rep.last_seq), (None, 5));
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_failed_commit_is_returned_and_uses_no_sequence() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::BeforeCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    assert_eq!(h.append(ev("room-a", 1)).await.unwrap(), 1);
    on.store(true, Ordering::SeqCst);
    let e = h.append(ev("room-a", 99)).await.unwrap_err();
    assert!(matches!(e, HistoryError::NotSaved(_)), "{e:?}");
    assert!(e.nothing_written());
    // clear_room fails closed the same way, and keeps the events.
    let e = h.clear_room("room-a").await.unwrap_err();
    assert!(matches!(e, HistoryError::NotSaved(_)), "{e:?}");
    on.store(false, Ordering::SeqCst);
    assert_eq!(h.append(ev("room-a", 2)).await.unwrap(), 2, "seq not used");
    let page = h.page("room-a", None, 10).await.unwrap();
    assert_eq!(seqs(&page.events), [1, 2]);
    assert_eq!(page.events[1].body, body(2));
    assert_eq!(h.checkpoint().await.unwrap().seq, 2);
    h.close().await.unwrap();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.last_seq, 2);
    let page = h.page("room-a", None, 10).await.unwrap();
    assert_eq!(seqs(&page.events), [1, 2]);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_commit_of_unknown_outcome_stops_the_history() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::AfterCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    assert_eq!(h.append(ev("room-a", 1)).await.unwrap(), 1);
    on.store(true, Ordering::SeqCst);
    let e = h.append(ev("room-a", 2)).await.unwrap_err();
    assert!(matches!(e, HistoryError::Unknown(_)), "{e:?}");
    assert!(!e.nothing_written());
    on.store(false, Ordering::SeqCst);
    // Nothing more is written, but reads still work.
    let e = h.append(ev("room-a", 3)).await.unwrap_err();
    assert!(matches!(e, HistoryError::Stopped(_)), "{e:?}");
    assert!(matches!(
        h.clear_room("room-a").await,
        Err(HistoryError::Stopped(_))
    ));
    assert_eq!(h.recent("room-a", 10).await.unwrap().len(), 2);
    h.close().await.unwrap();
    // It was committed: a new start goes on after it.
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.last_seq, 2);
    assert_eq!(h.append(ev("room-a", 3)).await.unwrap(), 3);
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ rollback (SEC-SYNC-03, T53)

#[tokio::test]
async fn an_older_copy_put_back_gets_a_new_epoch() {
    let d = Dir::new();
    let (h, first) = d.open(None).await;
    append_all(&h, "room-a", 1, 3).await;
    let cp1 = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    let old = fs::read(d.file()).unwrap();

    let (h, rep) = d.open(Some(cp1)).await;
    assert_eq!((rep.reason, rep.epoch), (None, first.epoch));
    assert_eq!(append_all(&h, "room-a", 4, 3).await, [4, 5, 6]);
    let cp2 = h.checkpoint().await.unwrap();
    h.close().await.unwrap();

    fs::write(d.file(), &old).unwrap();
    let (h, rep) = d.open(Some(cp2)).await;
    assert!(rep.rolled_back);
    assert_eq!(
        rep.reason,
        Some(NewEpochReason::Behind {
            found: 3,
            checkpoint: 6
        })
    );
    assert_ne!(rep.epoch, cp2.epoch);
    // Never back: the next one comes after the checkpoint, and no replay reaches before it.
    assert_eq!((rep.last_seq, rep.oldest_seq), (6, 7));
    assert_eq!(h.oldest_seq().await.unwrap(), 7);
    assert_eq!(h.append(ev("room-a", 7)).await.unwrap(), 7);
    let page = h.page("room-a", None, 10).await.unwrap();
    assert_eq!(seqs(&page.events), [1, 2, 3, 7]);
    let cp3 = h.checkpoint().await.unwrap();
    assert_eq!(
        cp3,
        HistoryCheckpoint {
            epoch: rep.epoch,
            seq: 7
        }
    );
    h.close().await.unwrap();
    // The new epoch is the one the file keeps.
    let (h, rep) = d.open(Some(cp3)).await;
    assert_eq!((rep.reason, rep.epoch), (None, cp3.epoch));
    h.close().await.unwrap();
}

#[tokio::test]
async fn another_epoch_than_the_checkpoint_gets_a_new_epoch() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 2).await;
    h.close().await.unwrap();
    let foreign = HistoryCheckpoint {
        epoch: HistoryEpoch::from_bytes([9; 16]),
        seq: 1,
    };
    let (h, rep) = d.open(Some(foreign)).await;
    assert!(rep.rolled_back);
    assert_eq!(rep.reason, Some(NewEpochReason::EpochMismatch));
    assert_ne!(rep.epoch, foreign.epoch);
    assert_eq!((rep.last_seq, rep.oldest_seq), (2, 3));
    assert_eq!(h.append(ev("room-a", 3)).await.unwrap(), 3);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_removed_file_is_created_anew_after_the_checkpoint() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 4).await;
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    fs::remove_file(d.file()).unwrap();
    // A leftover log of the removed file belongs to no database.
    fs::write(side_file(&d.file(), "-wal"), b"stale").unwrap();

    let (h, rep) = d.open(Some(cp)).await;
    assert!(rep.rolled_back);
    assert_eq!(rep.reason, Some(NewEpochReason::Missing));
    assert_ne!(rep.epoch, cp.epoch);
    assert_eq!((rep.last_seq, rep.oldest_seq), (4, 5));
    assert_eq!(h.append(ev("room-a", 5)).await.unwrap(), 5);
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [5]);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_damaged_file_is_created_anew_with_a_new_epoch() {
    type Damage = fn(&Dir);
    let damages: [(&str, Damage); 5] = [
        ("garbage", |d| {
            fs::write(d.file(), random_bytes::<8192>().unwrap()).unwrap()
        }),
        ("empty", |d| fs::write(d.file(), b"").unwrap()),
        ("flipped byte", |d| {
            let mut b = fs::read(d.file()).unwrap();
            b[100] ^= 1;
            fs::write(d.file(), b).unwrap();
        }),
        ("meta swapped", |d| {
            d.raw(|c| {
                c.execute(
                    "UPDATE meta SET v = (SELECT v FROM meta WHERE k = 'lastSeq') \
                     WHERE k = 'oldestSeq'",
                    [],
                )
                .unwrap()
            });
        }),
        ("extra table", |d| {
            d.raw(|c| c.execute_batch("CREATE TABLE x (y INTEGER)").unwrap());
        }),
    ];
    for (what, damage) in damages {
        let d = Dir::new();
        let (h, _) = d.open(None).await;
        append_all(&h, "room-a", 1, 2).await;
        let cp = h.checkpoint().await.unwrap();
        h.close().await.unwrap();
        damage(&d);
        let (h, rep) = d.open(Some(cp)).await;
        assert!(rep.rolled_back, "{what}");
        assert!(
            matches!(rep.reason, Some(NewEpochReason::Damaged { .. })),
            "{what}: {:?}",
            rep.reason
        );
        assert_ne!(rep.epoch, cp.epoch, "{what}");
        assert_eq!(h.append(ev("room-a", 3)).await.unwrap(), 3, "{what}");
        assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [3], "{what}");
        h.close().await.unwrap();
    }
}

#[tokio::test]
async fn another_key_cannot_read_the_file_which_is_replaced() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 2).await;
    h.close().await.unwrap();
    let other = HistoryKey::derive(&[8; KEY_LEN], [1; STORE_ID_LEN]).unwrap();
    let (h, rep) = History::open(d.data.clone(), other, None).await.unwrap();
    assert!(rep.rolled_back);
    assert!(matches!(rep.reason, Some(NewEpochReason::Damaged { .. })));
    assert_eq!(
        rep.reason.as_ref().map(NewEpochReason::code),
        Some("damaged")
    );
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_newer_file_and_a_folder_in_its_place_are_left_alone() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.close().await.unwrap();
    d.raw(|c| c.pragma_update(None, "user_version", VERSION + 1).unwrap());
    let before = fs::read(d.file()).unwrap();
    let e = History::open_with(d.opts(None)).await.unwrap_err();
    assert!(
        matches!(e, HistoryOpenError::Newer { found, .. } if found == VERSION + 1),
        "{e:?}"
    );
    assert_eq!(fs::read(d.file()).unwrap(), before);

    let d = Dir::new();
    fs::create_dir_all(d.file()).unwrap();
    let e = History::open_with(d.opts(None)).await.unwrap_err();
    assert!(matches!(e, HistoryOpenError::UnsafeFile(_)), "{e:?}");
    assert!(d.file().is_dir());

    let e = History::open(PathBuf::from("relative"), key(), None)
        .await
        .unwrap_err();
    assert!(matches!(e, HistoryOpenError::NotAbsolute(_)), "{e:?}");
}

// ------------------------------------------------------------------ retention (AI-D7)

async fn open_limited(d: &Dir, limits: Limits) -> History {
    let mut o = d.opts(None);
    o.limits = limits;
    History::open_with(o).await.unwrap().0
}

#[tokio::test]
async fn a_room_over_its_event_limit_loses_its_oldest() {
    let d = Dir::new();
    let limits = Limits {
        room_events: 5,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    append_all(&h, "room-a", 1, 8).await;
    append_all(&h, "room-b", 9, 2).await;
    assert_eq!(
        seqs(&h.page("room-a", None, 100).await.unwrap().events),
        [4, 5, 6, 7, 8]
    );
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 4);
    assert_eq!(h.room_oldest_seq("room-b").await.unwrap(), 1);
    assert_eq!(h.oldest_seq().await.unwrap(), 1);
    assert_eq!(
        seqs(&h.page("room-b", None, 100).await.unwrap().events),
        [9, 10]
    );
    h.close().await.unwrap();
    // Kept in the file.
    let h = open_limited(&d, limits).await;
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 4);
    h.append(ev("room-a", 11)).await.unwrap();
    assert_eq!(
        seqs(&h.recent("room-a", 100).await.unwrap()),
        [5, 6, 7, 8, 11]
    );
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 5);
    h.close().await.unwrap();
}

/// The sealed size of a body of `len` bytes: nonce, flags, body, tag.
fn sealed_len(len: usize) -> u64 {
    (12 + 1 + len + 16) as u64
}

#[tokio::test]
async fn a_room_over_its_byte_limit_loses_its_oldest() {
    let d = Dir::new();
    let h = open_limited(
        &d,
        Limits {
            room_bytes: 3 * sealed_len(100),
            ..Limits::default()
        },
    )
    .await;
    for _ in 0..5 {
        h.append(NewEvent::new("room-a", "message.output", sized(100)))
            .await
            .unwrap();
    }
    assert_eq!(seqs(&h.recent("room-a", 100).await.unwrap()), [3, 4, 5]);
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 3);
    h.close().await.unwrap();
}

#[tokio::test]
async fn the_total_limit_removes_the_oldest_of_all_rooms() {
    let d = Dir::new();
    let limits = Limits {
        total_bytes: 4 * sealed_len(100),
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    for i in 0..6 {
        let room = if i % 2 == 0 { "room-a" } else { "room-b" };
        h.append(NewEvent::new(room, "message.output", sized(100)))
            .await
            .unwrap();
    }
    assert_eq!(h.oldest_seq().await.unwrap(), 3);
    assert_eq!(seqs(&h.recent("room-a", 100).await.unwrap()), [3, 5]);
    assert_eq!(seqs(&h.recent("room-b", 100).await.unwrap()), [4, 6]);
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 3);
    h.close().await.unwrap();
    let h = open_limited(&d, limits).await;
    assert_eq!(h.oldest_seq().await.unwrap(), 3);
    h.close().await.unwrap();
}

#[tokio::test]
async fn clearing_a_room_removes_only_its_events() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 3).await;
    h.append(ev("room-b", 4)).await.unwrap();
    assert_eq!(h.clear_room("room-a").await.unwrap(), 5);
    let page = h.page("room-a", None, 100).await.unwrap();
    assert!(page.events.is_empty() && !page.more);
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 5);
    assert_eq!(h.room_oldest_seq("room-b").await.unwrap(), 1);
    assert_eq!(seqs(&h.recent("room-b", 10).await.unwrap()), [4]);
    let cleared = NewEvent::new("room-a", "room.history_cleared", br#"{"by":"pc"}"#.to_vec());
    assert_eq!(h.append(cleared).await.unwrap(), 5);
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 5);
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [5]);
    h.close().await.unwrap();
    // The removed bodies are not in the file any more (secure_delete, and SQLCipher anyway).
    let left = d.raw(|c| {
        c.query_row(
            "SELECT COUNT(*) FROM event WHERE room_id = 'room-a'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    });
    assert_eq!(left, 1);
}

/// H3 review B2: `clear_room_with` deletes a room's events and appends the marker and the state
/// in one transaction. A failure after the deletion and before the commit (the rows were all
/// written) leaves the room exactly as it was: its events, no marker, no sequence used.
#[tokio::test]
async fn clearing_with_events_is_one_transaction() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::BeforeCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    append_all(&h, "room-a", 1, 3).await;
    h.append(ev("room-b", 4)).await.unwrap();
    let after = || {
        vec![
            NewEvent::new("room-a", "room.history_cleared", br#"{"p":{}}"#.to_vec()),
            NewEvent::new(
                "room-a",
                "room.state",
                br#"{"p":{"generation":7}}"#.to_vec(),
            ),
        ]
    };
    // Refused before anything: an event of another room.
    let mut other = after();
    other[1].room_id = "room-b".into();
    assert!(matches!(
        h.clear_room_with("room-a", other).await,
        Err(HistoryError::Refused(_))
    ));
    on.store(true, Ordering::SeqCst);
    let e = h.clear_room_with("room-a", after()).await.unwrap_err();
    assert!(matches!(e, HistoryError::NotSaved(_)), "{e:?}");
    on.store(false, Ordering::SeqCst);
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [1, 2, 3]);
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 1);
    assert_eq!(h.checkpoint().await.unwrap().seq, 4);
    // Done: the old events are gone, the two new ones follow at the new floor.
    assert_eq!(h.clear_room_with("room-a", after()).await.unwrap(), 5);
    let left = h.recent("room-a", 10).await.unwrap();
    assert_eq!(seqs(&left), [5, 6]);
    assert_eq!(left[0].kind, "room.history_cleared");
    assert_eq!(left[1].kind, "room.state");
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 5);
    assert_eq!(seqs(&h.recent("room-b", 10).await.unwrap()), [4]);
    assert_eq!(h.append(ev("room-b", 7)).await.unwrap(), 7);
    h.close().await.unwrap();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.last_seq, 7);
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [5, 6]);
    h.close().await.unwrap();
}

/// H4 (review B5): the retention trim deletes the oldest events older than the cutoff and stops
/// at an event whose time can't be read, which it reports so the caller can warn.
#[tokio::test]
async fn the_retention_trim_stops_at_an_unreadable_time_and_says_so() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let at = |t: &str| format!(r#"{{"t":"{t}","p":{{}}}}"#).into_bytes();
    let old = at("2020-01-01T00:00:00Z");
    for body in [
        old.clone(),
        old.clone(),
        br#"{"p":{}}"#.to_vec(),
        old.clone(),
    ] {
        h.append(NewEvent::new("room-a", "message.output", body))
            .await
            .unwrap();
    }
    let cutoff = time::OffsetDateTime::now_utc();
    let t = h.trim_before(cutoff, 100).await.unwrap();
    assert_eq!(
        t,
        TrimmedBefore {
            count: 2,
            unreadable: true
        }
    );
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [3, 4]);
    let t = h.trim_before(cutoff, 100).await.unwrap();
    assert_eq!(
        t,
        TrimmedBefore {
            count: 0,
            unreadable: true
        }
    );
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ tampering

/// Three events of `room-a` (1 to 3) and one of `room-b` (4), then `tamper` on the closed file.
async fn tampered(tamper: impl FnOnce(&Connection)) -> (Dir, History) {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 3).await;
    h.append(ev("room-b", 4)).await.unwrap();
    h.close().await.unwrap();
    d.raw(tamper);
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.reason, None, "the file itself is still readable");
    (d, h)
}

fn body_of(c: &Connection, seq: i64) -> Vec<u8> {
    c.query_row("SELECT body FROM event WHERE seq = ?1", [seq], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn tampered_rows_are_detected_on_read() {
    // Control: untouched, everything reads.
    let (_d, h) = tampered(|_| {}).await;
    assert_eq!(h.page("room-a", None, 10).await.unwrap().events.len(), 3);
    h.close().await.unwrap();

    type Tamper = fn(&Connection);
    let cases: [(&str, &str, Tamper); 6] = [
        ("body replaced by another row's", "room-a", |c| {
            let b = body_of(c, 2);
            c.execute("UPDATE event SET body = ?1 WHERE seq = 1", [b])
                .unwrap();
        }),
        ("two rows exchanged", "room-a", |c| {
            c.execute_batch(
                "UPDATE event SET seq = 100 WHERE seq = 1;
                 UPDATE event SET seq = 1 WHERE seq = 2;
                 UPDATE event SET seq = 2 WHERE seq = 100;",
            )
            .unwrap();
        }),
        ("copied to another room", "room-b", |c| {
            c.execute(
                "INSERT INTO event (seq, room_id, kind, body) \
                 SELECT 50, 'room-b', kind, body FROM event WHERE seq = 1",
                [],
            )
            .unwrap();
        }),
        ("moved to another room", "room-b", |c| {
            c.execute("UPDATE event SET room_id = 'room-b' WHERE seq = 3", [])
                .unwrap();
        }),
        ("another kind", "room-a", |c| {
            c.execute("UPDATE event SET kind = 'message.user' WHERE seq = 2", [])
                .unwrap();
        }),
        ("flipped bit", "room-a", |c| {
            let mut b = body_of(c, 3);
            b[20] ^= 1;
            c.execute("UPDATE event SET body = ?1 WHERE seq = 3", [b])
                .unwrap();
        }),
    ];
    for (what, room, tamper) in cases {
        let (_d, h) = tampered(tamper).await;
        let e = h.page(room, None, 10).await.unwrap_err();
        assert!(matches!(e, HistoryError::Corrupt(_)), "{what}: {e:?}");
        // L3: a replay names the room instead of failing, and leaves all of its events out.
        let f = h.range(0, 100, rooms(&[room])).await.unwrap();
        assert_eq!(f.damaged, BTreeSet::from([room.to_string()]), "{what}");
        assert!(f.events.iter().all(|e| e.room_id != room), "{what}");
        h.close().await.unwrap();
    }
}

/// L3: a bad row of one room leaves the other rooms' replay whole (also in later frames).
#[tokio::test]
async fn a_damaged_room_does_not_fail_the_replay_of_the_others() {
    let (_d, h) = tampered(|c| {
        let mut b = body_of(c, 2);
        b[20] ^= 1;
        c.execute("UPDATE event SET body = ?1 WHERE seq = 2", [b])
            .unwrap();
    })
    .await;
    let f = h.range(0, 100, rooms(&["room-a", "room-b"])).await.unwrap();
    assert!(f.done);
    assert_eq!(f.damaged, BTreeSet::from(["room-a".to_string()]));
    // Seq 1 (room-a, read before the bad row) is gone from the frame as well.
    assert_eq!(seqs(&f.events), [4]);
    // Asking without the damaged room: nothing is missing.
    let f = h.range(0, 100, rooms(&["room-b"])).await.unwrap();
    assert!(f.damaged.is_empty());
    assert_eq!(seqs(&f.events), [4]);
    // `room_tail` of the damaged room fails like `page`; of the other room it reads.
    assert!(matches!(
        h.room_tail("room-a", &["message.output"], 5).await,
        Err(HistoryError::Corrupt(_))
    ));
    assert_eq!(
        seqs(&h.room_tail("room-b", &["message.output"], 5).await.unwrap()),
        [4]
    );
    h.close().await.unwrap();
}

/// `append_many` keeps the order it was given, shares commits, refuses a bad event alone, and
/// `progress` shows the last committed sequence without asking the worker.
#[tokio::test]
async fn append_many_keeps_its_order_and_room_tail_filters_kinds() {
    let d = Dir::new();
    let (h, rep) = d.open(None).await;
    assert_eq!(
        h.progress(),
        Some(HistoryCheckpoint {
            epoch: rep.epoch,
            seq: 0
        })
    );
    let events = vec![
        NewEvent::new("room-a", "message.user", body(1)),
        NewEvent::new("room-a", "screen.snapshot", body(2)),
        NewEvent::new("room-a", "message.delivery", body(3)),
        NewEvent::new("room-b", "room.state", body(4)),
        NewEvent::new("room-a", "room.state", body(5)),
    ];
    let got = h.append_many(events).await;
    assert_eq!(got[0], Ok(1));
    assert!(matches!(got[1], Err(HistoryError::Refused(_))));
    assert_eq!(got[2..], [Ok(2), Ok(3), Ok(4)]);
    assert_eq!(h.progress().unwrap().seq, 4);
    let tail = h
        .room_tail("room-a", &["room.state", "message.delivery"], 1)
        .await
        .unwrap();
    assert_eq!(seqs(&tail), [4]);
    assert_eq!(tail[0].body, body(5));
    let tail = h
        .room_tail("room-a", &["message.user", "message.delivery"], 10)
        .await
        .unwrap();
    assert_eq!(seqs(&tail), [1, 2]);
    assert!(
        h.room_tail("room-c", &["room.state"], 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        h.room_tail("room-a", &["room.state"], 0).await,
        Err(HistoryError::Refused(_))
    ));
    h.close().await.unwrap();
}

#[tokio::test]
async fn no_plaintext_is_in_the_file() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let text = format!(r#"{{"text":"{MARKER}"}}"#).into_bytes();
    h.append(NewEvent::new(ROOM_MARKER, "message.user", text.clone()))
        .await
        .unwrap();
    h.append(NewEvent::redacted(ROOM_MARKER, "message.user", Vec::new()))
        .await
        .unwrap();
    let got = h.recent(ROOM_MARKER, 10).await.unwrap();
    assert_eq!(
        (got[0].body.as_slice(), got[0].redacted),
        (text.as_slice(), false)
    );
    assert!(got[1].redacted && got[1].body.is_empty());
    h.close().await.unwrap();
    let mut seen = 0;
    for entry in fs::read_dir(&d.data).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(HISTORY_FILE))
        {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        for needle in [
            MARKER,
            ROOM_MARKER,
            "message.user",
            "historyEpoch",
            "CREATE",
        ] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{needle} in {}",
                path.display()
            );
        }
        seen += 1;
    }
    assert_eq!(seen, 1, "only history.db is left after a close");
}

// ------------------------------------------------------------------ input

#[tokio::test]
async fn only_persistent_json_events_are_accepted() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let refused = [
        NewEvent::new("room-a", "message.delta", body(1)),
        NewEvent::new("room-a", "screen.snapshot", body(1)),
        NewEvent::new("room-a", "pty.raw", body(1)),
        // An answer to one device, never a group event.
        NewEvent::new("room-a", "schedule.list.result", body(1)),
        NewEvent::new(
            "room-a",
            "message.output",
            b"\x1b[31mred\x1b[0m\r\n".to_vec(),
        ),
        NewEvent::new("room-a", "message.output", b"[1,2]".to_vec()),
        NewEvent::new("room-a", "message.output", b"{\"a\":".to_vec()),
        NewEvent::new("room-a", "message.output", b"{} trailing".to_vec()),
        NewEvent::new("room-a", "message.output", sized(MAX_EVENT_BODY + 1)),
        NewEvent::new("", "message.output", body(1)),
        NewEvent::new("room a", "message.output", body(1)),
        NewEvent::new("x".repeat(MAX_ROOM_ID + 1), "message.output", body(1)),
    ];
    for e in refused {
        let what = format!("{}/{}", e.room_id, e.kind);
        let err = h.append(e).await.unwrap_err();
        assert!(matches!(err, HistoryError::Refused(_)), "{what}: {err:?}");
    }
    for kind in PERSISTENT_KINDS {
        h.append(NewEvent::new("room-a", kind, body(0)))
            .await
            .unwrap();
    }
    let big = NewEvent::new("room-a", "message.output", sized(MAX_EVENT_BODY));
    let seq = h.append(big).await.unwrap();
    assert_eq!(
        seq,
        PERSISTENT_KINDS.len() as u64 + 1,
        "refused ones use no seq"
    );
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ reads

#[tokio::test]
async fn pages_recent_and_ranges_keep_their_bounds() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 10).await;
    append_all(&h, "room-b", 11, 3).await;

    let p = h.page("room-a", None, 3).await.unwrap();
    assert_eq!((seqs(&p.events), p.more), (vec![8, 9, 10], true));
    let p = h.page("room-a", Some(8), 3).await.unwrap();
    assert_eq!((seqs(&p.events), p.more), (vec![5, 6, 7], true));
    let p = h.page("room-a", Some(4), 3).await.unwrap();
    assert_eq!((seqs(&p.events), p.more), (vec![1, 2, 3], false));
    let p = h.page("room-a", Some(1), 3).await.unwrap();
    assert_eq!((seqs(&p.events), p.more), (vec![], false));
    let p = h.page("room-a", Some(u64::MAX), MAX_PAGE).await.unwrap();
    assert_eq!((p.events.len(), p.more), (10, false));
    assert_eq!(p.events[0].body, body(1));
    assert_eq!(p.events[0].kind, "message.output");
    for limit in [0, MAX_PAGE + 1] {
        assert!(matches!(
            h.page("room-a", None, limit).await,
            Err(HistoryError::Refused(_))
        ));
    }
    assert!(matches!(
        h.page("bad room", None, 1).await,
        Err(HistoryError::Refused(_))
    ));

    assert_eq!(seqs(&h.recent("room-a", 2).await.unwrap()), [9, 10]);
    assert!(h.recent("room-x", 5).await.unwrap().is_empty());
    for n in [0, MAX_RECENT + 1] {
        assert!(matches!(
            h.recent("room-a", n).await,
            Err(HistoryError::Refused(_))
        ));
    }

    let f = h.range(0, 13, rooms(&["room-a"])).await.unwrap();
    assert_eq!(seqs(&f.events), (1..=10).collect::<Vec<_>>());
    assert_eq!((f.scanned_to, f.done), (13, true));
    let f = h.range(0, 13, rooms(&[])).await.unwrap();
    assert!(f.events.is_empty() && f.done && f.scanned_to == 13);
    let f = h.range(9, 12, rooms(&["room-a", "room-b"])).await.unwrap();
    assert_eq!(seqs(&f.events), [10, 11, 12]);
    let f = h.range(0, 1000, rooms(&["room-b"])).await.unwrap();
    assert_eq!(
        (seqs(&f.events), f.scanned_to, f.done),
        (vec![11, 12, 13], 13, true)
    );
    for (after, up_to) in [(5, 5), (13, 20), (7, 3)] {
        let f = h.range(after, up_to, rooms(&["room-a"])).await.unwrap();
        assert!(f.events.is_empty() && f.done, "{after}..{up_to}");
        assert!(!f.ahead, "{after}..{up_to}: nothing new, not ahead");
    }
    // M3: a client that is ahead of the history is not told "nothing new".
    for (after, up_to) in [(14, 20), (20, 30), (u64::MAX, u64::MAX), (14, 3)] {
        let f = h.range(after, up_to, rooms(&["room-a"])).await.unwrap();
        assert!(f.events.is_empty() && f.done, "{after}..{up_to}");
        assert!(f.ahead, "{after}..{up_to}");
    }
    let f = h.range(0, 13, rooms(&["room-a"])).await.unwrap();
    assert!(!f.ahead);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_range_frame_stays_below_its_size() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    for _ in 0..5 {
        h.append(NewEvent::new("room-a", "message.output", sized(60_000)))
            .await
            .unwrap();
    }
    let f = h.range(0, 5, rooms(&["room-a"])).await.unwrap();
    assert_eq!(
        (seqs(&f.events), f.scanned_to, f.done),
        (vec![1, 2, 3], 3, false)
    );
    let size: usize = f.events.iter().map(HistoryEvent::frame_size).sum();
    assert!(size <= MAX_FRAME_BYTES, "{size}");
    let f = h.range(f.scanned_to, 5, rooms(&["room-a"])).await.unwrap();
    assert_eq!((seqs(&f.events), f.done), (vec![4, 5], true));
    // The largest event always fits a frame on its own.
    h.append(NewEvent::new(
        "room-a",
        "message.output",
        sized(MAX_EVENT_BODY),
    ))
    .await
    .unwrap();
    let f = h.range(5, 6, rooms(&["room-a"])).await.unwrap();
    assert_eq!(seqs(&f.events), [6]);
    assert!(f.events[0].frame_size() <= MAX_FRAME_BYTES);
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ group commit

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_share_commits_and_keep_queue_order() {
    const N: u64 = 200;
    let d = Dir::new();
    let commits = Arc::new(AtomicUsize::new(0));
    let c = commits.clone();
    let mut o = d.opts(None);
    // The first commit is slow, so the others queue up behind it.
    o.fault_hook = Some(Arc::new(move |p| {
        if p == HistoryFault::BeforeCommit && c.fetch_add(1, Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        Ok(())
    }));
    let (h, _) = History::open_with(o).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..N {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            (i, h.append(ev("room-a", i)).await.unwrap())
        }));
    }
    // One sender's own appends come back in its order.
    let own = {
        let h = h.clone();
        tokio::spawn(async move { append_all(&h, "room-b", 1000, 5).await })
    };
    let mut got = Vec::new();
    for t in tasks {
        got.push(t.await.unwrap());
    }
    let own = own.await.unwrap();
    assert!(own.windows(2).all(|w| w[0] < w[1]), "{own:?}");
    let mut all: Vec<u64> = got.iter().map(|(_, s)| *s).chain(own).collect();
    all.sort_unstable();
    assert_eq!(
        all,
        (1..=N + 5).collect::<Vec<_>>(),
        "unique and without gaps"
    );
    let n = commits.load(Ordering::SeqCst);
    assert!(n <= 12, "{n} commits for {} appends", N + 5);
    // Each sequence number holds the event that was given it.
    let frame = h.range(0, N + 5, rooms(&["room-a"])).await.unwrap();
    assert!(frame.done);
    let by_seq: HashMap<u64, Vec<u8>> = frame.events.into_iter().map(|e| (e.seq, e.body)).collect();
    for (i, seq) in got {
        assert_eq!(by_seq[&seq], body(i), "seq {seq}");
    }
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ with the store

#[tokio::test]
async fn the_store_gives_the_key_and_keeps_the_checkpoint() {
    use crate::store::{Store, StoreError, StoreOptions};
    let root = TestRoot::new();
    let data = root.data();
    let opts = || {
        StoreOptions::new(
            data.clone(),
            crate::test_support::protector(),
            vec![],
            Version(0, 1, 0),
            root.record_root(),
        )
    };
    let (mut store, loaded) = Store::open(opts()).unwrap();
    assert_eq!(loaded.history_checkpoint, None);
    let (h, rep) = History::open(data.clone(), loaded.history_key.clone(), None)
        .await
        .unwrap();
    assert_eq!(rep.reason, Some(NewEpochReason::Created));
    assert_eq!(h.append(ev("room-a", 1)).await.unwrap(), 1);
    let cp = h.checkpoint().await.unwrap();
    store.save_history_checkpoint(cp).unwrap();
    store.save_history_checkpoint(cp).unwrap();
    let back = HistoryCheckpoint { seq: 0, ..cp };
    assert!(matches!(
        store.save_history_checkpoint(back),
        Err(StoreError::Refused(_))
    ));
    h.close().await.unwrap();
    drop(store);

    // The store's check of the data directory accepts the history file next to it.
    let (store, loaded) = Store::open(opts()).unwrap();
    assert_eq!(loaded.history_checkpoint, Some(cp));
    let (h, rep) = History::open(
        data.clone(),
        loaded.history_key.clone(),
        loaded.history_checkpoint,
    )
    .await
    .unwrap();
    assert_eq!((rep.reason, rep.epoch), (None, cp.epoch));
    assert_eq!(h.append(ev("room-a", 2)).await.unwrap(), 2);
    h.close().await.unwrap();
    drop(store);
}

// ------------------------------------------------------------------ review fixes (H1, M2, M3, L1, L2, L6, L9)

/// H1 (Unix only, run in Docker by the owner): the files of the history are created with mode
/// 0600 whatever the umask, so the store's start-up check of the data directory accepts them.
#[cfg(unix)]
#[tokio::test]
async fn unix_history_files_are_private_and_the_store_starts_after_them() {
    use crate::store::{Store, StoreOptions};
    use std::os::unix::fs::MetadataExt;
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o7777;
    let root = TestRoot::new();
    let data = root.data();
    let opts = || {
        StoreOptions::new(
            data.clone(),
            crate::test_support::protector(),
            vec![],
            Version(0, 1, 0),
            root.record_root(),
        )
    };
    let (store, loaded) = Store::open(opts()).unwrap();
    let (h, _) = History::open(data.clone(), loaded.history_key.clone(), None)
        .await
        .unwrap();
    append_all(&h, "room-a", 1, 3).await;
    let file = data.join(HISTORY_FILE);
    assert_eq!(mode(&file), 0o600);
    // While it is open, with its log.
    for side in ["-wal", "-journal"] {
        let p = side_file(&file, side);
        if p.exists() {
            assert_eq!(mode(&p), 0o600, "{side}");
        }
    }
    assert!(
        side_file(&file, "-wal").exists(),
        "the log is what is checked"
    );
    h.close().await.unwrap();
    drop(store);
    // The next start accepts what the history left.
    let (store, _) = Store::open(opts()).unwrap();
    drop(store);
    // A file that is already there is never made again or written through.
    assert!(crate::fsutil::write_new(&file, b"").is_err());
}

#[tokio::test]
async fn needs_checkpoint_says_when_the_store_must_save_one() {
    let d = Dir::new();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.reason, Some(NewEpochReason::Created));
    assert!(rep.needs_checkpoint, "first start: none saved yet");
    append_all(&h, "room-a", 1, 4).await;
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();

    // Saved, same epoch: nothing to do.
    let (h, rep) = d.open(Some(cp)).await;
    assert_eq!(rep.reason, None);
    assert!(!rep.needs_checkpoint);
    h.close().await.unwrap();
    // An accepted file with no checkpoint, for example a start that was cut off.
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.reason, None);
    assert!(rep.needs_checkpoint);
    h.close().await.unwrap();
    // Another epoch than the saved one.
    let other = HistoryCheckpoint {
        epoch: HistoryEpoch::from_bytes([5; 16]),
        seq: 1,
    };
    let (h, rep) = d.open(Some(other)).await;
    assert_eq!(rep.reason, Some(NewEpochReason::EpochMismatch));
    assert!(rep.needs_checkpoint);
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    // The file ends before the checkpoint.
    let ahead = HistoryCheckpoint {
        seq: cp.seq + 10,
        ..cp
    };
    let (h, rep) = d.open(Some(ahead)).await;
    assert!(matches!(rep.reason, Some(NewEpochReason::Behind { .. })));
    assert!(rep.needs_checkpoint);
    h.close().await.unwrap();
    // A lost file after a checkpoint, and a lost file without one (M2: a start cut off between
    // the removal and the first save must not look like a clean first start).
    let cp = {
        let (h, rep) = d.open(None).await;
        let cp = h.checkpoint().await.unwrap();
        assert!(rep.needs_checkpoint);
        h.close().await.unwrap();
        cp
    };
    fs::remove_file(d.file()).unwrap();
    let (h, rep) = d.open(Some(cp)).await;
    assert_eq!(rep.reason, Some(NewEpochReason::Missing));
    assert!(rep.needs_checkpoint);
    h.close().await.unwrap();
    fs::remove_file(d.file()).unwrap();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.reason, Some(NewEpochReason::Created));
    assert!(rep.needs_checkpoint);
    h.close().await.unwrap();
}

#[tokio::test]
async fn checkpoint_due_follows_the_saved_checkpoint_by_4096_events() {
    let d = Dir::new();
    let (h, rep) = d.open(None).await;
    assert!(rep.needs_checkpoint);
    // Nothing saved yet: due at once, with the start of the history.
    let first = h.checkpoint_due().unwrap();
    assert_eq!((first.epoch, first.seq), (rep.epoch, 0));
    h.checkpoint_saved(first);
    assert_eq!(h.checkpoint_due(), None);

    async fn fill(h: &History, n: u64) {
        let tasks: Vec<_> = (0..n)
            .map(|i| {
                let h = h.clone();
                tokio::spawn(async move { h.append(ev("room-a", i)).await.unwrap() })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
    }
    fill(&h, CHECKPOINT_EVERY - 1).await;
    assert_eq!(h.checkpoint_due(), None, "4095 events");
    fill(&h, 1).await;
    let due = h.checkpoint_due().unwrap();
    assert_eq!((due.epoch, due.seq), (rep.epoch, CHECKPOINT_EVERY));
    assert_eq!(due, h.checkpoint().await.unwrap());
    // It keeps answering until it is told that the store has it.
    assert_eq!(h.checkpoint_due(), Some(due));
    h.checkpoint_saved(due);
    assert_eq!(h.checkpoint_due(), None);
    // An older one does not take the newer one's place.
    h.checkpoint_saved(first);
    assert_eq!(h.checkpoint_due(), None);
    h.close().await.unwrap();

    // After a start with an accepted checkpoint, the gap counts from it.
    let (h, rep) = d.open(Some(due)).await;
    assert!(!rep.needs_checkpoint);
    assert_eq!(h.checkpoint_due(), None);
    fill(&h, 10).await;
    assert_eq!(h.checkpoint_due(), None);
    h.close().await.unwrap();
    // A new epoch has nothing saved: due at once.
    let foreign = HistoryCheckpoint {
        epoch: HistoryEpoch::from_bytes([3; 16]),
        seq: 1,
    };
    let (h, rep) = d.open(Some(foreign)).await;
    assert!(rep.needs_checkpoint);
    assert_eq!(h.checkpoint_due().map(|c| c.epoch), Some(rep.epoch));
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_damaged_file_is_set_aside_for_one_generation_not_deleted() {
    let d = Dir::new();
    let damaged = side_file(&d.file(), DAMAGED);
    let damaged_wal = side_file(&d.file(), DAMAGED_WAL);
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 2).await;
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    // First damage, with a stale log of an older damage next to it.
    // First damage, with a log next to it.
    let garbage1 = random_bytes::<4096>().unwrap().to_vec();
    fs::write(d.file(), &garbage1).unwrap();
    fs::write(&damaged_wal, b"stale").unwrap();
    let (h, rep) = d.open(Some(cp)).await;
    assert!(matches!(
        rep.reason,
        Some(NewEpochReason::Damaged { kept: true, .. })
    ));
    assert!(rep.rolled_back && rep.needs_checkpoint);
    assert_eq!(fs::read(&damaged).unwrap(), garbage1);
    assert!(
        !damaged_wal.exists(),
        "a log of an older damage is not this file's"
    );
    assert_eq!(h.append(ev("room-a", 3)).await.unwrap(), 3);
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();

    // Second damage, without a log: the older generation is replaced, also its log.
    let garbage2 = random_bytes::<4096>().unwrap().to_vec();
    fs::write(d.file(), &garbage2).unwrap();
    let (h, rep) = d.open(Some(cp)).await;
    assert!(matches!(rep.reason, Some(NewEpochReason::Damaged { .. })));
    assert_eq!(fs::read(&damaged).unwrap(), garbage2);
    assert!(!damaged_wal.exists(), "the log of the older damage is gone");
    assert_eq!(h.recent("room-a", 10).await.unwrap().len(), 0);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_damaged_file_that_cannot_be_set_aside_is_left_where_it_is() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.close().await.unwrap();
    let garbage = random_bytes::<4096>().unwrap().to_vec();
    fs::write(d.file(), &garbage).unwrap();
    // A folder has the name of the kept file: never replaced, so the rename is not done.
    fs::create_dir(side_file(&d.file(), DAMAGED)).unwrap();
    let e = History::open_with(d.opts(None)).await.unwrap_err();
    assert!(matches!(e, HistoryOpenError::UnsafeFile(_)), "{e:?}");
    assert_eq!(fs::read(d.file()).unwrap(), garbage);
    assert!(!side_file(&d.file(), DAMAGED_WAL).exists());
    // Same with a folder in place of the kept log.
    fs::remove_dir(side_file(&d.file(), DAMAGED)).unwrap();
    fs::create_dir(side_file(&d.file(), DAMAGED_WAL)).unwrap();
    let e = History::open_with(d.opts(None)).await.unwrap_err();
    assert!(matches!(e, HistoryOpenError::UnsafeFile(_)), "{e:?}");
    assert_eq!(fs::read(d.file()).unwrap(), garbage);
    assert!(!side_file(&d.file(), DAMAGED).exists());
}

/// M2: the store's start-up check of the data directory accepts the two kept names.
#[tokio::test]
async fn the_store_accepts_the_kept_damaged_files() {
    use crate::store::{Store, StoreOptions};
    let root = TestRoot::new();
    let data = root.data();
    let opts = || {
        StoreOptions::new(
            data.clone(),
            crate::test_support::protector(),
            vec![],
            Version(0, 1, 0),
            root.record_root(),
        )
    };
    let (store, loaded) = Store::open(opts()).unwrap();
    let key = loaded.history_key.clone();
    let (h, _) = History::open(data.clone(), key.clone(), None)
        .await
        .unwrap();
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    let file = data.join(HISTORY_FILE);
    fs::write(&file, random_bytes::<4096>().unwrap()).unwrap();
    let (h, rep) = History::open(data.clone(), key, Some(cp)).await.unwrap();
    assert!(matches!(rep.reason, Some(NewEpochReason::Damaged { .. })));
    h.close().await.unwrap();
    assert!(side_file(&file, DAMAGED).exists());
    drop(store);
    let (store, _) = Store::open(opts()).unwrap();
    drop(store);
}

/// L1: a failure of `commit` itself is never "nothing was written": the history stops for good.
#[tokio::test]
async fn a_failed_commit_call_stops_the_history() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::AtCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    assert_eq!(h.append(ev("room-a", 1)).await.unwrap(), 1);
    on.store(true, Ordering::SeqCst);
    let e = h.append(ev("room-a", 2)).await.unwrap_err();
    assert!(matches!(e, HistoryError::Unknown(_)), "{e:?}");
    assert!(!e.nothing_written());
    on.store(false, Ordering::SeqCst);
    let e = h.append(ev("room-a", 3)).await.unwrap_err();
    assert!(matches!(e, HistoryError::Stopped(_)), "{e:?}");
    assert!(matches!(
        h.clear_room("room-a").await,
        Err(HistoryError::Stopped(_))
    ));
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [1]);
    h.close().await.unwrap();
    let (h, rep) = d.open(None).await;
    assert_eq!(rep.last_seq, 1);
    assert_eq!(h.append(ev("room-a", 2)).await.unwrap(), 2);
    h.close().await.unwrap();

    // The same for clearing a room, and a failure before the commit stays "not saved".
    let (on, hook) = switch(HistoryFault::AtCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    on.store(true, Ordering::SeqCst);
    let e = h.clear_room("room-a").await.unwrap_err();
    assert!(matches!(e, HistoryError::Unknown(_)), "{e:?}");
    assert!(matches!(
        h.append(ev("room-a", 9)).await,
        Err(HistoryError::Stopped(_))
    ));
    h.close().await.unwrap();
    let (h, _) = d.open(None).await;
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [1, 2]);
    h.close().await.unwrap();
}

/// L2: a room's own floor can be above the global one, and the global one reaches back to the
/// start: `A + 1 >= S` (not `A >= S`), for the whole history and for each room replayed.
#[tokio::test]
async fn a_replay_is_complete_only_above_the_global_and_each_room_floor() {
    let d = Dir::new();
    let limits = Limits {
        room_events: 3,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    append_all(&h, "room-a", 1, 6).await; // seq 1..=6, room-a keeps 4, 5, 6
    append_all(&h, "room-b", 7, 2).await; // seq 7, 8
    assert_eq!(h.oldest_seq().await.unwrap(), 1);
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), 4);
    let (a, b) = (rooms(&["room-a"]), rooms(&["room-b"]));
    let both = rooms(&["room-a", "room-b"]);
    // A + 1 >= floor: A = 3 sees 4 onward for room-a, A = 2 does not.
    assert!(h.replay_complete(3, &a).await);
    assert!(!h.replay_complete(2, &a).await);
    assert!(!h.replay_complete(0, &a).await);
    // Room-b has no trim: the global floor 1 is reached from 0 on.
    assert!(h.replay_complete(0, &b).await);
    assert!(h.replay_complete(0, &rooms(&[])).await);
    // Every room counts: the high floor of room-a is not hidden behind room-b's low one.
    assert!(!h.replay_complete(2, &both).await);
    assert!(h.replay_complete(3, &both).await);
    assert!(h.replay_complete(8, &both).await, "up to date");
    // Ahead of the history: a snapshot.
    assert!(!h.replay_complete(9, &both).await);
    assert!(!h.replay_complete(u64::MAX, &both).await);

    // The global floor: the total limit takes the oldest of all rooms.
    h.close().await.unwrap();
    let d2 = Dir::new();
    let one = sealed_len(body(1).len());
    let limits = Limits {
        total_bytes: 3 * one,
        ..Limits::default()
    };
    let h = open_limited(&d2, limits).await;
    append_all(&h, "room-a", 1, 5).await; // keeps 3, 4, 5
    assert_eq!(h.oldest_seq().await.unwrap(), 3);
    assert!(!h.replay_complete(1, &rooms(&[])).await, "A + 1 = 2 < 3");
    assert!(h.replay_complete(2, &rooms(&[])).await, "A + 1 = 3 >= 3");
    assert!(h.replay_complete(2, &a).await);
    assert!(!h.replay_complete(1, &a).await);
    h.close().await.unwrap();
    // A closed history cannot answer: a snapshot.
    assert!(!h.replay_complete(2, &a).await);
}

/// L6: deleting a room's record does not touch the history; `clear_room` does.
#[tokio::test]
async fn a_deleted_room_keeps_its_events_until_clear_room() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    append_all(&h, "room-a", 1, 3).await;
    h.append(NewEvent::new("room-a", "room.deleted", b"{}".to_vec()))
        .await
        .unwrap();
    assert_eq!(h.recent("room-a", 10).await.unwrap().len(), 4);
    let f = h.range(0, 4, rooms(&["room-a"])).await.unwrap();
    assert_eq!(f.events.len(), 4, "still replayed");
    h.clear_room("room-a").await.unwrap();
    assert!(h.recent("room-a", 10).await.unwrap().is_empty());
    h.close().await.unwrap();
}

/// S7 review: `room_ids` names the rooms that still have events (a deleted room's leftovers can
/// be found and cleared), before and after a restart.
#[tokio::test]
async fn room_ids_lists_the_rooms_with_events() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    assert!(h.room_ids().await.unwrap().is_empty());
    append_all(&h, "room-b", 1, 2).await;
    append_all(&h, "room-a", 3, 1).await;
    assert_eq!(h.room_ids().await.unwrap(), ["room-a", "room-b"]);
    h.clear_room("room-b").await.unwrap();
    assert_eq!(h.room_ids().await.unwrap(), ["room-a"]);
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    let (h, _) = d.open(Some(cp)).await;
    assert_eq!(h.room_ids().await.unwrap(), ["room-a"]);
    h.close().await.unwrap();
}

/// S7 review: `probe` commits without storing anything (no event, no sequence used), fails
/// closed like an append (`NotSaved` before the commit; `Stopped` once a commit of unknown
/// outcome stopped the history).
#[tokio::test]
async fn a_probe_writes_nothing_and_fails_like_an_append() {
    let d = Dir::new();
    let (on, hook) = switch(HistoryFault::BeforeCommit);
    let mut o = d.opts(None);
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    assert_eq!(h.append(ev("room-a", 1)).await.unwrap(), 1);
    h.probe().await.unwrap();
    assert_eq!(h.progress().unwrap().seq, 1);
    on.store(true, Ordering::SeqCst);
    let e = h.probe().await.unwrap_err();
    assert!(matches!(e, HistoryError::NotSaved(_)), "{e:?}");
    on.store(false, Ordering::SeqCst);
    h.probe().await.unwrap();
    assert_eq!(
        h.append(ev("room-a", 2)).await.unwrap(),
        2,
        "no sequence used"
    );
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    // The file is as before: same epoch, same last sequence, no new rows.
    let (h, rep) = d.open(Some(cp)).await;
    assert_eq!((rep.reason, rep.last_seq), (None, 2));
    assert_eq!(seqs(&h.recent("room-a", 10).await.unwrap()), [1, 2]);
    h.close().await.unwrap();

    let (on, hook) = switch(HistoryFault::AfterCommit);
    let mut o = d.opts(Some(cp));
    o.fault_hook = Some(hook);
    let (h, _) = History::open_with(o).await.unwrap();
    on.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.append(ev("room-a", 3)).await,
        Err(HistoryError::Unknown(_))
    ));
    on.store(false, Ordering::SeqCst);
    assert!(matches!(h.probe().await, Err(HistoryError::Stopped(_))));
    h.close().await.unwrap();
}

/// L7: the store refuses an older checkpoint, which the caller counts as "already saved".
#[tokio::test]
async fn an_older_checkpoint_is_refused_by_the_store_and_counted_as_saved() {
    use crate::store::{Store, StoreError, StoreOptions};
    let root = TestRoot::new();
    let data = root.data();
    let (mut store, loaded) = Store::open(StoreOptions::new(
        data.clone(),
        crate::test_support::protector(),
        vec![],
        Version(0, 1, 0),
        root.record_root(),
    ))
    .unwrap();
    let (h, _) = History::open(data, loaded.history_key.clone(), None)
        .await
        .unwrap();
    let old = h.checkpoint().await.unwrap();
    append_all(&h, "room-a", 1, 2).await;
    let new = h.checkpoint().await.unwrap();
    store.save_history_checkpoint(new).unwrap();
    // A late save of the older one: refused, and that means "a newer one is there".
    let e = store.save_history_checkpoint(old).unwrap_err();
    assert!(
        matches!(e, StoreError::Refused(m) if m.contains("must not go backwards")),
        "{e:?}"
    );
    h.checkpoint_saved(old);
    h.checkpoint_saved(new);
    assert_eq!(h.checkpoint_due(), None);
    h.close().await.unwrap();
}

/// M2: the files are renamed with their log, one generation; nothing changes if a rename cannot
/// be done. (Called directly: SQLite itself may remove a log that it cannot use when it fails to
/// open the file, so a log is not always left by then.)
#[test]
fn set_aside_moves_the_file_and_its_log_and_replaces_the_older_generation() {
    let d = Dir::new();
    fs::create_dir_all(&d.data).unwrap();
    let main = d.file();
    let (wal, kept, kept_wal) = (
        side_file(&main, "-wal"),
        side_file(&main, DAMAGED),
        side_file(&main, DAMAGED_WAL),
    );
    fs::write(&main, b"main-1").unwrap();
    fs::write(&wal, b"wal-1").unwrap();
    keep_damaged(&main).unwrap();
    assert!(!main.exists() && !wal.exists());
    assert_eq!(fs::read(&kept).unwrap(), b"main-1");
    assert_eq!(fs::read(&kept_wal).unwrap(), b"wal-1");
    // The next one replaces both.
    fs::write(&main, b"main-2").unwrap();
    fs::write(&wal, b"wal-2").unwrap();
    keep_damaged(&main).unwrap();
    assert_eq!(fs::read(&kept).unwrap(), b"main-2");
    assert_eq!(fs::read(&kept_wal).unwrap(), b"wal-2");
    // Without a log, the older log goes: it is not this file's.
    fs::write(&main, b"main-3").unwrap();
    keep_damaged(&main).unwrap();
    assert_eq!(fs::read(&kept).unwrap(), b"main-3");
    assert!(!kept_wal.exists());
    // A folder in the way: refused, and the log stays where it is.
    fs::write(&main, b"main-4").unwrap();
    fs::write(&wal, b"wal-4").unwrap();
    fs::remove_file(&kept).unwrap();
    fs::create_dir(&kept).unwrap();
    assert!(matches!(
        keep_damaged(&main),
        Err(HistoryOpenError::UnsafeFile(_))
    ));
    assert_eq!(fs::read(&main).unwrap(), b"main-4");
    assert_eq!(fs::read(&wal).unwrap(), b"wal-4");
    assert!(!kept_wal.exists());
}

/// A flood of output past its own limit costs only output events: the user's messages, delivery
/// states and `session.ended` stay; the room's floor goes past the newest output dropped, so a
/// replay from below it is not complete (a snapshot), while `page` still has the kept events.
#[tokio::test]
async fn a_flood_of_output_drops_output_before_the_other_kinds() {
    let d = Dir::new();
    let limits = Limits {
        room_output_events: 4,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    let user = h
        .append(NewEvent::new("room-a", "message.user", body(1)))
        .await
        .unwrap();
    let mut outs = Vec::new();
    for i in 0..3 {
        outs.push(h.append(ev("room-a", 10 + i)).await.unwrap());
    }
    let delivery = h
        .append(NewEvent::new("room-a", "message.delivery", body(2)))
        .await
        .unwrap();
    for i in 0..5 {
        outs.push(h.append(ev("room-a", 20 + i)).await.unwrap());
    }
    let ended = h
        .append(NewEvent::new("room-a", "session.ended", body(3)))
        .await
        .unwrap();
    // 8 outputs were appended; the 4 newest are kept.
    let kept = &outs[4..];
    let mut want = vec![user, delivery];
    want.extend_from_slice(kept);
    want.push(ended);
    want.sort_unstable();
    assert_eq!(seqs(&h.recent("room-a", 100).await.unwrap()), want);
    // The floor is just past the newest output dropped, above the user message.
    let floor = outs[3] + 1;
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), floor);
    let a = rooms(&["room-a"]);
    assert!(h.replay_complete(floor - 1, &a).await);
    assert!(!h.replay_complete(floor - 2, &a).await);
    assert!(!h.replay_complete(0, &a).await);
    // Another room is not touched.
    assert!(h.replay_complete(0, &rooms(&["room-b"])).await);
    h.close().await.unwrap();
    // The counts are read back from the file: one more output drops exactly one more.
    let h = open_limited(&d, limits).await;
    let more = h.append(ev("room-a", 99)).await.unwrap();
    let got = seqs(&h.recent("room-a", 100).await.unwrap());
    assert!(got.contains(&user) && got.contains(&delivery) && got.contains(&ended));
    assert!(got.contains(&more) && !got.contains(&kept[0]));
    assert_eq!(got.len(), want.len());
    h.close().await.unwrap();
}

/// The group's orchestration events (`task.state`, `message.agent`, `schedule.*`) are stored,
/// sealed and read back like the others, a card with a 4 KiB instruction and a 16 KiB original
/// text fits one body, and a flood of output does not take them (they are not output kinds).
#[tokio::test]
async fn orchestration_events_are_stored_and_outlive_an_output_flood() {
    let d = Dir::new();
    let limits = Limits {
        room_output_events: 2,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    let card = serde_json::to_vec(&serde_json::json!({
        "t": "2026-12-08T00:00:00Z",
        "p": {
            "draftId": "sch-1",
            "instruction": "\u{0001}".repeat(4 * 1024),
            "originalText": "\"".repeat(16 * 1024),
        },
        "l": null,
    }))
    .unwrap();
    assert!(card.len() <= MAX_EVENT_BODY, "{}", card.len());
    let mut kept = Vec::new();
    for (kind, b) in [
        ("task.state", body(1)),
        ("message.agent", body(2)),
        ("schedule.card", card.clone()),
        ("schedule.card.update", body(3)),
        ("schedule.state", body(4)),
        ("schedule.occurrence", body(5)),
        ("schedule.clock", body(6)),
    ] {
        kept.push(h.append(NewEvent::new("grp-1", kind, b)).await.unwrap());
    }
    for i in 0..5 {
        h.append(ev("grp-1", 100 + i)).await.unwrap();
    }
    let got = h.recent("grp-1", 100).await.unwrap();
    for s in &kept {
        assert!(seqs(&got).contains(s), "{s} was dropped");
    }
    let c = got.iter().find(|e| e.kind == "schedule.card").unwrap();
    assert_eq!(c.body, card);
    assert!(!c.redacted);
    assert_eq!(got.iter().filter(|e| e.kind == "message.output").count(), 2);
    h.close().await.unwrap();
}

/// Past the room's total event limit the output goes first too; the others only when no output
/// is left to drop.
#[tokio::test]
async fn the_event_limit_takes_output_first_and_the_rest_only_after() {
    let d = Dir::new();
    let limits = Limits {
        room_events: 4,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    let user = h
        .append(NewEvent::new("room-a", "message.user", body(1)))
        .await
        .unwrap();
    let out = h.append(ev("room-a", 2)).await.unwrap();
    let delivery = h
        .append(NewEvent::new("room-a", "message.delivery", body(3)))
        .await
        .unwrap();
    for i in 0..3 {
        h.append(NewEvent::new("room-a", "message.user", body(10 + i)))
            .await
            .unwrap();
    }
    // 5 user messages and the delivery would be 6 > 4 with the output gone: the oldest of the
    // others go now.
    let got = h.recent("room-a", 100).await.unwrap();
    assert_eq!(got.len(), 4);
    assert!(!seqs(&got).contains(&out) && !seqs(&got).contains(&user));
    assert!(seqs(&got).contains(&delivery));
    assert!(got.iter().all(|e| e.kind != "message.output"));
    assert_eq!(h.room_oldest_seq("room-a").await.unwrap(), out + 1);
    h.close().await.unwrap();
}

// ------------------------------------------------------------------ set reads (group + lanes)

/// Rooms a, b, c with interleaved events: a=1,4,7,10; b=2,5,8; c=3,6,9; d (not in the set)=11.
async fn three_rooms(h: &History) {
    for i in 0..9u64 {
        let room = ["g-a", "g-b", "g-c"][(i % 3) as usize];
        h.append(ev(room, i)).await.unwrap();
    }
    h.append(ev("g-a", 9)).await.unwrap();
    h.append(ev("g-d", 10)).await.unwrap();
}

#[tokio::test]
async fn set_reads_merge_the_rooms_by_sequence() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    three_rooms(&h).await;
    let set = ["g-a", "g-b", "g-c"];

    let all = h.range_rooms(&set, 0, None, 500).await.unwrap().0;
    assert_eq!(seqs(&all), (1..=10).collect::<Vec<_>>());
    assert_eq!(all[1].room_id, "g-b");
    assert_eq!(all[0].body, body(0));
    // The order of the ids and a repeated id change nothing.
    let again = h
        .range_rooms(&["g-c", "g-a", "g-c", "g-b"], 0, None, 500)
        .await
        .unwrap();
    assert_eq!((all.clone(), false), again);
    // A room outside the set stays out.
    let two = h
        .range_rooms(&["g-a", "g-d"], 0, None, 500)
        .await
        .unwrap()
        .0;
    assert_eq!(seqs(&two), [1, 4, 7, 10, 11]);

    // From is exclusive, to is inclusive, the limit keeps the lowest.
    let part = h.range_rooms(&set, 3, Some(8), 500).await.unwrap().0;
    assert_eq!(seqs(&part), [4, 5, 6, 7, 8]);
    let (part, more) = h.range_rooms(&set, 3, None, 3).await.unwrap();
    assert_eq!((seqs(&part), more), (vec![4, 5, 6], true));
    // Exactly what is left, or bounded by `to`: no more.
    let (part, more) = h.range_rooms(&set, 6, None, 4).await.unwrap();
    assert_eq!((seqs(&part), more), (vec![7, 8, 9, 10], false));
    let (part, more) = h.range_rooms(&set, 3, Some(6), 3).await.unwrap();
    assert_eq!((seqs(&part), more), (vec![4, 5, 6], false));
    // Walking with the flag sees every event once.
    let (mut seen, mut from) = (Vec::new(), 0);
    loop {
        let (p, more) = h.range_rooms(&set, from, None, 3).await.unwrap();
        seen.extend(seqs(&p));
        from = p.last().map_or(from, |e| e.seq);
        if !more {
            break;
        }
    }
    assert_eq!(seen, (1..=10).collect::<Vec<_>>());
    assert!(h.range_rooms(&set, 10, None, 5).await.unwrap().0.is_empty());
    assert!(
        h.range_rooms(&set, 4, Some(4), 5)
            .await
            .unwrap()
            .0
            .is_empty()
    );
    assert!(
        h.range_rooms(&set, 8, Some(3), 5)
            .await
            .unwrap()
            .0
            .is_empty()
    );
    assert_eq!(
        seqs(&h.range_rooms(&set, 0, Some(u64::MAX), 500).await.unwrap().0).len(),
        10
    );

    let recent = h.recent_rooms(&set, 4).await.unwrap();
    assert_eq!(seqs(&recent), [7, 8, 9, 10]);
    assert_eq!(seqs(&h.recent_rooms(&set, 50).await.unwrap()).len(), 10);
    assert!(h.recent_rooms(&["g-x"], 5).await.unwrap().is_empty());

    assert_eq!(h.latest_seq_rooms(&set).await, Some(10));
    assert_eq!(h.latest_seq_rooms(&["g-b", "g-c"]).await, Some(9));
    assert_eq!(h.latest_seq_rooms(&["g-d", "g-b"]).await, Some(11));
    assert_eq!(h.latest_seq_rooms(&["g-x"]).await, None);
    h.close().await.unwrap();
}

#[tokio::test]
async fn set_pages_run_newest_first_and_say_whether_there_is_more() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    three_rooms(&h).await;
    let set = ["g-a", "g-b", "g-c"];

    let (p, more) = h.page_rooms(&set, None, 4).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![10, 9, 8, 7], true));
    // The boundary is exclusive: the next page starts right below the last one.
    let (p, more) = h.page_rooms(&set, Some(7), 4).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![6, 5, 4, 3], true));
    // Exactly what is left: no more.
    let (p, more) = h.page_rooms(&set, Some(3), 2).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![2, 1], false));
    let (p, more) = h.page_rooms(&set, Some(4), 3).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![3, 2, 1], false));
    let (p, more) = h.page_rooms(&set, Some(4), 2).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![3, 2], true));
    let (p, more) = h.page_rooms(&set, Some(1), 5).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![], false));
    let (p, more) = h.page_rooms(&set, Some(0), 5).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![], false));
    let (p, more) = h.page_rooms(&set, Some(u64::MAX), MAX_PAGE).await.unwrap();
    assert_eq!((p.len(), more), (10, false));
    // Walking the pages sees every event once.
    let (mut seen, mut before) = (Vec::new(), None);
    loop {
        let (p, more) = h.page_rooms(&set, before, 3).await.unwrap();
        seen.extend(seqs(&p));
        before = p.last().map(|e| e.seq);
        if !more {
            break;
        }
    }
    assert_eq!(seen, (1..=10).rev().collect::<Vec<_>>());
    h.close().await.unwrap();
}

#[tokio::test]
async fn set_reads_enforce_their_limits_and_check_every_id() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    three_rooms(&h).await;
    let set = ["g-a"];
    fn refused<T>(r: Result<T, HistoryError>) -> bool {
        matches!(r, Err(HistoryError::Refused(_)))
    }
    let long = "x".repeat(MAX_ROOM_ID + 1);

    for limit in [0, MAX_ROOMS_RANGE + 1] {
        assert!(
            refused(h.range_rooms(&set, 0, None, limit).await),
            "{limit}"
        );
    }
    assert!(h.range_rooms(&set, 0, None, MAX_ROOMS_RANGE).await.is_ok());
    for limit in [0, MAX_PAGE + 1] {
        assert!(refused(h.page_rooms(&set, None, limit).await), "{limit}");
    }
    for limit in [0, MAX_ROOMS_RECENT + 1] {
        assert!(refused(h.recent_rooms(&set, limit).await), "{limit}");
    }
    assert!(h.recent_rooms(&set, MAX_ROOMS_RECENT).await.is_ok());

    // 64 ids pass, 65 do not (for every read).
    let names: Vec<String> = (0..65).map(|i| format!("lane-{i}")).collect();
    let ids: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(
        h.range_rooms(&ids[..64], 0, None, 5)
            .await
            .unwrap()
            .0
            .is_empty()
    );
    assert!(refused(h.range_rooms(&ids, 0, None, 5).await));
    assert!(refused(h.page_rooms(&ids, None, 5).await));
    assert!(refused(h.recent_rooms(&ids, 5).await));
    assert_eq!(h.latest_seq_rooms(&ids).await, None);
    // Repeated ids still count against the 65.
    let repeated = vec!["g-a"; 65];
    assert!(refused(h.range_rooms(&repeated, 0, None, 5).await));

    // One bad id spoils the set, wherever it stands, even next to good ones.
    for bad in [
        "",
        "bad room",
        "g-a'--",
        "g-a' OR '1'='1",
        "g-a\"; DROP TABLE event; --",
        "g-a);DELETE FROM event;--",
        "g-a%",
        "g-a\0",
        "g-\u{e9}",
        long.as_str(),
    ] {
        for ids in [vec![bad], vec!["g-a", bad], vec![bad, "g-b"]] {
            assert!(refused(h.range_rooms(&ids, 0, None, 5).await), "{bad:?}");
            assert!(refused(h.page_rooms(&ids, None, 5).await), "{bad:?}");
            assert!(refused(h.recent_rooms(&ids, 5).await), "{bad:?}");
            assert_eq!(h.latest_seq_rooms(&ids).await, None, "{bad:?}");
        }
    }
    // Nothing was damaged by any of it.
    assert_eq!(h.room_ids().await.unwrap().len(), 4);
    assert_eq!(
        seqs(&h.range_rooms(&set, 0, None, 50).await.unwrap().0),
        [1, 4, 7, 10]
    );
    h.close().await.unwrap();
}

#[tokio::test]
async fn an_empty_set_reads_nothing() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    three_rooms(&h).await;
    assert!(h.range_rooms(&[], 0, None, 5).await.unwrap().0.is_empty());
    assert_eq!(h.page_rooms(&[], None, 5).await.unwrap(), (vec![], false));
    assert!(h.recent_rooms(&[], 5).await.unwrap().is_empty());
    assert_eq!(h.latest_seq_rooms(&[]).await, None);
    // The limits still apply to an empty set.
    assert!(matches!(
        h.range_rooms(&[], 0, None, 0).await,
        Err(HistoryError::Refused(_))
    ));
    h.close().await.unwrap();
}

#[tokio::test]
async fn trimming_one_room_leaves_the_others_of_the_set() {
    let d = Dir::new();
    let limits = Limits {
        room_events: 3,
        ..Limits::default()
    };
    let h = open_limited(&d, limits).await;
    // b and c have 2 events each, a gets 6 and keeps its newest 3.
    h.append(ev("g-b", 0)).await.unwrap(); // 1
    for i in 1..=6 {
        h.append(ev("g-a", i)).await.unwrap(); // 2..=7
    }
    h.append(ev("g-c", 7)).await.unwrap(); // 8
    h.append(ev("g-b", 8)).await.unwrap(); // 9
    h.append(ev("g-c", 9)).await.unwrap(); // 10
    let set = ["g-a", "g-b", "g-c"];
    assert_eq!(h.room_oldest_seq("g-a").await.unwrap(), 5);
    let all = h.range_rooms(&set, 0, None, 500).await.unwrap().0;
    assert_eq!(seqs(&all), [1, 5, 6, 7, 8, 9, 10]);
    assert_eq!(all.iter().filter(|e| e.room_id == "g-b").count(), 2);
    assert_eq!(all.iter().filter(|e| e.room_id == "g-c").count(), 2);
    let (p, more) = h.page_rooms(&set, None, 100).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![10, 9, 8, 7, 6, 5, 1], false));
    // Clearing one room is the same for a set read.
    h.clear_room("g-a").await.unwrap();
    let all = h.range_rooms(&set, 0, None, 500).await.unwrap().0;
    assert_eq!(seqs(&all), [1, 8, 9, 10]);
    assert_eq!(h.latest_seq_rooms(&["g-a"]).await, None);
    assert_eq!(h.latest_seq_rooms(&set).await, Some(10));
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_set_read_stays_below_the_frame_size_and_keeps_the_newest() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    // Each is more than half a frame: two never fit together.
    let big = sized(MAX_FRAME_BYTES / 2 + 1024);
    for room in ["g-a", "g-b", "g-a"] {
        h.append(NewEvent::new(room, "message.output", big.clone()))
            .await
            .unwrap();
    }
    let set = ["g-a", "g-b"];
    // The size cap cuts the range: the flag says so, although far fewer than `limit` came.
    let (got, more) = h.range_rooms(&set, 0, None, 500).await.unwrap();
    assert_eq!((seqs(&got), more), (vec![1], true));
    let (got, more) = h.range_rooms(&set, 1, None, 500).await.unwrap();
    assert_eq!((seqs(&got), more), (vec![2], true));
    let (got, more) = h.range_rooms(&set, 2, None, 500).await.unwrap();
    assert_eq!((seqs(&got), more), (vec![3], false));
    // Bounded by `to`, the cut is still reported.
    let (got, more) = h.range_rooms(&set, 0, Some(2), 500).await.unwrap();
    assert_eq!((seqs(&got), more), (vec![1], true));
    let (p, more) = h.page_rooms(&set, None, 100).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![3], true));
    let (p, more) = h.page_rooms(&set, Some(3), 100).await.unwrap();
    assert_eq!((seqs(&p), more), (vec![2], true));
    assert_eq!(seqs(&h.recent_rooms(&set, 50).await.unwrap()), [3]);
    h.close().await.unwrap();
}

#[tokio::test]
async fn a_set_read_fails_on_a_row_that_fails_its_seal() {
    let (d, h) = tampered(|c| {
        c.execute("UPDATE event SET room_id = 'room-b' WHERE seq = 2", [])
            .unwrap();
    })
    .await;
    // Row 2 now says another room: its seal no longer opens.
    assert!(matches!(
        h.range_rooms(&["room-a", "room-b"], 0, None, 50).await,
        Err(HistoryError::Corrupt(_))
    ));
    assert!(matches!(
        h.recent_rooms(&["room-a", "room-b"], 50).await,
        Err(HistoryError::Corrupt(_))
    ));
    h.close().await.unwrap();
    drop(d);
}
