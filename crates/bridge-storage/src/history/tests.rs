//! `history.db` tests. Real SQLCipher files in fresh private directories ([`TestRoot`]).

use std::fs;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bridge_security::update::Version;

use super::*;
use crate::test_support::TestRoot;

const MARKER: &str = "ZQXMARKER-history-body-81f3";
const ROOM_MARKER: &str = "room-ZQXROOM-5527";

fn key() -> HistoryKey {
    HistoryKey::derive(&[7; KEY_LEN], [1; STORE_ID_LEN]).unwrap()
}

/// A private directory; the data directory below it does not exist yet.
struct Dir {
    data: PathBuf,
    _root: TestRoot,
}

impl Dir {
    fn new() -> Self {
        let root = TestRoot::new();
        Self {
            data: root.data(),
            _root: root,
        }
    }

    fn file(&self) -> PathBuf {
        self.data.join(HISTORY_FILE)
    }

    fn opts(&self, cp: Option<HistoryCheckpoint>) -> HistoryOptions {
        HistoryOptions::new(self.data.clone(), key(), cp)
    }

    async fn open(&self, cp: Option<HistoryCheckpoint>) -> (History, OpenReport) {
        History::open_with(self.opts(cp)).await.unwrap()
    }

    /// Edit the closed file behind the history's back, as someone with the SQLCipher key could.
    fn raw<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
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
fn switch(point: HistoryFault) -> (Arc<AtomicBool>, HistoryFaultHook) {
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
            matches!(rep.reason, Some(NewEpochReason::Damaged(_))),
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
    assert!(matches!(rep.reason, Some(NewEpochReason::Damaged(_))));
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
    d.raw(|c| c.pragma_update(None, "user_version", 2).unwrap());
    let before = fs::read(d.file()).unwrap();
    let e = History::open_with(d.opts(None)).await.unwrap_err();
    assert!(
        matches!(e, HistoryOpenError::Newer { found: 2, .. }),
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
        let e = h.range(0, 100, rooms(&[room])).await.unwrap_err();
        assert!(matches!(e, HistoryError::Corrupt(_)), "{what}: {e:?}");
        h.close().await.unwrap();
    }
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
    for (after, up_to) in [(5, 5), (13, 20), (20, 30), (7, 3)] {
        let f = h.range(after, up_to, rooms(&["room-a"])).await.unwrap();
        assert!(f.events.is_empty() && f.done, "{after}..{up_to}");
    }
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
