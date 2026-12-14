//! The attachment index in `history.db` (`attachments.rs`): rows round trip in their room only,
//! a room's clear and the retention period delete them, a version 2 file gets the table, and no
//! path, name or thumbnail byte is in the file in plain.

use std::fs;

use super::tests::Dir;
use super::*;
use crate::exec_profiles::FileIdRecord;

const NAME_MARKER: &str = "ZQXATTACH-name-81c2";
const THUMB_MARKER: &[u8] = b"ZQXATTACH-thumb-77d0";

fn att(room: &str, id: &str, at: i64, thumb: bool) -> NewAttachment {
    NewAttachment {
        record: AttachmentRecord {
            room_id: room.into(),
            attachment_id: id.into(),
            device_id: "dev-1".into(),
            kind: "image".into(),
            mime: "image/jpeg".into(),
            rel_path: format!("uploads/20261214-093012-{NAME_MARKER}.jpg"),
            display_name: format!("{NAME_MARKER}.jpg"),
            bytes: 1234,
            sha256: format!("sha256:{}", "a".repeat(64)),
            file_id: FileIdRecord::Unix { dev: 1, ino: 2 },
            width: Some(10),
            height: Some(20),
            duration_ms: None,
            thumb: false,
            at,
        },
        thumb: thumb.then(|| THUMB_MARKER.repeat(4)),
    }
}

#[tokio::test]
async fn attachment_rows_are_sealed() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.put_attachment(att("room-a", "att-1", 100, true)).await.unwrap();
    h.put_attachment(att("room-a", "att-2", 100, false)).await.unwrap();
    let got = h.attachment("room-a", "att-1").await.unwrap().unwrap();
    assert!(got.thumb);
    assert_eq!(got.rel_path, format!("uploads/20261214-093012-{NAME_MARKER}.jpg"));
    assert_eq!(got.file_id, FileIdRecord::Unix { dev: 1, ino: 2 });
    assert_eq!(
        h.attachment_thumb("room-a", "att-1").await.unwrap().unwrap(),
        THUMB_MARKER.repeat(4)
    );
    assert!(!h.attachment("room-a", "att-2").await.unwrap().unwrap().thumb);
    assert_eq!(h.attachment_thumb("room-a", "att-2").await.unwrap(), None);
    // Another room's id is none of this room's.
    assert_eq!(h.attachment("room-b", "att-1").await.unwrap(), None);
    assert_eq!(h.attachment_thumb("room-b", "att-1").await.unwrap(), None);
    // A taken id, a bad kind, an oversized thumbnail are refused.
    assert!(matches!(
        h.put_attachment(att("room-a", "att-1", 1, false)).await,
        Err(HistoryError::Refused(_))
    ));
    let mut bad = att("room-a", "att-3", 1, false);
    bad.record.kind = "exe".into();
    assert!(matches!(h.put_attachment(bad).await, Err(HistoryError::Refused(_))));
    let mut big = att("room-a", "att-4", 1, false);
    big.thumb = Some(vec![0; MAX_ATTACHMENT_THUMB_BYTES + 1]);
    assert!(matches!(h.put_attachment(big).await, Err(HistoryError::Refused(_))));
    // Unsent: deleted by its room and id only.
    assert!(!h.delete_attachment("room-b", "att-2").await.unwrap());
    assert!(h.delete_attachment("room-a", "att-2").await.unwrap());
    assert_eq!(h.attachment("room-a", "att-2").await.unwrap(), None);
    h.close().await.unwrap();
    // Nothing of the record or the thumbnail is in the file in plain.
    let raw = fs::read(d.file()).unwrap();
    for needle in [NAME_MARKER.as_bytes(), THUMB_MARKER] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle));
    }
    // A row whose plain room no longer matches its seal is corrupt, not another room's.
    d.raw(|c| {
        c.execute("UPDATE attachment SET room_id = 'room-z' WHERE attachment_id = 'att-1'", [])
            .unwrap();
    });
    let (h, _) = d.open(None).await;
    assert!(matches!(
        h.attachment("room-z", "att-1").await,
        Err(HistoryError::Corrupt(_))
    ));
}

#[tokio::test]
async fn a_cleared_room_deletes_its_attachment_rows() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.put_attachment(att("room-a", "a1", 1_000, true)).await.unwrap();
    h.put_attachment(att("room-b", "b1", 1_000, false)).await.unwrap();
    h.clear_room("room-a").await.unwrap();
    assert_eq!(h.attachment("room-a", "a1").await.unwrap(), None);
    assert!(h.attachment("room-b", "b1").await.unwrap().is_some());
    let marker = NewEvent::new("room-b", "room.history_cleared", br#"{"x":1}"#.to_vec());
    h.clear_room_with("room-b", vec![marker]).await.unwrap();
    assert_eq!(h.attachment("room-b", "b1").await.unwrap(), None);
    // By age: only those older than the cutoff.
    h.put_attachment(att("room-c", "c1", 1_000, false)).await.unwrap();
    h.put_attachment(att("room-c", "c2", 9_000, false)).await.unwrap();
    let cutoff = time::OffsetDateTime::from_unix_timestamp(5_000).unwrap();
    h.trim_before(cutoff, 100).await.unwrap();
    assert_eq!(h.attachment("room-c", "c1").await.unwrap(), None);
    assert!(h.attachment("room-c", "c2").await.unwrap().is_some());
}

#[tokio::test]
async fn a_version_2_file_gets_the_attachment_table() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let seq = h
        .append(NewEvent::new("room-a", "message.output", br#"{"i":1}"#.to_vec()))
        .await
        .unwrap();
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    // As a version 2 build left it.
    d.raw(|c| {
        c.execute_batch("DROP TABLE attachment;").unwrap();
        c.pragma_update(None, "user_version", 2).unwrap();
    });
    let (h, r) = d.open(Some(cp)).await;
    assert!(!r.rolled_back, "{r:?}");
    assert_eq!(r.reason, None);
    let page = h.page("room-a", None, 10).await.unwrap();
    assert_eq!(page.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [seq]);
    h.put_attachment(att("room-a", "a1", 1, false)).await.unwrap();
    h.close().await.unwrap();
    let v: u32 = d.raw(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap());
    assert_eq!(v, VERSION);
    assert_eq!(v, 3);
}
