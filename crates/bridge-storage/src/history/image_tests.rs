//! The image tables in `history.db` (`images.rs`): parts round trip, rooms are kept apart,
//! limits drop the oldest, a room's clear and the retention period delete images, a version 1
//! file is brought up to version 2 with its events, and no image byte is in the file in plain.

use std::fs;

use super::images::ImageLimits;
use super::tests::Dir;
use super::*;

const MARKER: &[u8] = b"ZQXIMAGE-marker-55e1";

fn img(room: &str, id: &str, len: usize, at: i64) -> NewImage {
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(&[0x89, b'P', b'N', b'G']);
    while bytes.len() < len {
        bytes.extend_from_slice(MARKER);
    }
    bytes.truncate(len);
    NewImage {
        room_id: room.into(),
        image_id: id.into(),
        mime: "image/png".into(),
        bytes,
        at,
    }
}

async fn whole(h: &History, room: &str, id: &str) -> Option<Vec<u8>> {
    let first = h.image_part(room, id, 0).await.unwrap()?;
    let mut out = first.data.clone();
    for part in 1..first.parts {
        let p = h.image_part(room, id, part).await.unwrap().unwrap();
        assert_eq!((p.parts, p.bytes, p.mime.as_str()), (first.parts, first.bytes, "image/png"));
        out.extend_from_slice(&p.data);
    }
    assert_eq!(out.len() as u64, first.bytes);
    Some(out)
}

async fn open_with_limits(d: &Dir, images: ImageLimits) -> History {
    let mut o = d.opts(None);
    o.limits = Limits {
        images,
        ..Limits::default()
    };
    History::open_with(o).await.unwrap().0
}

#[tokio::test]
async fn an_image_comes_back_part_by_part_in_its_room_only() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let big = img("room-a", "img-1", 2 * IMAGE_PART_BYTES + 17, 100);
    assert_eq!(h.put_image(big.clone()).await.unwrap(), 0);
    let p0 = h.image_part("room-a", "img-1", 0).await.unwrap().unwrap();
    assert_eq!(p0.parts, 3);
    assert_eq!(p0.data.len(), IMAGE_PART_BYTES);
    let last = h.image_part("room-a", "img-1", 2).await.unwrap().unwrap();
    assert_eq!(last.data.len(), 17);
    assert_eq!(whole(&h, "room-a", "img-1").await.unwrap(), big.bytes);
    // Another room's id, an unknown id: no image. A part past the last is refused.
    assert_eq!(h.image_part("room-b", "img-1", 0).await.unwrap(), None);
    assert_eq!(h.image_part("room-a", "img-x", 0).await.unwrap(), None);
    assert!(matches!(
        h.image_part("room-a", "img-1", 3).await,
        Err(HistoryError::Refused(_))
    ));
    // The same id twice, a type that is not an image, empty, too large, a bad id: refused.
    assert!(matches!(h.put_image(big.clone()).await, Err(HistoryError::Refused(_))));
    let mut t = img("room-a", "img-2", 10, 1);
    t.mime = "text/plain".into();
    assert!(matches!(h.put_image(t).await, Err(HistoryError::Refused(_))));
    assert!(matches!(
        h.put_image(img("room-a", "img-3", 0, 1)).await,
        Err(HistoryError::Refused(_))
    ));
    assert!(matches!(
        h.put_image(img("room-a", "img-4", MAX_IMAGE_BYTES + 1, 1)).await,
        Err(HistoryError::Refused(_))
    ));
    assert!(matches!(
        h.put_image(img("room-a", "../x", 10, 1)).await,
        Err(HistoryError::Refused(_))
    ));
    // Kept across a restart.
    h.close().await.unwrap();
    let (h, r) = d.open(None).await;
    assert!(!r.rolled_back);
    assert_eq!(whole(&h, "room-a", "img-1").await.unwrap(), big.bytes);
    h.close().await.unwrap();
    // Sealed inside SQLCipher: not one marker in the file.
    let raw = fs::read(d.file()).unwrap();
    assert!(!raw.windows(MARKER.len()).any(|w| w == MARKER));
}

#[tokio::test]
async fn the_oldest_images_go_over_the_room_and_total_limits() {
    let d = Dir::new();
    let h = open_with_limits(
        &d,
        ImageLimits {
            room_images: 3,
            room_bytes: 1_000,
            total_bytes: 1_500,
        },
    )
    .await;
    for i in 1..=3 {
        assert_eq!(h.put_image(img("room-a", &format!("a{i}"), 100, i)).await.unwrap(), 0);
    }
    // A fourth: the oldest of the room goes.
    assert_eq!(h.put_image(img("room-a", "a4", 100, 4)).await.unwrap(), 1);
    assert_eq!(h.image_part("room-a", "a1", 0).await.unwrap(), None);
    assert_eq!(h.image_count("room-a").await.unwrap(), 3);
    // Over the room's bytes (1,200): the oldest go until it fits (a2, a3).
    assert_eq!(h.put_image(img("room-a", "a5", 900, 5)).await.unwrap(), 2);
    assert_eq!(h.image_count("room-a").await.unwrap(), 2);
    // Over the total (1,700): the oldest of all rooms go (a4, a5).
    assert_eq!(h.put_image(img("room-b", "b1", 700, 6)).await.unwrap(), 2);
    assert_eq!(h.image_count("room-a").await.unwrap(), 0);
    assert!(h.image_part("room-b", "b1", 0).await.unwrap().is_some());
}

#[tokio::test]
async fn a_cleared_room_and_the_retention_period_delete_images() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.put_image(img("room-a", "a1", 50, 1_000)).await.unwrap();
    h.put_image(img("room-b", "b1", 50, 1_000)).await.unwrap();
    h.put_image(img("room-b", "b2", 50, 5_000)).await.unwrap();
    h.clear_room("room-a").await.unwrap();
    assert_eq!(h.image_part("room-a", "a1", 0).await.unwrap(), None);
    assert!(h.image_part("room-b", "b1", 0).await.unwrap().is_some());
    // The clear with its marker event deletes them too.
    let marker = NewEvent::new("room-b", "room.history_cleared", br#"{"x":1}"#.to_vec());
    h.put_image(img("room-b", "b3", 50, 1_000)).await.unwrap();
    h.clear_room_with("room-b", vec![marker]).await.unwrap();
    assert_eq!(h.image_count("room-b").await.unwrap(), 0);
    // By age: only those older than the cutoff.
    h.put_image(img("room-c", "c1", 50, 1_000)).await.unwrap();
    h.put_image(img("room-c", "c2", 50, 9_000)).await.unwrap();
    let cutoff = time::OffsetDateTime::from_unix_timestamp(5_000).unwrap();
    h.trim_before(cutoff, 100).await.unwrap();
    assert_eq!(h.image_part("room-c", "c1", 0).await.unwrap(), None);
    assert!(h.image_part("room-c", "c2", 0).await.unwrap().is_some());
}

/// An image stored for an event never sent is deleted by its room and id, parts and all;
/// another room's id is left alone.
#[tokio::test]
async fn an_unsent_image_is_deleted_in_its_room_only() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    h.put_image(img("room-a", "a1", 2 * IMAGE_PART_BYTES + 5, 1)).await.unwrap();
    h.put_image(img("room-a", "a2", 50, 2)).await.unwrap();
    assert!(!h.delete_image("room-b", "a1").await.unwrap());
    assert!(h.image_part("room-a", "a1", 0).await.unwrap().is_some());
    assert!(h.delete_image("room-a", "a1").await.unwrap());
    assert_eq!(h.image_part("room-a", "a1", 0).await.unwrap(), None);
    assert!(!h.delete_image("room-a", "a1").await.unwrap());
    assert_eq!(h.image_count("room-a").await.unwrap(), 1);
    assert!(matches!(
        h.delete_image("room-a", "").await,
        Err(HistoryError::Refused(_))
    ));
}

#[tokio::test]
async fn a_version_1_file_gets_the_image_tables_and_keeps_its_events() {
    let d = Dir::new();
    let (h, _) = d.open(None).await;
    let seq = h
        .append(NewEvent::new("room-a", "message.output", br#"{"i":1}"#.to_vec()))
        .await
        .unwrap();
    let cp = h.checkpoint().await.unwrap();
    h.close().await.unwrap();
    // As a version 1 build left it.
    d.raw(|c| {
        c.execute_batch(
            "DROP TABLE attachment; DROP TABLE image_part; DROP INDEX image_room; DROP TABLE image;",
        )
        .unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
    });
    let (h, r) = d.open(Some(cp)).await;
    assert!(!r.rolled_back, "{r:?}");
    assert_eq!(r.reason, None);
    let page = h.page("room-a", None, 10).await.unwrap();
    assert_eq!(page.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [seq]);
    h.put_image(img("room-a", "a1", 10, 1)).await.unwrap();
    h.close().await.unwrap();
    let v: u32 = d.raw(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap());
    assert_eq!(v, VERSION);
}
