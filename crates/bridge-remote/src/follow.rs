//! Live follow of a registered log (`<file> 실시간 로그 보여줘`, design §3.3 "SFTP": size
//! polling over SFTP, never `tail -f` or any shell). The daemon polls [`LogFollower::poll`]
//! every [`POLL_INTERVAL`] for at most [`MAX_FOLLOW`].
//!
//! # Reading
//! The file is opened once (by its registered path, [`crate::sftp::SftpClient::follow_log`])
//! and read from the size it had then (no backlog). Each poll reads at most
//! [`MAX_BYTES_PER_POLL`] bytes and [`MAX_LINES_PER_POLL`] complete lines; that is the rate
//! cap (bytes and lines per second). If the file grew by more than [`MAX_BACKLOG`] past the
//! read offset, everything but the last [`MAX_BYTES_PER_POLL`] bytes is skipped and reported
//! ([`FollowItem::Skipped`]): the follow never falls behind without saying so. A partial last
//! line waits for its end, up to [`MAX_LINE_BYTES`]. A longer line is sent in pieces of at
//! most [`MAX_LINE_BYTES`] (on a UTF-8 character boundary when the bytes allow): every piece
//! but the last is [`LogLine::cut`], every piece but the first is [`LogLine::cont`]. No byte
//! is dropped by the split.
//!
//! # Truncation and rotation (SFTP v3 has no inode)
//! Each poll stats the **path** first, then the **open handle**:
//! - handle size below the read offset → the file was truncated (`copytruncate`):
//!   [`FollowItem::Truncated`], reading restarts at 0;
//! - the path names another file than the handle → [`FollowItem::Rotated`]: the old file's
//!   remaining bytes are read (within the cap, the rest is [`FollowItem::Skipped`]), its last
//!   partial line is flushed, and the path is opened again from 0. "Another file" = the path is
//!   bigger than the handle measured after it, or smaller than the handle was at the previous
//!   poll (files only shrink by truncation, seen above), or its mtime is later, or its
//!   owner/permissions differ. A new file of exactly the old size, mtime and owner is not seen
//!   until it grows (best effort without an inode);
//! - the path is missing (renamed, not yet recreated) → keep reading the old file.
//!
//! A server that "rotates" on every poll could make the follow reopen without end: past
//! [`MAX_ROTATIONS`] rotations within [`ROTATION_WINDOW`] the poll ends the follow
//! ([`FollowEnd::TooManyRotations`]) instead of reopening. A failed reopen ends it too
//! ([`FollowEnd::Failed`]). Either way the lines of that poll are still returned first.
//!
//! Lines are lossy UTF-8 without `\r`; the daemon removes escapes and invisible characters
//! (as for terminal output) before sending them.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::time::Instant;

use bridge_rooms::wire::limits;

use crate::error::RemoteError;

/// Poll period.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// A follow ends after this long (not renewable; the user starts a new one).
pub const MAX_FOLLOW: Duration = Duration::from_secs(30 * 60);
/// Bytes read per poll (the byte rate cap: 64 KiB/s).
pub const MAX_BYTES_PER_POLL: u64 = limits::MAX_LOG_BATCH_BYTES as u64;
/// Complete lines per poll (the line rate cap: 200 lines/s).
pub const MAX_LINES_PER_POLL: usize = limits::MAX_LOG_BATCH_LINES;
/// Unread growth past which the follow skips ahead (about 4 s of the byte cap).
pub const MAX_BACKLOG: u64 = 4 * MAX_BYTES_PER_POLL;
/// A line longer than this is sent in pieces (cut / continuation).
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Rotations allowed within [`ROTATION_WINDOW`]; one more ends the follow.
pub const MAX_ROTATIONS: usize = 5;
pub const ROTATION_WINDOW: Duration = Duration::from_secs(60);
/// Bytes per SFTP read request.
const READ_CHUNK: u64 = 32 * 1024;

pub type IoFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a poll needs to know about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogStat {
    pub size: u64,
    pub mtime: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
}

/// The file operations of a follow. [`crate::sftp::SftpLogIo`] over SFTP; tests use a mock.
pub trait FollowIo: Send {
    /// Stat the registered path (follows symlinks). `Ok(None)`: the path does not exist now.
    fn stat_path(&mut self) -> IoFut<'_, Result<Option<LogStat>, RemoteError>>;
    /// Stat the open file.
    fn stat_open(&mut self) -> IoFut<'_, Result<LogStat, RemoteError>>;
    /// Up to `len` bytes of the open file at `offset`; empty at the end.
    fn read_open(&mut self, offset: u64, len: u32) -> IoFut<'_, Result<Vec<u8>, RemoteError>>;
    /// Close the open file and open the path again.
    fn reopen(&mut self) -> IoFut<'_, Result<(), RemoteError>>;
}

/// One line as sent: a whole line, or a piece of a longer one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Lossy UTF-8, no terminator.
    pub text: String,
    /// The line goes on past this text (in the next piece, marked [`Self::cont`]).
    pub cut: bool,
    /// This text continues the previous piece.
    pub cont: bool,
}

impl LogLine {
    /// A whole line.
    pub fn whole(text: String) -> Self {
        Self {
            text,
            cut: false,
            cont: false,
        }
    }
}

/// Why a poll ended the follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowEnd {
    /// The path could not be opened again after a rotation.
    Failed,
    /// More than [`MAX_ROTATIONS`] rotations within [`ROTATION_WINDOW`].
    TooManyRotations,
}

/// One thing a poll found, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowItem {
    /// Complete lines or pieces of long ones, oldest first.
    Lines(Vec<LogLine>),
    /// Bytes not read (rate cap, or the rest of a rotated file).
    Skipped {
        bytes: u64,
    },
    Truncated,
    Rotated,
    /// Always last: the follow cannot go on (the items before it still count). The follower
    /// must not be polled again.
    End(FollowEnd),
}

pub struct LogFollower {
    io: Box<dyn FollowIo>,
    offset: u64,
    /// The open file's size at the previous poll.
    last_open_size: u64,
    /// Bytes of an unfinished last line (at most [`MAX_LINE_BYTES`] between polls).
    carry: Vec<u8>,
    /// `carry` continues a piece already sent.
    carry_cont: bool,
    /// When the recent rotations happened (within [`ROTATION_WINDOW`]).
    rotations: VecDeque<Instant>,
}

impl std::fmt::Debug for LogFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogFollower")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

fn line(bytes: &[u8]) -> String {
    let l = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    String::from_utf8_lossy(l).into_owned()
}

/// Where to split `b` so the head is at most `max` bytes: before a UTF-8 lead byte when one is
/// within 3 bytes (the longest continuation), else at `max` (bytes that are not UTF-8).
fn split_point(b: &[u8], max: usize) -> usize {
    if b.len() <= max {
        return b.len();
    }
    let mut i = max;
    while i > 0 && max - i < 3 && (b[i] & 0xC0) == 0x80 {
        i -= 1;
    }
    if i == 0 || (b[i] & 0xC0) == 0x80 {
        max
    } else {
        i
    }
}

/// The end of a line, `bytes`, as pieces of at most [`MAX_LINE_BYTES`]. The first piece
/// continues an earlier one if `cont`.
fn pieces(out: &mut Vec<LogLine>, mut bytes: &[u8], mut cont: bool) {
    loop {
        let at = split_point(bytes, MAX_LINE_BYTES);
        let rest = &bytes[at..];
        out.push(LogLine {
            text: if rest.is_empty() {
                line(&bytes[..at])
            } else {
                String::from_utf8_lossy(&bytes[..at]).into_owned()
            },
            cut: !rest.is_empty(),
            cont,
        });
        if rest.is_empty() {
            return;
        }
        bytes = rest;
        cont = true;
    }
}

impl LogFollower {
    /// Start at the open file's current end.
    pub async fn start(mut io: Box<dyn FollowIo>) -> Result<Self, RemoteError> {
        let size = io.stat_open().await?.size;
        Ok(Self {
            io,
            offset: size,
            last_open_size: size,
            carry: Vec::new(),
            carry_cont: false,
            rotations: VecDeque::new(),
        })
    }

    fn clear_carry(&mut self) {
        self.carry.clear();
        self.carry_cont = false;
    }

    /// The read offset in the open file.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// One poll. Bounded: at most [`MAX_BYTES_PER_POLL`] bytes read from each of the old and
    /// (after a rotation, on the next poll) the new file, at most [`MAX_LINES_PER_POLL`] lines.
    pub async fn poll(&mut self) -> Result<Vec<FollowItem>, RemoteError> {
        let mut out = Vec::new();
        let path = self.io.stat_path().await?;
        let open = self.io.stat_open().await?;
        let truncated = open.size < self.offset;
        if truncated {
            out.push(FollowItem::Truncated);
            self.offset = 0;
            self.clear_carry();
        }
        let rotated = !truncated
            && path.is_some_and(|p| {
                p.size > open.size
                    || p.size < self.last_open_size
                    || p.mtime.zip(open.mtime).is_some_and(|(a, b)| a > b)
                    || p.uid != open.uid
                    || p.gid != open.gid
                    || p.permissions != open.permissions
            });
        self.last_open_size = open.size;
        self.read(open.size, rotated, &mut out).await?;
        if rotated {
            let rest = open.size.saturating_sub(self.offset);
            if rest > 0 {
                out.push(FollowItem::Skipped { bytes: rest });
            }
            if !self.carry.is_empty() {
                // The old file's last line, unfinished: it ends here.
                let mut l = Vec::new();
                pieces(&mut l, &std::mem::take(&mut self.carry), self.carry_cont);
                out.push(FollowItem::Lines(l));
            }
            self.carry_cont = false;
            let now = Instant::now();
            while self
                .rotations
                .front()
                .is_some_and(|t| now.duration_since(*t) >= ROTATION_WINDOW)
            {
                self.rotations.pop_front();
            }
            if self.rotations.len() >= MAX_ROTATIONS {
                out.push(FollowItem::End(FollowEnd::TooManyRotations));
                return Ok(out);
            }
            self.rotations.push_back(now);
            if self.io.reopen().await.is_err() {
                out.push(FollowItem::End(FollowEnd::Failed));
                return Ok(out);
            }
            out.push(FollowItem::Rotated);
            self.offset = 0;
            self.last_open_size = 0;
        }
        Ok(out)
    }

    /// Read what the cap allows of `[offset, size)` and split it into lines.
    async fn read(
        &mut self,
        size: u64,
        draining: bool,
        out: &mut Vec<FollowItem>,
    ) -> Result<(), RemoteError> {
        let mut avail = size.saturating_sub(self.offset);
        if avail > MAX_BACKLOG && !draining {
            let skip = avail - MAX_BYTES_PER_POLL;
            out.push(FollowItem::Skipped {
                bytes: skip + self.carry.len() as u64,
            });
            self.offset += skip;
            self.clear_carry();
            avail = MAX_BYTES_PER_POLL;
        }
        let want = avail.min(MAX_BYTES_PER_POLL);
        let mut buf: Vec<u8> = Vec::with_capacity(want as usize);
        while (buf.len() as u64) < want {
            let need = (want - buf.len() as u64).min(READ_CHUNK) as u32;
            let d = self
                .io
                .read_open(self.offset + buf.len() as u64, need)
                .await?;
            if d.is_empty() {
                break;
            }
            let short = d.len() < need as usize;
            buf.extend_from_slice(&d[..d.len().min(need as usize)]);
            if short {
                // Servers may answer short; the rest comes next poll.
                break;
            }
        }
        // Lines (a long one counts once, whatever its pieces).
        let mut lines = Vec::new();
        let mut count = 0usize;
        let mut consumed = 0usize;
        while count < MAX_LINES_PER_POLL {
            let Some(nl) = buf[consumed..].iter().position(|&b| b == b'\n') else {
                break;
            };
            let end = consumed + nl;
            let cont = std::mem::take(&mut self.carry_cont);
            if self.carry.is_empty() {
                pieces(&mut lines, &buf[consumed..end], cont);
            } else {
                self.carry.extend_from_slice(&buf[consumed..end]);
                pieces(&mut lines, &std::mem::take(&mut self.carry), cont);
            }
            count += 1;
            consumed = end + 1;
        }
        if count < MAX_LINES_PER_POLL {
            // No complete line left: the rest waits for its end, within the line cap. Past
            // it, whole pieces go now (cut) and the tail keeps waiting (a continuation).
            self.carry.extend_from_slice(&buf[consumed..]);
            consumed = buf.len();
            let mut start = 0;
            while self.carry.len() - start > MAX_LINE_BYTES {
                let at = start + split_point(&self.carry[start..], MAX_LINE_BYTES);
                lines.push(LogLine {
                    text: String::from_utf8_lossy(&self.carry[start..at]).into_owned(),
                    cut: true,
                    cont: self.carry_cont,
                });
                self.carry_cont = true;
                start = at;
            }
            self.carry.drain(..start);
        }
        self.offset += consumed as u64;
        if !lines.is_empty() {
            out.push(FollowItem::Lines(lines));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A file the test changes between polls: `files[open]` is the open one, `files.last()`
    /// is what the path names now.
    #[derive(Default)]
    struct Disk {
        files: Vec<(Vec<u8>, LogStat)>,
        open: usize,
        path_missing: bool,
        bytes_read: u64,
        fail_reopen: bool,
    }

    struct Mock(Arc<Mutex<Disk>>);

    fn stat_of(d: &(Vec<u8>, LogStat)) -> LogStat {
        LogStat {
            size: d.0.len() as u64,
            ..d.1
        }
    }

    impl FollowIo for Mock {
        fn stat_path(&mut self) -> IoFut<'_, Result<Option<LogStat>, RemoteError>> {
            let d = self.0.lock().unwrap();
            let r = if d.path_missing {
                None
            } else {
                d.files.last().map(stat_of)
            };
            Box::pin(async move { Ok(r) })
        }
        fn stat_open(&mut self) -> IoFut<'_, Result<LogStat, RemoteError>> {
            let d = self.0.lock().unwrap();
            let r = stat_of(&d.files[d.open]);
            Box::pin(async move { Ok(r) })
        }
        fn read_open(&mut self, offset: u64, len: u32) -> IoFut<'_, Result<Vec<u8>, RemoteError>> {
            let mut d = self.0.lock().unwrap();
            let f = &d.files[d.open].0;
            let off = (offset as usize).min(f.len());
            let end = (off + len as usize).min(f.len());
            let r = f[off..end].to_vec();
            d.bytes_read += r.len() as u64;
            Box::pin(async move { Ok(r) })
        }
        fn reopen(&mut self) -> IoFut<'_, Result<(), RemoteError>> {
            let mut d = self.0.lock().unwrap();
            if d.fail_reopen {
                return Box::pin(async { Err(RemoteError::Unreachable) });
            }
            d.open = d.files.len() - 1;
            Box::pin(async { Ok(()) })
        }
    }

    fn disk(content: &[u8]) -> Arc<Mutex<Disk>> {
        Arc::new(Mutex::new(Disk {
            files: vec![(
                content.to_vec(),
                LogStat {
                    mtime: Some(100),
                    uid: Some(1),
                    gid: Some(1),
                    permissions: Some(0o644),
                    ..Default::default()
                },
            )],
            ..Default::default()
        }))
    }

    fn append(d: &Arc<Mutex<Disk>>, i: usize, s: &[u8]) {
        d.lock().unwrap().files[i].0.extend_from_slice(s);
    }

    fn pieces_of(items: &[FollowItem]) -> Vec<LogLine> {
        items
            .iter()
            .filter_map(|i| match i {
                FollowItem::Lines(l) => Some(l.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn lines(items: &[FollowItem]) -> Vec<String> {
        pieces_of(items).into_iter().map(|l| l.text).collect()
    }

    /// The path now names a new, empty file (a later mtime).
    fn rotate(d: &Arc<Mutex<Disk>>) {
        let mut g = d.lock().unwrap();
        let st = g.files.last().unwrap().1;
        let mtime = st.mtime.map(|m| m + 1);
        g.files.push((Vec::new(), LogStat { mtime, ..st }));
    }

    #[tokio::test]
    async fn follows_new_lines_only_and_waits_for_line_ends() {
        let d = disk(b"old 1\nold 2\n");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        assert!(f.poll().await.unwrap().is_empty());
        append(&d, 0, b"new 1\r\nnew ");
        assert_eq!(lines(&f.poll().await.unwrap()), vec!["new 1"]);
        append(&d, 0, b"2\n");
        assert_eq!(lines(&f.poll().await.unwrap()), vec!["new 2"]);
    }

    #[tokio::test]
    async fn truncation_and_rotation_give_markers() {
        let d = disk(b"a\nb\n");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        // copytruncate: the same file shrinks below the offset.
        d.lock().unwrap().files[0].0 = b"c\n".to_vec();
        let items = f.poll().await.unwrap();
        assert_eq!(items[0], FollowItem::Truncated);
        assert_eq!(lines(&items), vec!["c"]);

        // Rename + create: the old file gets a last line, the path names a new empty file.
        append(&d, 0, b"last old\npartial");
        {
            let mut g = d.lock().unwrap();
            let st = g.files[0].1;
            g.files.push((
                Vec::new(),
                LogStat {
                    mtime: Some(200),
                    ..st
                },
            ));
        }
        let items = f.poll().await.unwrap();
        assert_eq!(lines(&items), vec!["last old", "partial"]);
        assert_eq!(items.last(), Some(&FollowItem::Rotated));
        append(&d, 1, b"fresh\n");
        assert_eq!(lines(&f.poll().await.unwrap()), vec!["fresh"]);

        // The path disappears for a while (renamed, not recreated): keep reading the old file.
        d.lock().unwrap().path_missing = true;
        append(&d, 1, b"more\n");
        let items = f.poll().await.unwrap();
        assert!(!items.contains(&FollowItem::Rotated));
        assert_eq!(lines(&items), vec!["more"]);

        // A new file smaller than ours was at the previous poll, same mtime and owner.
        {
            let mut g = d.lock().unwrap();
            g.path_missing = false;
            let st = g.files[1].1;
            g.files.push((b"x".to_vec(), st));
        }
        let items = f.poll().await.unwrap();
        assert_eq!(items.last(), Some(&FollowItem::Rotated));
    }

    #[tokio::test]
    async fn the_rate_cap_holds_and_skips_are_reported() {
        let d = disk(b"");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        let polls = 5u64;
        let mut delivered = 0u64;
        let mut skipped = 0u64;
        for _ in 0..polls {
            // 1 MiB of short lines per second.
            append(&d, 0, &b"0123456789abcde\n".repeat(64 * 1024));
            let before = d.lock().unwrap().bytes_read;
            let items = f.poll().await.unwrap();
            let read = d.lock().unwrap().bytes_read - before;
            assert!(read <= MAX_BYTES_PER_POLL, "bytes read per poll {read}");
            let l = lines(&items);
            assert!(l.len() <= MAX_LINES_PER_POLL, "lines per poll {}", l.len());
            delivered += l.iter().map(|s| s.len() as u64 + 1).sum::<u64>();
            for i in &items {
                if let FollowItem::Skipped { bytes } = i {
                    skipped += bytes;
                }
            }
        }
        assert!(delivered <= polls * MAX_BYTES_PER_POLL);
        assert!(skipped > 0, "falling behind is reported");
        // Everything past the offset is either delivered, reported skipped, or still pending
        // within the backlog bound.
        let size = d.lock().unwrap().files[0].0.len() as u64;
        assert!(size - f.offset() <= MAX_BACKLOG);
        assert_eq!(f.offset(), delivered + skipped);

        // A line longer than the cap is sent in pieces, not buffered without bound.
        let d = disk(b"");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        append(&d, 0, &vec![b'x'; MAX_LINE_BYTES + 10]);
        let mut got = Vec::new();
        for _ in 0..3 {
            got.extend(pieces_of(&f.poll().await.unwrap()));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].text.len(), MAX_LINE_BYTES);
        assert!(f.carry.len() <= MAX_LINE_BYTES);
    }

    /// Review F2: a long line arrives whole, in marked pieces of at most the line cap, split
    /// on a character boundary; the end of an unfinished one continues it.
    #[tokio::test]
    async fn long_lines_come_in_marked_pieces_with_nothing_lost() {
        let d = disk(b"");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        // A complete 40 KiB line with a 3-byte character across the first cut.
        let mut long = vec![b'a'; MAX_LINE_BYTES - 1];
        long.extend_from_slice("€".as_bytes());
        long.extend(vec![b'b'; 40 * 1024 - long.len()]);
        append(&d, 0, &long);
        append(&d, 0, b"\nshort\n");
        let got = pieces_of(&f.poll().await.unwrap());
        assert_eq!(got.len(), 4, "3 pieces + 1 line");
        assert!(got.iter().all(|l| l.text.len() <= MAX_LINE_BYTES));
        assert_eq!(
            got.iter().map(|l| (l.cut, l.cont)).collect::<Vec<_>>(),
            [(true, false), (true, true), (false, true), (false, false)]
        );
        assert!(!got.iter().any(|l| l.text.contains('\u{FFFD}')));
        let joined: String = got[..3].iter().map(|l| l.text.as_str()).collect();
        assert_eq!(joined.as_bytes(), &long[..]);
        assert_eq!(got[3].text, "short");

        // Unfinished past the cap: the head goes cut now, the end comes later as a continuation.
        append(&d, 0, &vec![b'x'; MAX_LINE_BYTES + 10]);
        let first = pieces_of(&f.poll().await.unwrap());
        assert_eq!(first.len(), 1);
        assert!(first[0].cut && !first[0].cont);
        append(&d, 0, b"yy\n");
        let rest = pieces_of(&f.poll().await.unwrap());
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].text, format!("{}yy", "x".repeat(10)));
        assert!(!rest[0].cut && rest[0].cont);
    }

    /// Review F5: a server that rotates on every poll ends the follow after the cap, and a
    /// failed reopen ends it too; either way the lines read in that poll still come first.
    #[tokio::test]
    async fn rotations_are_capped_and_a_failed_reopen_keeps_the_lines() {
        let d = disk(b"");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        for i in 0..MAX_ROTATIONS {
            let open = d.lock().unwrap().open;
            append(&d, open, format!("line {i}\n").as_bytes());
            rotate(&d);
            let items = f.poll().await.unwrap();
            assert_eq!(lines(&items), vec![format!("line {i}")]);
            assert_eq!(items.last(), Some(&FollowItem::Rotated), "rotation {i}");
        }
        let open = d.lock().unwrap().open;
        append(&d, open, b"last\n");
        rotate(&d);
        let items = f.poll().await.unwrap();
        assert_eq!(lines(&items), vec!["last"]);
        assert_eq!(
            items.last(),
            Some(&FollowItem::End(FollowEnd::TooManyRotations))
        );

        let d = disk(b"");
        let mut f = LogFollower::start(Box::new(Mock(d.clone()))).await.unwrap();
        append(&d, 0, b"kept\npartial");
        rotate(&d);
        d.lock().unwrap().fail_reopen = true;
        let items = f.poll().await.unwrap();
        assert_eq!(lines(&items), vec!["kept", "partial"]);
        assert_eq!(items.last(), Some(&FollowItem::End(FollowEnd::Failed)));
    }
}
