//! Framing: `u32 little-endian length || UTF-8 JSON`. Private to this crate: outside it, there
//! are only typed calls (see `transport`), so nobody else can build, send or receive a raw frame.
//!
//! This module moves bytes only. It never looks inside a frame; `proto` does that. It uses
//! nothing else from this crate, because some files in `tests/` compile it directly.
//!
//! # State (design appendix A3)
//! [`FrameReader`] and [`FrameWriter`] are the only way to move frames. Each remembers whether
//! its stream is still at the start of a frame. If not, it is *poisoned* for good: every later
//! call returns [`FrameError::Poisoned`] without touching the stream, even if the caller
//! ignored the first error. Use one reader and one writer per stream, for its whole life.
//! - Cancelling a read (dropping its future) **before the first byte** changes nothing: nothing
//!   was taken from the stream. Calling again with the same [`ReadDeadline`] keeps its end.
//! - Cancelling a read after its first byte, or a write once it has started, poisons.
//! - Any error (also a timeout before the first byte) and the end of the stream poison.
//! - A panic while a read or a write is being polled poisons, also in the very first poll:
//!   nobody knows what that poll did.
//!
//! A reader asks the stream for one byte, then for the other 3 header bytes, then for exactly
//! the body. It never asks for a byte after the frame and has no buffer of its own. The peer
//! check in `transport` depends on this, so **never put a buffered reader in front**.
//!
//! # Limits
//! A length of zero, or above the limit of the [`Direction`], is rejected right after the 4-byte
//! header has been read. Nothing is allocated for the body and the stream is not read again.
//!
//! # Deadlines
//! A deadline is an end time ([`tokio::time::Instant`]) that the caller computes **once**.
//! Neither small chunks nor cancelling and calling again can move it. The only duration is
//! `rest`, and its clock can't be restarted: cancelling after the first byte poisons.
//!
//! Reading ([`ReadDeadline`]):
//! - [`ReadDeadline::Until`]: a first frame or a reply, whole, by that time. Silence and a
//!   stalled frame are both [`TimeoutKind::WholeFrame`].
//! - [`ReadDeadline::IdleUntil`]: every later request. Before its first byte, the connection is
//!   idle and only `idle` counts ([`TimeoutKind::Idle`]). From its first byte on, only `rest`
//!   counts ([`TimeoutKind::Stalled`]). What is left of the idle time is never added to `rest`.
//!
//! The clock is checked before every read, so a call that starts after the end takes nothing,
//! even if data is waiting. If a read is already waiting, and its data and its end are both
//! there when it is polled again, it uses the data: a LockNow that arrived in time must not be
//! lost because this process was slow to run. The client needs a strict end, so it also checks
//! the clock after the read.
//!
//! Writing ([`FrameWriter::write`]): the end time covers the header, the body and the flush.
//! [`TimeoutKind::Write`] on expiry.
//!
//! # Close semantics
//! End of stream before the first byte of a frame is a clean close: `Ok(None)`. End of stream
//! inside a header or body is [`FrameError::Truncated`]. I/O errors are never taken for an end
//! of stream here. A successful write doesn't mean that the peer has read anything.
//!
//! # Memory
//! Bodies are held in a [`Frame`], which wipes its buffer on drop. Not wiped, and not
//! controllable from here: copies inside the OS pipe buffers, tokio's I/O buffers, and copies
//! the caller makes from [`Frame::as_bytes`].

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

/// Largest frame body a client may send (requests and the frozen first frames).
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;
/// Largest frame body the daemon may send.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// First frame of a connection: total time for the whole frame and the peer check.
pub const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(2);
/// Rest of a later frame, counted from its first byte.
pub const REST_OF_FRAME_TIMEOUT: Duration = Duration::from_secs(2);
/// Writing one reply, except for the next one (design appendix A9).
pub const REPLY_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// Writing the reply to `auditList`.
pub const AUDIT_REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(3);
/// Idle control connection (waiting for the first byte of the next request).
pub const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Which side's frames are being read or written. Selects the size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client to daemon: requests and the frozen first frames. 4 KiB.
    Request,
    /// Daemon to client: replies and results. 256 KiB.
    Response,
}

impl Direction {
    /// Largest accepted body length for this direction.
    pub const fn max_len(self) -> usize {
        match self {
            Direction::Request => MAX_REQUEST_BYTES,
            Direction::Response => MAX_RESPONSE_BYTES,
        }
    }
}

/// When a read must be finished. Compute it once, outside any loop, and pass the same value to
/// every call for the same frame. There is no duration to start again (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadDeadline {
    /// A first frame or a reply: the whole frame by this time.
    Until(Instant),
    /// Later requests: the first byte by `idle`, then everything else within `rest` of it.
    IdleUntil { idle: Instant, rest: Duration },
}

impl ReadDeadline {
    /// For a control connection that becomes idle **now**: 30 s until the next request's first
    /// byte, then 2 s for the rest. Call it when the idle time starts, not for each read.
    pub fn idle_from_now() -> Self {
        ReadDeadline::IdleUntil {
            idle: Instant::now() + CONTROL_IDLE_TIMEOUT,
            rest: REST_OF_FRAME_TIMEOUT,
        }
    }
}

/// Which deadline expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    /// A whole frame (a first frame or a reply) wasn't complete in time: silent or stalled.
    WholeFrame,
    /// No byte of the next frame arrived within the idle time.
    Idle,
    /// A frame started but did not complete in time.
    Stalled,
    /// Writing did not complete in time.
    Write,
}

/// Framing error. Carries no data from the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Length 0.
    #[error("empty frame")]
    Empty,
    /// Length above the limit of the direction. Nothing was allocated.
    #[error("frame too large")]
    TooLarge,
    /// The stream ended inside a frame.
    #[error("frame cut short")]
    Truncated,
    #[error("timed out: {0:?}")]
    TimedOut(TimeoutKind),
    /// I/O error. Only the kind is kept.
    #[error("i/o error: {0:?}")]
    Io(io::ErrorKind),
    /// An earlier read or write failed, ended, panicked or was cancelled partway. Nothing was
    /// done.
    #[error("the stream can't be used any more")]
    Poisoned,
}

/// One frame body (UTF-8 JSON, without the length prefix). The buffer is wiped on drop.
/// `Debug` shows only the length: a frame can hold a SAS or a QR token.
pub struct Frame(Zeroizing<Vec<u8>>);

impl Frame {
    pub(crate) fn from_vec(bytes: Zeroizing<Vec<u8>>) -> Self {
        Frame(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Frame(<{} bytes>)", self.0.len())
    }
}

fn io_err(e: io::Error) -> FrameError {
    FrameError::Io(e.kind())
}

/// `timeout_at` polls its future before it looks at the clock, so it would still take data, or
/// write, in a call that starts after the end.
fn check_clock(end: Instant, kind: TimeoutKind) -> Result<(), FrameError> {
    if Instant::now() >= end {
        return Err(FrameError::TimedOut(kind));
    }
    Ok(())
}

/// Fill `buf` completely before `deadline`. End of stream is [`FrameError::Truncated`].
async fn fill<R>(
    r: &mut R,
    buf: &mut [u8],
    deadline: Instant,
    kind: TimeoutKind,
) -> Result<(), FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut pos = 0;
    while pos < buf.len() {
        check_clock(deadline, kind)?;
        match timeout_at(deadline, r.read(&mut buf[pos..])).await {
            Err(_) => return Err(FrameError::TimedOut(kind)),
            Ok(Err(e)) => return Err(io_err(e)),
            Ok(Ok(0)) => return Err(FrameError::Truncated),
            Ok(Ok(n)) => pos += n,
        }
    }
    Ok(())
}

/// Runs `future`, the only step that may be cancelled without poisoning. `poisoned` is set
/// before each poll and cleared only if that poll returns "pending". So a poll that panics
/// leaves it set (also the first one), and so does a poll that finishes, but dropping the
/// future between polls doesn't.
///
/// `thread::panicking()` can't replace this: it is also true during someone else's panic.
async fn poison_unless_pending<F: Future>(poisoned: &mut bool, future: F) -> F::Output {
    let mut future = pin!(future);
    poll_fn(|cx| {
        *poisoned = true;
        let polled = future.as_mut().poll(cx);
        if polled.is_pending() {
            *poisoned = false;
        }
        polled
    })
    .await
}

/// Reads frames from one stream. See the module docs for when it is poisoned.
#[derive(Debug, Default)]
pub struct FrameReader {
    poisoned: bool,
}

impl FrameReader {
    pub const fn new() -> Self {
        FrameReader { poisoned: false }
    }

    /// True if every later read fails. The stream should then be closed.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Reads one frame. Always pass the same stream.
    ///
    /// Returns `Ok(None)` when the stream ended cleanly before the first byte of a frame.
    /// The length is checked against `direction` as soon as the 4 header bytes are in; a bad
    /// length returns without allocating and without reading further.
    pub async fn read<R>(
        &mut self,
        r: &mut R,
        direction: Direction,
        deadline: ReadDeadline,
    ) -> Result<Option<Frame>, FrameError>
    where
        R: AsyncRead + Unpin,
    {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        let (first_by, first_kind) = match deadline {
            ReadDeadline::Until(end) => (end, TimeoutKind::WholeFrame),
            ReadDeadline::IdleUntil { idle, .. } => (idle, TimeoutKind::Idle),
        };
        let mut header = [0u8; 4];
        let first = async {
            check_clock(first_by, first_kind)?;
            match timeout_at(first_by, r.read(&mut header[..1])).await {
                Err(_) => Err(FrameError::TimedOut(first_kind)),
                Ok(read) => read.map_err(io_err),
            }
        };
        // Once this returns, the reader is poisoned. Only a complete frame undoes that.
        if poison_unless_pending(&mut self.poisoned, first).await? == 0 {
            return Ok(None);
        }
        let (rest_by, kind) = match deadline {
            ReadDeadline::Until(_) => (first_by, first_kind),
            // The rest-of-frame clock starts now, not when the call started.
            ReadDeadline::IdleUntil { rest, .. } => (Instant::now() + rest, TimeoutKind::Stalled),
        };

        fill(r, &mut header[1..], rest_by, kind).await?;
        let len = u32::from_le_bytes(header) as usize;
        if len == 0 {
            return Err(FrameError::Empty);
        }
        if len > direction.max_len() {
            return Err(FrameError::TooLarge);
        }

        // `len` is within the limit: this is the only allocation.
        let mut body = Zeroizing::new(vec![0u8; len]);
        fill(r, &mut body, rest_by, kind).await?;
        self.poisoned = false;
        Ok(Some(Frame(body)))
    }
}

async fn write_all_by<W>(w: &mut W, buf: &[u8], end: Instant) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    check_clock(end, TimeoutKind::Write)?;
    match timeout_at(end, w.write_all(buf)).await {
        Err(_) => Err(FrameError::TimedOut(TimeoutKind::Write)),
        Ok(Err(e)) => Err(io_err(e)),
        Ok(Ok(())) => Ok(()),
    }
}

/// Writes frames to one stream. See the module docs for when it is poisoned.
#[derive(Debug, Default)]
pub struct FrameWriter {
    poisoned: bool,
}

impl FrameWriter {
    pub const fn new() -> Self {
        FrameWriter { poisoned: false }
    }

    /// True if every later write fails. The stream should then be closed.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Writes one frame and flushes, all before `end`. Always pass the same stream. Once this
    /// has been polled, cancelling it (or a panic) poisons the writer: part of the frame may be
    /// on the wire. Dropping it before its first poll does nothing.
    ///
    /// The length is checked against `direction` first, so neither side can send an oversized
    /// or empty frame.
    pub async fn write<W>(
        &mut self,
        w: &mut W,
        frame: &Frame,
        direction: Direction,
        end: Instant,
    ) -> Result<(), FrameError>
    where
        W: AsyncWrite + Unpin,
    {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        self.poisoned = true;
        write_frame(w, frame, direction, end).await?;
        self.poisoned = false;
        Ok(())
    }
}

async fn write_frame<W>(
    w: &mut W,
    frame: &Frame,
    direction: Direction,
    end: Instant,
) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let len = frame.len();
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > direction.max_len() {
        return Err(FrameError::TooLarge);
    }
    let header = u32::try_from(len)
        .map_err(|_| FrameError::TooLarge)?
        .to_le_bytes();
    write_all_by(w, &header, end).await?;
    write_all_by(w, frame.as_bytes(), end).await?;
    match timeout_at(end, w.flush()).await {
        Err(_) => Err(FrameError::TimedOut(TimeoutKind::Write)),
        Ok(Err(e)) => Err(io_err(e)),
        Ok(Ok(())) => Ok(()),
    }
}
