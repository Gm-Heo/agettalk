//! `FramedIo` rules on in-memory streams. The typed calls are in `typed_tests.rs`, and real
//! pipes are in `windows_tests.rs`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::{ConnError, FramedIo};
use crate::frame::{Direction, Frame, FrameError, ReadDeadline};

const LIMIT: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(50);

/// A read within 4 s from now.
fn read_by() -> ReadDeadline {
    ReadDeadline::Until(Instant::now() + Duration::from_secs(4))
}

/// A write within 2 s from now.
fn write_by() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[tokio::test]
async fn read_cancelled_before_the_first_byte_changes_nothing() {
    let (a, mut b) = duplex(64);
    let mut io = FramedIo::new(a);
    assert!(
        timeout(SHORT, io.read(Direction::Request, read_by()))
            .await
            .is_err()
    );
    b.write_all(&[2, 0, 0, 0, b'{', b'}']).await.unwrap();
    let frame = timeout(LIMIT, io.read(Direction::Request, read_by()))
        .await
        .unwrap();
    assert_eq!(frame.unwrap().unwrap().as_bytes(), b"{}");
}

#[tokio::test]
async fn read_cancelled_partway_closes_the_stream() {
    // Inside the header, at its end, and inside the body.
    for sent in [1, 4, 5] {
        let (a, mut b) = duplex(64);
        let mut io = FramedIo::new(a);
        b.write_all(&[2, 0, 0, 0, b'{', b'}'][..sent])
            .await
            .unwrap();
        assert!(
            timeout(SHORT, io.read(Direction::Request, read_by()))
                .await
                .is_err()
        );
        assert!(io.stream_mut().is_none(), "{sent} bytes");
        let again = io.read(Direction::Request, read_by()).await;
        assert_eq!(again.unwrap_err(), ConnError::Closed);
        // The other side sees the close.
        let end = timeout(LIMIT, b.read(&mut [0u8; 8])).await.unwrap();
        assert_eq!(end.unwrap(), 0);
    }
}

#[tokio::test]
async fn cancelled_write_closes_the_stream() {
    let (a, mut b) = duplex(8); // too small for the frame, so the write blocks partway
    let mut io = FramedIo::new(a);
    let frame = Frame::from_vec(Zeroizing::new(vec![b' '; 100]));
    assert!(
        timeout(SHORT, io.write(&frame, Direction::Request, write_by()))
            .await
            .is_err()
    );
    assert_eq!(
        io.write(&frame, Direction::Request, write_by()).await,
        Err(ConnError::Closed)
    );
    let mut rest = Vec::new();
    timeout(LIMIT, b.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest.len(), 8);
}

#[tokio::test]
async fn errors_and_end_of_stream_close_the_stream() {
    let (a, mut b) = duplex(64);
    let mut io = FramedIo::new(a);
    b.write_all(&[0, 0, 0, 0]).await.unwrap(); // empty frame
    assert!(io.read(Direction::Request, read_by()).await.is_err());
    assert!(io.stream_mut().is_none());

    let (a, b) = duplex(64);
    let mut io = FramedIo::new(a);
    drop(b);
    assert!(
        io.read(Direction::Request, read_by())
            .await
            .unwrap()
            .is_none()
    );
    assert!(io.stream_mut().is_none());

    // A timeout before the first byte is an error, not a cancellation.
    let (a, _b) = duplex(64);
    let mut io = FramedIo::new(a);
    let silent = io.read(
        Direction::Request,
        ReadDeadline::Until(Instant::now() + SHORT),
    );
    assert!(silent.await.is_err());
    assert!(io.stream_mut().is_none());
}

/// A read that fails closes the other direction too, and the other way round.
#[tokio::test]
async fn a_poisoned_direction_closes_both() {
    let frame = Frame::from_vec(Zeroizing::new(b"{}".to_vec()));
    let (a, mut b) = duplex(64);
    let mut io = FramedIo::new(a);
    b.write_all(&[2, 0, 0, 0, b'{']).await.unwrap();
    let partway = timeout(SHORT, io.read(Direction::Request, read_by())).await;
    assert!(partway.is_err());
    let write = io.write(&frame, Direction::Response, write_by()).await;
    assert_eq!(write, Err(ConnError::Closed));
    let mut got = Vec::new();
    b.read_to_end(&mut got).await.unwrap();
    assert!(got.is_empty());

    let (a, mut b) = duplex(3);
    let mut io = FramedIo::new(a);
    b.write_all(&[2, 0, 0]).await.unwrap(); // a frame is on its way
    assert!(
        timeout(SHORT, io.write(&frame, Direction::Response, write_by()))
            .await
            .is_err()
    );
    let read = io.read(Direction::Request, read_by()).await;
    assert_eq!(read.unwrap_err(), ConnError::Closed);
}

// ---------------------------------------------------------------------------
// Error 233 (appendix A6). `windows_tests.rs` has the same on real pipes.
// ---------------------------------------------------------------------------

/// Gives these bytes, then this error. Accepts every write, or fails with the same error.
pub(super) struct Fails {
    pub(super) bytes: Vec<u8>,
    pub(super) error: fn() -> io::Error,
    pub(super) writes_fail: bool,
}

impl AsyncRead for Fails {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.bytes.is_empty() {
            return Poll::Ready(Err((self.error)()));
        }
        let n = self.bytes.len().min(buf.remaining());
        buf.put_slice(&self.bytes[..n]);
        self.bytes.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Fails {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(if self.writes_fail {
            Err((self.error)())
        } else {
            Ok(b.len())
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn read_then_error(bytes: &[u8], error: fn() -> io::Error) -> Result<Option<()>, ConnError> {
    let mut io = FramedIo::new(Fails {
        bytes: bytes.to_vec(),
        error,
        writes_fail: false,
    });
    let result = io.read(Direction::Response, read_by()).await;
    assert!(io.stream_mut().is_none(), "always closed afterwards");
    Ok(result?.map(drop))
}

#[cfg(windows)]
#[tokio::test]
async fn only_error_233_is_the_end_of_the_stream() {
    let disconnected = || io::Error::from_raw_os_error(233);
    assert_eq!(read_then_error(&[], disconnected).await, Ok(None));
    for partway in [&[2][..], &[2, 0, 0, 0], &[2, 0, 0, 0, b'{']] {
        assert_eq!(
            read_then_error(partway, disconnected).await,
            Err(ConnError::Frame(FrameError::Truncated)),
            "{partway:?}"
        );
    }
    // A write with the same error is still an error.
    let mut io = FramedIo::new(Fails {
        bytes: Vec::new(),
        error: disconnected,
        writes_fail: true,
    });
    let frame = Frame::from_vec(Zeroizing::new(b"{}".to_vec()));
    let write = io.write(&frame, Direction::Request, write_by()).await;
    assert!(
        matches!(write, Err(ConnError::Frame(FrameError::Io(_)))),
        "{write:?}"
    );
}

#[tokio::test]
async fn other_io_errors_are_never_the_end_of_the_stream() {
    let errors: [fn() -> io::Error; 8] = [
        // On Windows: ERROR_NO_SYSTEM_RESOURCES (same error kind as 233), ERROR_PIPE_BUSY,
        // ERROR_NO_DATA and ERROR_OPERATION_ABORTED.
        || io::Error::from_raw_os_error(1450),
        || io::Error::from_raw_os_error(231),
        || io::Error::from_raw_os_error(232),
        || io::Error::from_raw_os_error(995),
        // The same kinds without an OS code, and one whose text mentions it.
        || io::ErrorKind::NotConnected.into(),
        || io::ErrorKind::BrokenPipe.into(),
        || io::ErrorKind::UnexpectedEof.into(),
        || io::Error::other("os error 233"),
    ];
    for error in errors {
        let expected = Err(ConnError::Frame(FrameError::Io(error().kind())));
        for bytes in [&[][..], &[2], &[2, 0, 0, 0], &[2, 0, 0, 0, b'{']] {
            let result = read_then_error(bytes, error).await;
            assert_eq!(result, expected, "{:?} after {bytes:?}", error());
        }
    }
}

// ---------------------------------------------------------------------------
// A panic in a read or a write (appendices A3, A9, A13)
// ---------------------------------------------------------------------------

/// Gives `bytes` one at a time, then panics inside `poll_read`. Every write panics once
/// `write_room` bytes have been taken.
pub(super) struct Panics {
    pub(super) bytes: Vec<u8>,
    pub(super) write_room: usize,
}

impl AsyncRead for Panics {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(
            !self.bytes.is_empty(),
            "test stream: panic partway through a read"
        );
        let byte = self.bytes.remove(0);
        buf.put_slice(&[byte]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Panics {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(
            self.write_room > 0,
            "test stream: panic partway through a write"
        );
        let n = b.len().min(self.write_room);
        self.write_room -= n;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls `future` once and catches a panic (`true`). The future is dropped before this returns,
/// as it would be when a task unwinds. Run it inside a runtime: the frame code makes timers.
pub(super) fn panics_when_polled<F: Future>(future: F) -> bool {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        future.as_mut().poll(&mut cx).is_ready()
    }));
    drop(future);
    polled.is_err()
}

/// The panic message of the test stream appears in the test output. It is expected.
#[tokio::test]
async fn a_panic_in_any_read_poll_poisons_and_closes_the_connection() {
    let frame = Frame::from_vec(Zeroizing::new(b"{}".to_vec()));
    // In the very first poll, after the first byte (the rest of the header is missing), after
    // the header, inside the body.
    for taken in [0usize, 1, 4, 5] {
        let mut io = FramedIo::new(Panics {
            bytes: [2u8, 0, 0, 0, b'{', b'}'][..taken].to_vec(),
            write_room: usize::MAX,
        });
        assert!(
            panics_when_polled(io.read(Direction::Request, read_by())),
            "{taken} bytes: it should have panicked"
        );
        assert!(io.stream_mut().is_none(), "{taken} bytes: still open");
        let again = io.read(Direction::Request, read_by()).await;
        assert_eq!(again.unwrap_err(), ConnError::Closed, "{taken} bytes");
        let write = io.write(&frame, Direction::Request, write_by()).await;
        assert_eq!(write, Err(ConnError::Closed), "{taken} bytes");
    }
}

#[tokio::test]
async fn a_panic_in_any_write_poll_poisons_and_closes_the_connection() {
    let frame = Frame::from_vec(Zeroizing::new(vec![b' '; 100]));
    // In the very first poll, inside the header, at its end, and inside the body.
    for room in [0usize, 1, 4, 5, 50] {
        let mut io = FramedIo::new(Panics {
            bytes: Vec::new(),
            write_room: room,
        });
        assert!(
            panics_when_polled(io.write(&frame, Direction::Request, write_by())),
            "{room} bytes: it should have panicked"
        );
        assert!(io.stream_mut().is_none(), "{room} bytes: still open");
        let again = io.write(&frame, Direction::Request, write_by()).await;
        assert_eq!(again, Err(ConnError::Closed), "{room} bytes");
        let read = io.read(Direction::Request, read_by()).await;
        assert_eq!(read.unwrap_err(), ConnError::Closed, "{room} bytes");
    }
}

/// Dropping the future partway through a write is the same as a panic: the connection is
/// closed whichever the place, and nothing follows the partial frame. (The same for a read is
/// `read_cancelled_partway_closes_the_stream`.)
#[tokio::test]
async fn dropping_a_write_partway_closes_the_connection() {
    let frame = Frame::from_vec(Zeroizing::new(vec![b' '; 100]));
    // A write that stops after its header (4 bytes of room), and inside its body.
    for room in [4usize, 40] {
        let (a, mut b) = duplex(room);
        let mut io = FramedIo::new(a);
        assert!(
            timeout(SHORT, io.write(&frame, Direction::Request, write_by()))
                .await
                .is_err()
        );
        assert!(io.stream_mut().is_none(), "room {room}");
        let mut seen = Vec::new();
        timeout(LIMIT, b.read_to_end(&mut seen))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seen.len(), room, "nothing after the partial frame");
    }
}

/// Pending the first time, then panics.
struct PendingThenPanics(bool);

impl AsyncRead for PendingThenPanics {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.0, "test stream: panic in a later poll");
        self.0 = true;
        Poll::Pending
    }
}

/// A pending poll doesn't hide a panic in a later one, still before the first byte.
#[tokio::test]
async fn a_panic_after_a_pending_poll_poisons_the_reader() {
    let mut stream = PendingThenPanics(false);
    let mut reader = crate::frame::FrameReader::new();
    let mut read = Box::pin(reader.read(&mut stream, Direction::Request, read_by()));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert!(panics_when_polled(read));
    assert!(reader.is_poisoned());
}

/// Polls `io.read` once, so that it waits for its first byte. Then drops that read, either
/// normally or while an unrelated panic unwinds.
fn drop_waiting_read(io: &mut FramedIo<tokio::io::DuplexStream>, panicking: bool) {
    let mut read = Box::pin(io.read(Direction::Request, read_by()));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _read = read;
        assert!(!panicking, "an unrelated panic, expected by this test");
    }));
    assert_eq!(dropped.is_err(), panicking);
}

/// Fails closed: during a panic, nobody can tell whether it has to do with this connection. A
/// normal cancellation at the same point is the control, and keeps it open.
#[tokio::test]
async fn dropping_a_waiting_read_during_an_unrelated_panic_closes_the_connection() {
    for panicking in [false, true] {
        let (a, mut b) = duplex(64);
        let mut io = FramedIo::new(a);
        drop_waiting_read(&mut io, panicking);
        assert_eq!(io.is_open(), !panicking);
        let sent = b.write_all(&[2, 0, 0, 0, b'{', b'}']).await;
        let read = io.read(Direction::Request, read_by()).await;
        if panicking {
            assert_eq!(read.unwrap_err(), ConnError::Closed);
        } else {
            sent.unwrap();
            assert_eq!(read.unwrap().unwrap().as_bytes(), b"{}");
        }
    }
}

/// The state survives the change of type that a checked connection goes through.
#[tokio::test]
async fn a_boxed_connection_keeps_its_state() {
    let (a, mut b) = duplex(64);
    b.write_all(&[2, 0, 0, 0, b'{', b'}']).await.unwrap();
    let mut conn = FramedIo::new(a).boxed();
    let frame = conn.read(Direction::Request, read_by()).await.unwrap();
    assert_eq!(frame.unwrap().as_bytes(), b"{}");

    let (a, _b) = duplex(64);
    let mut io = FramedIo::new(a);
    io.close();
    let mut conn = io.boxed();
    let read = conn.read(Direction::Request, read_by()).await;
    assert_eq!(read.unwrap_err(), ConnError::Closed);
}
