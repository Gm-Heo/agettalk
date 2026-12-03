//! Framing tests: limits, split / combined / truncated frames and total deadlines (with Tokio's
//! paused clock). A length that is too large must be refused by looking at what the reader does,
//! not by assuming it.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use frame::*;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, sleep};

/// The framing module is private, so that nobody outside the crate can use raw frames. This
/// compiles the same source file as the crate, so it tests the real code.
#[path = "../src/frame.rs"]
#[allow(dead_code)]
mod frame;

/// A reader that hands out scripted chunks, then end of stream. Counts what was taken.
struct Scripted {
    chunks: VecDeque<Vec<u8>>,
    consumed: usize,
    polls: usize,
}

impl Scripted {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
        Scripted {
            chunks: chunks.into_iter().filter(|c| !c.is_empty()).collect(),
            consumed: 0,
            polls: 0,
        }
    }

    fn one(bytes: Vec<u8>) -> Self {
        Self::new(vec![bytes])
    }

    fn drip(bytes: &[u8]) -> Self {
        Self::new(bytes.iter().map(|b| vec![*b]).collect())
    }

    fn remaining(&self) -> usize {
        self.chunks.iter().map(Vec::len).sum()
    }
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.polls += 1;
        let Some(front) = self.chunks.front_mut() else {
            return Poll::Ready(Ok(())); // end of stream
        };
        let n = front.len().min(buf.remaining());
        buf.put_slice(&front[..n]);
        front.drain(..n);
        if front.is_empty() {
            self.chunks.pop_front();
        }
        self.consumed += n;
        Poll::Ready(Ok(()))
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
}

const LONG: Duration = Duration::from_secs(3600);
/// For tests of one write. The crate itself only has limits for particular replies.
const WRITE_LIMIT: Duration = Duration::from_secs(2);

/// A whole frame within an hour from now.
fn whole() -> ReadDeadline {
    ReadDeadline::Until(Instant::now() + LONG)
}

/// The first frame of a connection that is accepted now.
fn first_frame() -> ReadDeadline {
    ReadDeadline::Until(Instant::now() + FIRST_FRAME_TIMEOUT)
}

/// One read with a new reader, for tests of a single frame.
async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    direction: Direction,
    deadline: ReadDeadline,
) -> Result<Option<Frame>, FrameError> {
    FrameReader::new().read(r, direction, deadline).await
}

/// One write with a new writer.
async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &Frame,
    direction: Direction,
    total: Duration,
) -> Result<(), FrameError> {
    let end = Instant::now() + total;
    FrameWriter::new().write(w, frame, direction, end).await
}

async fn read_one(bytes: Vec<u8>, dir: Direction) -> Result<Option<Frame>, FrameError> {
    read_frame(&mut Scripted::one(bytes), dir, whole()).await
}

fn bytes_of(f: Option<Frame>) -> Vec<u8> {
    f.expect("a frame").as_bytes().to_vec()
}

// ---- limits ----------------------------------------------------------------------------------

#[tokio::test]
async fn request_limit_is_4096_exactly() {
    for n in [1usize, 2, 4095, 4096] {
        let f = read_one(framed(&body(n)), Direction::Request)
            .await
            .unwrap();
        assert_eq!(bytes_of(f), body(n), "{n}");
    }
    assert_eq!(
        read_one(framed(&body(4097)), Direction::Request)
            .await
            .err(),
        Some(FrameError::TooLarge)
    );
}

#[tokio::test]
async fn response_limit_is_256_kib_exactly() {
    for n in [4097usize, 65_536, 262_143, 262_144] {
        let f = read_one(framed(&body(n)), Direction::Response)
            .await
            .unwrap();
        assert_eq!(f.unwrap().len(), n, "{n}");
    }
    assert_eq!(
        read_one(framed(&body(262_145)), Direction::Response)
            .await
            .err(),
        Some(FrameError::TooLarge)
    );
    assert_eq!(MAX_REQUEST_BYTES, 4096);
    assert_eq!(MAX_RESPONSE_BYTES, 262_144);
}

#[tokio::test]
async fn zero_length_is_rejected_in_both_directions() {
    for dir in [Direction::Request, Direction::Response] {
        assert_eq!(
            read_one(vec![0, 0, 0, 0], dir).await.err(),
            Some(FrameError::Empty)
        );
    }
}

/// The reader must stop after the 4 header bytes: it must not read the body of a frame whose
/// length it refuses. The body bytes stay in the stream.
#[tokio::test]
async fn too_large_length_is_refused_after_exactly_the_header_without_reading_more() {
    for (dir, len) in [
        (Direction::Request, 4097u32),
        (Direction::Request, 65_536),
        (Direction::Request, 262_144),
        (Direction::Request, u32::MAX),
        (Direction::Response, 262_145),
        (Direction::Response, u32::MAX),
        (Direction::Response, 0x8000_0000),
    ] {
        // Plenty of bytes behind the header, as a hostile sender would provide.
        let mut data = len.to_le_bytes().to_vec();
        data.extend(body(10_000));
        let mut reader = Scripted::one(data);
        let err = read_frame(&mut reader, dir, whole()).await.err();
        assert_eq!(err, Some(FrameError::TooLarge), "{dir:?} {len}");
        assert_eq!(
            reader.consumed, 4,
            "{dir:?} {len}: must stop after the header"
        );
        assert_eq!(reader.remaining(), 10_000, "{dir:?} {len}");
    }
    // The same for a zero length.
    let mut reader = Scripted::one([vec![0, 0, 0, 0], body(50)].concat());
    let err = read_frame(&mut reader, Direction::Request, whole())
        .await
        .err();
    assert_eq!(err, Some(FrameError::Empty));
    assert_eq!(reader.consumed, 4);
}

#[tokio::test]
async fn refusal_does_not_wait_for_a_body_that_never_comes() {
    // Only the header exists and the stream then stays open: a reader that tried to read the
    // body would hit the deadline instead of returning TooLarge.
    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&4097u32.to_le_bytes()).await.unwrap();
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        read_frame(&mut server, Direction::Request, whole()),
    )
    .await
    .expect("must return at once");
    assert_eq!(r.err(), Some(FrameError::TooLarge));
}

// ---- split, combined, truncated -----------------------------------------------------------------

#[tokio::test]
async fn one_byte_at_a_time_and_every_split_point() {
    let data = framed(&body(300));
    let mut r = Scripted::drip(&data);
    let f = read_frame(&mut r, Direction::Request, whole())
        .await
        .unwrap();
    assert_eq!(bytes_of(f), body(300));
    assert!(r.polls >= data.len());

    for split in 1..data.len() {
        let mut r = Scripted::new(vec![data[..split].to_vec(), data[split..].to_vec()]);
        let f = read_frame(&mut r, Direction::Request, whole())
            .await
            .unwrap();
        assert_eq!(bytes_of(f), body(300), "split at {split}");
    }
    // three-way splits inside the header
    for (a, b) in [(1, 2), (1, 3), (2, 3), (1, 4), (3, 5)] {
        let mut r = Scripted::new(vec![
            data[..a].to_vec(),
            data[a..b].to_vec(),
            data[b..].to_vec(),
        ]);
        let f = read_frame(&mut r, Direction::Request, whole())
            .await
            .unwrap();
        assert_eq!(bytes_of(f), body(300), "split {a},{b}");
    }
}

#[tokio::test]
async fn combined_frames_are_read_one_by_one_without_over_reading() {
    let a = body(10);
    let b = body(4096);
    let c = body(1);
    let mut all = framed(&a);
    all.extend(framed(&b));
    all.extend(framed(&c));
    let mut r = Scripted::one(all);
    let mut reader = FrameReader::new();
    let next = ReadDeadline::idle_from_now();
    for (i, want) in [&a, &b, &c].into_iter().enumerate() {
        let f = reader.read(&mut r, Direction::Request, next).await;
        assert_eq!(bytes_of(f.unwrap()), *want, "frame {i}");
    }
    assert_eq!(r.consumed, 4 * 3 + 10 + 4096 + 1);
    let end = reader.read(&mut r, Direction::Request, next).await;
    assert!(end.unwrap().is_none());
}

#[tokio::test]
async fn clean_close_between_frames_is_not_an_error_but_a_cut_frame_is() {
    // Nothing at all: a clean close.
    for dl in [first_frame(), ReadDeadline::idle_from_now()] {
        let r = read_frame(&mut Scripted::new(vec![]), Direction::Request, dl).await;
        assert!(matches!(r, Ok(None)));
    }
    // Close after a complete frame: the frame, then a clean close.
    let mut r = Scripted::one(framed(&body(5)));
    let mut reader = FrameReader::new();
    let next = ReadDeadline::idle_from_now();
    let first = reader.read(&mut r, Direction::Request, next).await;
    assert!(first.unwrap().is_some());
    let end = reader.read(&mut r, Direction::Request, next).await;
    assert!(matches!(end, Ok(None)));
    // Cut inside the header: 1, 2, 3 bytes.
    for n in 1..4 {
        let data = framed(&body(5));
        for dl in [first_frame(), ReadDeadline::idle_from_now()] {
            let r = read_frame(
                &mut Scripted::one(data[..n].to_vec()),
                Direction::Request,
                dl,
            )
            .await;
            assert_eq!(r.err(), Some(FrameError::Truncated), "{n} header bytes");
        }
    }
    // Cut inside the body: 0 body bytes, 1, and one short.
    let data = framed(&body(50));
    for n in [4usize, 5, 53] {
        for dl in [first_frame(), ReadDeadline::idle_from_now()] {
            let r = read_frame(
                &mut Scripted::one(data[..n].to_vec()),
                Direction::Request,
                dl,
            )
            .await;
            assert_eq!(r.err(), Some(FrameError::Truncated), "{n} bytes of 54");
        }
    }
    // Over a real stream: the peer closes in the middle of a frame.
    let (mut client, mut server) = tokio::io::duplex(1024);
    client.write_all(&data[..20]).await.unwrap();
    drop(client);
    let r = read_frame(&mut server, Direction::Request, first_frame()).await;
    assert_eq!(r.err(), Some(FrameError::Truncated));
}

#[tokio::test]
async fn frame_debug_shows_only_the_length() {
    let f = read_one(framed(b"secret-sas-987654"), Direction::Request)
        .await
        .unwrap()
        .unwrap();
    let text = format!("{f:?} {f:#?}");
    assert!(!text.contains("987654") && !text.contains("secret"));
    assert!(text.contains("17"));
}

// ---- deadlines (paused clock) ---------------------------------------------------------------------

/// Write `bytes` into `w` one byte at a time with `gap` between bytes, after `start_after`.
/// Then keep `w` open forever (no end of stream).
fn drip_writer(
    mut w: tokio::io::DuplexStream,
    bytes: Vec<u8>,
    start_after: Duration,
    gap: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        sleep(start_after).await;
        for (i, b) in bytes.iter().enumerate() {
            if i > 0 {
                sleep(gap).await;
            }
            if w.write_all(&[*b]).await.is_err() {
                return;
            }
        }
        std::future::pending::<()>().await;
    })
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[tokio::test(start_paused = true)]
async fn first_frame_deadline_is_total_and_small_chunks_do_not_extend_it() {
    // One byte every 600 ms: the frame would take about 12 s, each gap is far below 2 s.
    let (w, mut r) = tokio::io::duplex(1024);
    let _writer = drip_writer(w, framed(&body(16)), ms(0), ms(600));
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, first_frame()).await;
    assert_eq!(
        res.err(),
        Some(FrameError::TimedOut(TimeoutKind::WholeFrame))
    );
    assert_eq!(start.elapsed(), Duration::from_secs(2));
}

#[tokio::test(start_paused = true)]
async fn first_frame_deadline_fires_on_silence_at_exactly_two_seconds() {
    let (_w, mut r) = tokio::io::duplex(1024);
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, first_frame()).await;
    assert_eq!(
        res.err(),
        Some(FrameError::TimedOut(TimeoutKind::WholeFrame))
    );
    assert_eq!(start.elapsed(), Duration::from_secs(2));
}

#[tokio::test(start_paused = true)]
async fn first_frame_that_finishes_inside_the_deadline_is_accepted() {
    // 7 bytes, one every 250 ms: done at 1.5 s.
    let (w, mut r) = tokio::io::duplex(1024);
    let _writer = drip_writer(w, framed(&body(3)), ms(0), ms(250));
    let start = Instant::now();
    let f = read_frame(&mut r, Direction::Request, first_frame())
        .await
        .unwrap();
    assert_eq!(bytes_of(f), body(3));
    assert_eq!(start.elapsed(), ms(1500));
}

#[tokio::test(start_paused = true)]
async fn idle_wait_is_not_a_stalled_frame() {
    // Nothing arrives: idle, after 30 s, and not "stalled".
    let (_w, mut r) = tokio::io::duplex(1024);
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, ReadDeadline::idle_from_now()).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Idle)));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn rest_of_frame_clock_starts_at_the_first_byte_not_at_the_call() {
    // The first byte comes after 29 s of idle. The rest arrives 1.9 s later, 30.9 s after the
    // call: more than the idle time and more than 2 s since the call, but inside 2 s of the
    // first byte. It is accepted.
    let data = framed(&body(8));
    let (mut w, mut r) = tokio::io::duplex(1024);
    let rest = data[1..].to_vec();
    let first = data[0];
    let _writer = tokio::spawn(async move {
        sleep(Duration::from_secs(29)).await;
        w.write_all(&[first]).await.unwrap();
        sleep(ms(1900)).await;
        w.write_all(&rest).await.unwrap();
        std::future::pending::<()>().await;
    });
    let start = Instant::now();
    let f = read_frame(&mut r, Direction::Request, ReadDeadline::idle_from_now())
        .await
        .unwrap();
    assert_eq!(bytes_of(f), body(8));
    assert_eq!(start.elapsed(), ms(30_900));
}

#[tokio::test(start_paused = true)]
async fn rest_of_frame_deadline_is_total_and_small_chunks_do_not_extend_it() {
    // First byte at 29 s, then one byte per 600 ms: the 2 s clock ends at 31 s.
    let (w, mut r) = tokio::io::duplex(1024);
    let _writer = drip_writer(w, framed(&body(16)), Duration::from_secs(29), ms(600));
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, ReadDeadline::idle_from_now()).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Stalled)));
    assert_eq!(start.elapsed(), Duration::from_secs(31));
}

#[tokio::test(start_paused = true)]
async fn stall_in_the_header_and_stall_in_the_body_both_hit_the_rest_deadline() {
    // Two header bytes at t = 1 s, then silence: stalled at 3 s.
    let (mut w, mut r) = tokio::io::duplex(1024);
    let _w = tokio::spawn(async move {
        sleep(Duration::from_secs(1)).await;
        w.write_all(&[5, 0]).await.unwrap();
        std::future::pending::<()>().await;
    });
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, ReadDeadline::idle_from_now()).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Stalled)));
    assert_eq!(start.elapsed(), Duration::from_secs(3));

    // Whole header and 1 of 5 body bytes at t = 0, then silence: stalled at 2 s.
    let (mut w, mut r) = tokio::io::duplex(1024);
    let _w = tokio::spawn(async move {
        w.write_all(&[5, 0, 0, 0, b'x']).await.unwrap();
        std::future::pending::<()>().await;
    });
    let start = Instant::now();
    let res = read_frame(&mut r, Direction::Request, ReadDeadline::idle_from_now()).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Stalled)));
    assert_eq!(start.elapsed(), Duration::from_secs(2));
}

/// Serves one scripted chunk per read, but only as many chunks as `allowed` says. Otherwise
/// the read is pending (the test polls by hand, so no waker is needed).
struct Gated {
    chunks: VecDeque<Vec<u8>>,
    served: usize,
    allowed: std::rc::Rc<std::cell::Cell<usize>>,
}

impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.served >= self.allowed.get() {
            return Poll::Pending;
        }
        let Some(front) = self.chunks.front_mut() else {
            return Poll::Ready(Ok(()));
        };
        let n = front.len().min(buf.remaining());
        buf.put_slice(&front[..n]);
        front.drain(..n);
        if front.is_empty() {
            self.chunks.pop_front();
            self.served += 1;
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn data_that_is_already_available_cannot_be_read_after_the_deadline() {
    // A reader is resumed after its deadline, and data is waiting. `timeout_at` alone would
    // poll the read first and let it carry on; the frame must still be refused.
    let data = framed(&body(30));
    let allowed = std::rc::Rc::new(std::cell::Cell::new(1));
    let mut reader = Gated {
        chunks: VecDeque::from([
            data[..10].to_vec(),
            data[10..20].to_vec(),
            data[20..].to_vec(),
        ]),
        served: 0,
        allowed: allowed.clone(),
    };
    let mut fut = Box::pin(read_frame(&mut reader, Direction::Request, first_frame()));
    let first = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    tokio::time::advance(Duration::from_secs(3)).await;
    allowed.set(usize::MAX);
    let res = fut.await;
    assert_eq!(
        res.err(),
        Some(FrameError::TimedOut(TimeoutKind::WholeFrame))
    );
}

#[tokio::test(start_paused = true)]
async fn write_deadline_is_total_even_when_the_peer_reads_slowly() {
    let data = framed(&body(100));
    let frame = read_one(data, Direction::Request).await.unwrap().unwrap();

    // Nobody reads: the tiny buffer fills up.
    let (mut w, _peer) = tokio::io::duplex(8);
    let start = Instant::now();
    let res = write_frame(&mut w, &frame, Direction::Request, WRITE_LIMIT).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Write)));
    assert_eq!(start.elapsed(), Duration::from_secs(2));

    // The peer reads one byte every 600 ms: it makes progress all the time, but the total
    // deadline still ends the write at 2 s.
    let (mut w, mut peer) = tokio::io::duplex(8);
    let _slow = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut one = [0u8; 1];
        loop {
            sleep(ms(600)).await;
            if peer.read_exact(&mut one).await.is_err() {
                return;
            }
        }
    });
    let start = Instant::now();
    let res = write_frame(&mut w, &frame, Direction::Request, WRITE_LIMIT).await;
    assert_eq!(res.err(), Some(FrameError::TimedOut(TimeoutKind::Write)));
    assert_eq!(start.elapsed(), Duration::from_secs(2));
}

// ---- writing -------------------------------------------------------------------------------------

#[tokio::test]
async fn written_frames_are_length_prefixed_little_endian_and_read_back() {
    for n in [1usize, 255, 256, 4096] {
        let frame = read_one(framed(&body(n)), Direction::Request)
            .await
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        write_frame(&mut out, &frame, Direction::Request, WRITE_LIMIT)
            .await
            .unwrap();
        assert_eq!(out[..4], (n as u32).to_le_bytes());
        assert_eq!(out[4..], body(n)[..]);
        assert_eq!(out.len(), n + 4);
    }
    let big = read_one(framed(&body(262_144)), Direction::Response)
        .await
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    write_frame(&mut out, &big, Direction::Response, WRITE_LIMIT)
        .await
        .unwrap();
    assert_eq!(out[..4], [0, 0, 4, 0]);
    // through a real stream
    let (mut w, mut r) = tokio::io::duplex(1024);
    let frame = read_one(framed(&body(700)), Direction::Request)
        .await
        .unwrap()
        .unwrap();
    let writer =
        tokio::spawn(
            async move { write_frame(&mut w, &frame, Direction::Request, WRITE_LIMIT).await },
        );
    let back = read_frame(&mut r, Direction::Request, first_frame())
        .await
        .unwrap();
    assert_eq!(bytes_of(back), body(700));
    writer.await.unwrap().unwrap();
}

#[tokio::test]
async fn oversized_frames_are_not_written() {
    // A 4097-byte frame is fine as a response and refused as a request, before any byte is sent.
    let frame = read_one(framed(&body(4097)), Direction::Response)
        .await
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    let err = write_frame(&mut out, &frame, Direction::Request, WRITE_LIMIT)
        .await
        .err();
    assert_eq!(err, Some(FrameError::TooLarge));
    assert!(out.is_empty());
    write_frame(&mut out, &frame, Direction::Response, WRITE_LIMIT)
        .await
        .unwrap();
    assert_eq!(out.len(), 4097 + 4);
}

#[tokio::test]
async fn io_errors_keep_only_the_kind() {
    struct Broken;
    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "SECRETMARKER31337 in message",
            )))
        }
    }
    let e = read_frame(&mut Broken, Direction::Request, first_frame())
        .await
        .err()
        .unwrap();
    assert_eq!(e, FrameError::Io(io::ErrorKind::ConnectionReset));
    let text = format!("{e} {e:?}");
    assert!(!text.contains("SECRETMARKER"));
}

#[test]
fn deadline_constants_match_the_design() {
    assert_eq!(FIRST_FRAME_TIMEOUT, Duration::from_secs(2));
    assert_eq!(REST_OF_FRAME_TIMEOUT, Duration::from_secs(2));
    assert_eq!(REPLY_WRITE_TIMEOUT, Duration::from_millis(500));
    assert_eq!(AUDIT_REPLY_WRITE_TIMEOUT, Duration::from_secs(3));
    assert_eq!(CONTROL_IDLE_TIMEOUT, Duration::from_secs(30));
    assert_eq!(Direction::Request.max_len(), 4096);
    assert_eq!(Direction::Response.max_len(), 256 * 1024);
}

// ---- state: cancellation and errors (appendix A3) ---------------------------------------------

/// Polls `future` once, checks that it is pending, and cancels it.
async fn poll_once_and_cancel<F: Future>(future: F) {
    let mut future = std::pin::pin!(future);
    let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_pending()));
    assert!(first.await, "the operation must be waiting");
}

fn deadlines() -> [ReadDeadline; 2] {
    [
        whole(),
        ReadDeadline::IdleUntil {
            idle: Instant::now() + LONG,
            rest: LONG,
        },
    ]
}

#[tokio::test]
async fn a_read_cancelled_while_idle_can_be_repeated() {
    for deadline in deadlines() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut reader = FrameReader::new();
        for text in [b"first", b"again"] {
            // Before the first frame, and between two frames.
            for _ in 0..3 {
                let read = reader.read(&mut server, Direction::Request, deadline);
                poll_once_and_cancel(read).await;
                assert!(!reader.is_poisoned());
            }
            client.write_all(&framed(text)).await.unwrap();
            let read = reader.read(&mut server, Direction::Request, deadline);
            assert_eq!(bytes_of(read.await.unwrap()), text);
        }
    }
}

/// Cancels a read after each possible number of bytes. Then the rest arrives with another
/// complete frame, which a reader that is out of step would misread.
#[tokio::test]
async fn a_read_cancelled_inside_a_frame_poisons_the_reader() {
    let whole = framed(b"body");
    for deadline in deadlines() {
        for sent in 1..whole.len() {
            let (mut client, mut server) = tokio::io::duplex(64);
            let mut reader = FrameReader::new();
            client.write_all(&whole[..sent]).await.unwrap();
            let read = reader.read(&mut server, Direction::Request, deadline);
            poll_once_and_cancel(read).await;
            let place = if sent < 4 { "header" } else { "body" };
            assert!(
                reader.is_poisoned(),
                "cancelled in the {place} ({sent} bytes)"
            );

            client.write_all(&whole[sent..]).await.unwrap();
            client.write_all(&whole).await.unwrap();
            for _ in 0..3 {
                let read = reader.read(&mut server, Direction::Request, deadline);
                assert_eq!(read.await.err(), Some(FrameError::Poisoned), "{sent}");
            }
            // The stream wasn't touched.
            let mut rest = vec![0; 64];
            let n = tokio::io::AsyncReadExt::read(&mut server, &mut rest).await;
            assert_eq!(n.unwrap(), whole.len() - sent + whole.len(), "{sent}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn every_read_error_and_the_end_of_the_stream_poison_the_reader() {
    struct Fails;
    impl AsyncRead for Fails {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }
    let good = framed(b"good");
    let deadline = ReadDeadline::idle_from_now();
    for (bad, expected) in [
        (vec![0, 0, 0, 0], FrameError::Empty),
        (vec![255, 255, 255, 255], FrameError::TooLarge),
    ] {
        let mut stream = Scripted::one([bad, good.clone()].concat());
        let mut reader = FrameReader::new();
        // Ignores the first error, like a careless caller.
        let first = reader.read(&mut stream, Direction::Request, deadline).await;
        assert_eq!(first.err(), Some(expected));
        let again = reader.read(&mut stream, Direction::Request, deadline).await;
        assert_eq!(again.err(), Some(FrameError::Poisoned));
        assert_eq!(stream.consumed, 4);
    }
    // For the other cases, a good frame comes from another stream, so only the reader's own
    // state can refuse it.
    let cases: [(&[u8], Result<(), FrameError>); 2] =
        [(&[], Ok(())), (&good[..5], Err(FrameError::Truncated))];
    for (bytes, expected) in cases {
        let mut reader = FrameReader::new();
        let mut ended = Scripted::one(bytes.to_vec());
        let first = reader.read(&mut ended, Direction::Request, deadline).await;
        assert_eq!(first.map(|frame| assert!(frame.is_none())), expected);
        let mut next = Scripted::one(good.clone());
        let again = reader.read(&mut next, Direction::Request, deadline).await;
        assert_eq!((again.err(), next.polls), (Some(FrameError::Poisoned), 0));
    }
    let mut reader = FrameReader::new();
    let first = reader.read(&mut Fails, Direction::Request, deadline).await;
    let reset = FrameError::Io(io::ErrorKind::ConnectionReset);
    assert_eq!(first.err(), Some(reset));
    assert!(reader.is_poisoned());

    // Timeouts: idle, first frame, and inside a frame. The frame arrives afterwards.
    let idle: fn() -> ReadDeadline = ReadDeadline::idle_from_now;
    let first: fn() -> ReadDeadline = first_frame;
    for (sent, deadline, kind) in [
        (0, idle, TimeoutKind::Idle),
        (0, first, TimeoutKind::WholeFrame),
        (2, first, TimeoutKind::WholeFrame),
        (6, idle, TimeoutKind::Stalled),
    ] {
        let deadline = deadline(); // starts now, not before the earlier cases
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut reader = FrameReader::new();
        client.write_all(&good[..sent]).await.unwrap();
        let first = reader.read(&mut server, Direction::Request, deadline).await;
        assert_eq!(first.err(), Some(FrameError::TimedOut(kind)));
        client.write_all(&good[sent..]).await.unwrap();
        let again = reader.read(&mut server, Direction::Request, deadline).await;
        assert_eq!(again.err(), Some(FrameError::Poisoned), "{kind:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_or_failed_write_poisons_the_writer() {
    let frame = read_one(framed(&body(100)), Direction::Request)
        .await
        .unwrap()
        .unwrap();
    let write = async |writer: &mut FrameWriter, w: &mut tokio::io::DuplexStream| {
        let end = Instant::now() + WRITE_LIMIT;
        writer.write(w, &frame, Direction::Request, end).await
    };
    // Cancelled before any byte fits, inside the header, after it, and inside the body.
    for room in [0usize, 2, 4, 50] {
        let (mut w, mut peer) = tokio::io::duplex(50);
        w.write_all(&vec![b'-'; 50 - room]).await.unwrap();
        let mut writer = FrameWriter::new();
        poll_once_and_cancel(write(&mut writer, &mut w)).await;
        assert!(writer.is_poisoned(), "{room}");
        // Now there is room, but nothing more may follow the partial frame.
        let mut got = vec![0; 200];
        let n = tokio::io::AsyncReadExt::read(&mut peer, &mut got).await;
        assert_eq!(n.unwrap(), 50);
        let again = write(&mut writer, &mut w).await;
        assert_eq!(again.err(), Some(FrameError::Poisoned), "{room}");
        drop(w);
        let n = tokio::io::AsyncReadExt::read(&mut peer, &mut got).await;
        assert_eq!(n.unwrap(), 0, "{room}: bytes after the partial frame");
    }

    // A timeout.
    let (mut w, _peer) = tokio::io::duplex(8);
    let mut writer = FrameWriter::new();
    let first = write(&mut writer, &mut w).await;
    assert_eq!(first, Err(FrameError::TimedOut(TimeoutKind::Write)));
    assert_eq!(write(&mut writer, &mut w).await, Err(FrameError::Poisoned));

    // An I/O error, and a frame that is refused before any byte.
    let (mut w, peer) = tokio::io::duplex(8);
    drop(peer);
    let mut writer = FrameWriter::new();
    let first = write(&mut writer, &mut w).await;
    assert_eq!(first, Err(FrameError::Io(io::ErrorKind::BrokenPipe)));
    assert_eq!(write(&mut writer, &mut w).await, Err(FrameError::Poisoned));

    let large = read_one(framed(&body(4097)), Direction::Response)
        .await
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    let mut writer = FrameWriter::new();
    for expected in [FrameError::TooLarge, FrameError::Poisoned] {
        let end = Instant::now() + WRITE_LIMIT;
        let result = writer
            .write(&mut out, &large, Direction::Request, end)
            .await;
        assert_eq!(result, Err(expected));
    }
    assert!(out.is_empty());
}

/// The peer check needs this: the reader never asks for more than the frame still needs, so
/// not even one read can reach the next frame.
#[tokio::test]
async fn the_reader_never_asks_for_more_than_the_frame() {
    struct Requests {
        inner: Scripted,
        asked: Vec<usize>,
    }
    impl AsyncRead for Requests {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.asked.push(buf.remaining());
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    let data = [framed(&body(300)), framed(b"next")].concat();
    for deadline in deadlines() {
        let mut r = Requests {
            inner: Scripted::one(data.clone()),
            asked: Vec::new(),
        };
        let frame = read_frame(&mut r, Direction::Request, deadline).await;
        assert_eq!(bytes_of(frame.unwrap()), body(300));
        assert_eq!(r.asked, [1, 3, 300]);
        assert_eq!(r.inner.consumed, 304);
    }
}

// ---- cancelling and calling again (appendices A13, A15) ------------------------------------

type Limit = (fn() -> ReadDeadline, Duration, TimeoutKind);

/// Each kind of deadline: how to start it, how long it is, and the timeout it gives.
fn limits() -> [Limit; 2] {
    [
        (first_frame, FIRST_FRAME_TIMEOUT, TimeoutKind::WholeFrame),
        (
            ReadDeadline::idle_from_now,
            CONTROL_IDLE_TIMEOUT,
            TimeoutKind::Idle,
        ),
    ]
}

/// A `select!` loop cancels the read again and again. The deadline was computed once, so the
/// limit still ends at the same time.
#[tokio::test(start_paused = true)]
async fn cancelling_and_calling_again_never_moves_the_end() {
    for (deadline, limit, kind) in limits() {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut reader = FrameReader::new();
        let start = Instant::now();
        let deadline = deadline();
        let mut cancelled = 0;
        let error = loop {
            tokio::select! {
                read = reader.read(&mut server, Direction::Request, deadline) => {
                    break read.err();
                }
                // Much shorter than the limit, so every call but the last is cancelled.
                () = sleep(ms(300)) => cancelled += 1,
            }
            assert!(!reader.is_poisoned(), "{kind:?}: nothing was read");
        };
        assert_eq!(error, Some(FrameError::TimedOut(kind)));
        assert!(cancelled >= 6, "{kind:?}: {cancelled}");
        assert_eq!(start.elapsed(), limit, "{kind:?}");
    }
}

/// A frame that starts just before the idle limit, after many cancelled calls, still has its
/// own 2 s, and not a millisecond more.
#[tokio::test(start_paused = true)]
async fn the_idle_limit_and_the_frame_limit_are_separate() {
    let data = framed(b"just in time");
    for (rest_after, in_time) in [(1999, true), (2001, false)] {
        let (mut client, mut server) = tokio::io::duplex(64);
        let mut reader = FrameReader::new();
        let start = Instant::now();
        let deadline = ReadDeadline::idle_from_now();
        while start.elapsed() < ms(29_500) {
            let read = reader.read(&mut server, Direction::Request, deadline);
            assert!(tokio::time::timeout(ms(500), read).await.is_err());
        }
        let data = data.clone();
        let _writer = tokio::spawn(async move {
            sleep(ms(499)).await;
            client.write_all(&data[..1]).await.unwrap();
            sleep(ms(rest_after)).await;
            let _ = client.write_all(&data[1..]).await;
            std::future::pending::<()>().await;
        });
        let read = reader.read(&mut server, Direction::Request, deadline);
        let result = read.await;
        if in_time {
            assert_eq!(bytes_of(result.unwrap()), b"just in time");
            assert_eq!(start.elapsed(), ms(29_999 + 1999));
        } else {
            let stalled = FrameError::TimedOut(TimeoutKind::Stalled);
            assert_eq!(result.err(), Some(stalled));
            assert_eq!(start.elapsed(), ms(29_999 + 2000));
        }
    }
}

/// A call at or after the end takes nothing, even if a whole frame is waiting. One millisecond
/// earlier, it still gets the frame.
#[tokio::test(start_paused = true)]
async fn a_call_after_the_end_takes_nothing() {
    for (deadline, limit, kind) in limits() {
        let deadline = deadline();
        tokio::time::advance(limit - ms(1)).await;
        let mut stream = Scripted::one(framed(b"{}"));
        let read = read_frame(&mut stream, Direction::Request, deadline).await;
        assert_eq!(bytes_of(read.unwrap()), b"{}", "{kind:?}");

        tokio::time::advance(ms(1)).await;
        let mut stream = Scripted::one(framed(b"{}"));
        let mut reader = FrameReader::new();
        let read = reader.read(&mut stream, Direction::Request, deadline).await;
        assert_eq!(read.err(), Some(FrameError::TimedOut(kind)));
        assert_eq!(stream.polls, 0, "{kind:?}");
        assert!(reader.is_poisoned(), "{kind:?}");
    }
    // The same for writing.
    let frame = read_one(framed(b"{}"), Direction::Request).await;
    let frame = frame.unwrap().unwrap();
    let mut out = Vec::new();
    let late = write_frame(&mut out, &frame, Direction::Request, Duration::ZERO).await;
    assert_eq!(late, Err(FrameError::TimedOut(TimeoutKind::Write)));
    assert!(out.is_empty());
}

// ---- a panic partway through a read or a write (appendix A3, A9) -------------------------------

/// Gives `bytes` one at a time, then panics inside `poll_read`. A write panics once `room`
/// bytes have been taken.
struct PanicsAfter {
    bytes: Vec<u8>,
    room: usize,
}

impl AsyncRead for PanicsAfter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.bytes.is_empty(), "test stream: panic in a read");
        let byte = self.bytes.remove(0);
        buf.put_slice(&[byte]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PanicsAfter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(self.room > 0, "test stream: panic in a write");
        let n = b.len().min(self.room);
        self.room -= n;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls `future` once. `true` if it panicked. The future is dropped before this returns, as it
/// would be if a task unwound.
fn panics_when_polled<F: Future>(future: F) -> bool {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        future.as_mut().poll(&mut cx).is_ready()
    }));
    drop(future);
    polled.is_err()
}

/// The panic messages of the test streams appear in the output. They are expected.
#[tokio::test]
async fn a_panic_partway_through_a_frame_poisons_the_reader_and_the_writer() {
    // Read: in the very first poll, after the first byte, after the header, inside the body.
    for taken in [0usize, 1, 4, 5] {
        let whole = framed(b"{}");
        let mut stream = PanicsAfter {
            bytes: whole[..taken].to_vec(),
            room: usize::MAX,
        };
        let mut reader = FrameReader::new();
        let read = reader.read(&mut stream, Direction::Request, first_frame());
        assert!(panics_when_polled(read), "{taken} bytes");
        assert!(reader.is_poisoned(), "{taken} bytes");
        // Later calls fail without touching the stream, even one that would give a frame.
        let mut good = Scripted::one(framed(b"{}"));
        let again = reader.read(&mut good, Direction::Request, first_frame());
        assert_eq!(again.await.err(), Some(FrameError::Poisoned), "{taken}");
        assert_eq!(good.polls, 0, "{taken}");
    }
    // Write: in the very first poll, inside the header, at its end, inside the body.
    let frame = read_one(framed(&body(100)), Direction::Request)
        .await
        .unwrap()
        .unwrap();
    for room in [0usize, 1, 4, 5, 50] {
        let mut stream = PanicsAfter {
            bytes: Vec::new(),
            room,
        };
        let mut writer = FrameWriter::new();
        let end = Instant::now() + WRITE_LIMIT;
        let write = writer.write(&mut stream, &frame, Direction::Request, end);
        assert!(panics_when_polled(write), "{room} bytes");
        assert!(writer.is_poisoned(), "{room} bytes");
        let mut out = Vec::new();
        let again = writer.write(&mut out, &frame, Direction::Request, end);
        assert_eq!(again.await.err(), Some(FrameError::Poisoned), "{room}");
        assert!(out.is_empty(), "{room}: bytes after a partial frame");
    }
}
