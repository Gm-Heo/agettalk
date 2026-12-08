//! The typed calls of both sides, over in-memory streams. They run the same code as real
//! connections. Only connecting, the random source and (once) the encoder are replaced. Real
//! pipes are in `windows_tests.rs`.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

use super::super::framed_tests::{Fails, Panics, panics_when_polled};
use super::super::{
    AUDIT_REPLY_WRITE_TIMEOUT, CONTROL_IDLE_TIMEOUT, FirstRequest, FramedIo, PeerInfo,
    REPLY_WRITE_TIMEOUT, ReplyError, ServerSession, SessionReadError, Stream, TimeoutKind,
    UntrustedReason,
};
use super::{
    ChangeAnswer, ChangeResult, Conn, ConnError, ConnectError, ForceResult, FrameError,
    LastAttempt, LockNowResult, MAX_TOTAL, NotSentReason, NothingThisTime, OpenError, Random,
    RequestError, Session, StopResult, Unconfirmed, check_reply, judge_lock_reply,
    judge_stop_reply, new_request_id, run_lock_now, run_stop,
};
use crate::frame::{Direction, Frame, ReadDeadline};
use crate::proto::*;

const LIMIT: Duration = Duration::from_secs(5);
const TOTAL: Duration = Duration::from_secs(3);
const ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const OTHER_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const INST: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const PENDING: &str = r#""persistence":"pending""#;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn instance() -> InstanceId {
    InstanceId::parse(INST).unwrap()
}

fn frame(text: &str) -> Frame {
    Frame::from_vec(Zeroizing::new(text.into()))
}

fn conn(stream: impl Stream + 'static) -> Conn {
    FramedIo::new(stream).boxed()
}

/// Random bytes that differ for each call, so no test depends on Windows. The real source is
/// tested in `windows_tests.rs`.
fn counting(bytes: &mut [u8; 16]) -> Result<(), u32> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    bytes[8..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    Ok(())
}

fn no_random(_: &mut [u8; 16]) -> Result<(), u32> {
    Err(0xc000_0001)
}

async fn lock(stream: impl Stream + 'static, end: Instant) -> LockNowResult {
    let connected = async { Ok(conn(stream)) };
    run_lock_now(counting, encode_first_frame, connected, end).await
}

async fn stop(stream: impl Stream + 'static) -> StopResult {
    let connected = async { Ok(conn(stream)) };
    run_stop(counting, instance(), connected, Instant::now() + TOTAL).await
}

/// The daemon's end of a connection, without any of our server code.
struct Peer(FramedIo<DuplexStream>);

impl Peer {
    fn pair(buffer: usize) -> (DuplexStream, Peer) {
        let (client, daemon) = duplex(buffer);
        (client, Peer(FramedIo::new(daemon)))
    }

    /// `None` if the client closed instead.
    async fn read(&mut self) -> Option<String> {
        let by = ReadDeadline::Until(Instant::now() + LIMIT * 20);
        let frame = self.0.read(Direction::Request, by).await.unwrap()?;
        Some(String::from_utf8(frame.as_bytes().to_vec()).unwrap())
    }

    async fn send(&mut self, reply: &str) {
        let end = Instant::now() + LIMIT * 20;
        let reply = frame(reply);
        self.0
            .write(&reply, Direction::Response, end)
            .await
            .unwrap();
    }

    async fn raw(&mut self, bytes: &[u8]) {
        let stream = self.0.stream_mut().unwrap();
        stream.write_all(bytes).await.unwrap();
    }

    /// Reads a LockNow, and checks that it is exactly the frozen frame. Returns its ID.
    async fn lock_now(&mut self) -> RequestId {
        let text = self.read().await.expect("a request");
        let Ok(FirstFrame::LockNow(lock)) = decode_first_frame(text.as_bytes()) else {
            panic!("not a LockNow: {text}");
        };
        let id = lock.request_id;
        let exact = format!(r#"{{"lockNow":{{"magic":"agettalk-admin","requestId":"{id}"}}}}"#);
        assert_eq!(text, exact);
        id
    }
}

fn lock_applied(id: impl std::fmt::Display, rest: &str) -> String {
    format!(
        r#"{{"lockApplied":{{"requestId":"{id}","instanceId":"{INST}","seq":13,"lockEpoch":4,"connectionsCut":2,{rest}}}}}"#
    )
}

// ---------------------------------------------------------------------------
// Request IDs
// ---------------------------------------------------------------------------

/// Only the version and variant bits are set. Every other bit comes from the source. This says
/// nothing about how random the source is.
#[test]
fn a_request_id_is_the_random_bytes_with_the_uuid_bits_set() {
    for fill in [0u8, 0xff] {
        let random: Random = match fill {
            0 => |b| {
                b.fill(0);
                Ok(())
            },
            _ => |b| {
                b.fill(0xff);
                Ok(())
            },
        };
        let id = new_request_id(random).unwrap();
        let uuid = id.as_uuid();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
        let mut expected = [fill; 16];
        expected[6] = expected[6] & 0x0f | 0x40;
        expected[8] = expected[8] & 0x3f | 0x80;
        assert_eq!(uuid.as_bytes(), &expected);
        assert_eq!(RequestId::parse(&id.to_string()), Ok(id));
    }
    assert_eq!(
        new_request_id(no_random),
        Err(NotSentReason::Random(0xc000_0001))
    );
}

/// For every call: without random bytes, it doesn't even connect. A session that is already
/// open stays open.
#[tokio::test(start_paused = true)]
async fn without_random_bytes_nothing_is_sent() {
    let end = Instant::now() + TOTAL;
    let never = || async { panic!("it must not connect") };
    let failed = NotSentReason::Random(0xc000_0001);
    let nothing = NothingThisTime::NotSent(failed);
    let locked = run_lock_now(no_random, encode_first_frame, never(), end).await;
    assert_eq!(locked, LockNowResult::NothingThisTime(nothing));
    let stopped = run_stop(no_random, instance(), never(), end).await;
    assert_eq!(stopped, StopResult::NothingThisTime(nothing));
    let (mut session, mut peer) = session_with(no_random).await;
    let request = session.request(Command::Snapshot(Empty {}));
    assert_eq!(request.unwrap_err(), failed);
    assert!(session.is_open());
    drop(session);
    assert_eq!(peer.read().await, None, "nothing was sent");
}

// ---------------------------------------------------------------------------
// LockNow
// ---------------------------------------------------------------------------

/// A daemon that reads the LockNow, answers with `reply(id)`, and checks that the client sends
/// nothing else before it closes. Returns the request's ID.
async fn answer_lock(mut peer: Peer, reply: impl FnOnce(RequestId) -> Option<String>) -> RequestId {
    let id = peer.lock_now().await;
    if let Some(reply) = reply(id) {
        peer.send(&reply).await;
        assert_eq!(peer.read().await, None, "exactly one request");
    }
    id
}

#[tokio::test]
async fn lock_now_sends_exactly_one_request_with_its_own_id() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..5 {
        let (client, peer) = Peer::pair(4096);
        let (result, id) = tokio::join!(
            lock(client, Instant::now() + TOTAL),
            answer_lock(peer, |id| Some(lock_applied(id, PENDING)))
        );
        match result {
            LockNowResult::Confirmed(applied) => {
                assert_eq!(applied.request_id, id);
                assert_eq!(applied.persistence, FrozenPersistence::Pending);
            }
            other => panic!("{other:?}"),
        }
        // Each call asks for new bytes. (That they are random isn't tested here.)
        assert!(ids.insert(id));
    }
}

/// What each kind of reply gives, with the real framing and the same code as a real connection.
#[tokio::test(start_paused = true)]
async fn every_kind_of_reply_gives_its_own_result() {
    type Check = fn(&LockNowResult) -> bool;
    let two_keys = format!(
        r#"{{"refused":{{"code":"busy"}},{}"#,
        &lock_applied("{ID}", PENDING)[1..]
    );
    let answers: Vec<(String, Check)> = vec![
        // Known and unknown values, and extra keys in the body: all of them locked.
        (lock_applied("{ID}", PENDING), |r| {
            matches!(r, LockNowResult::Confirmed(_))
        }),
        (
            lock_applied("{ID}", r#""persistence":"never heard of it""#),
            |r| {
                matches!(r, LockNowResult::Confirmed(a)
                    if a.persistence == FrozenPersistence::Unrecognized)
            },
        ),
        (
            lock_applied(
                "{ID}",
                r#""persistence":"pending","locked":false,"x":{"y":[1]}"#,
            ),
            |r| matches!(r, LockNowResult::Confirmed(_)),
        ),
        // A reply for another request, whatever else is right with it.
        (lock_applied(OTHER_ID, PENDING), |r| {
            matches!(r, LockNowResult::Unconfirmed(Unconfirmed::OtherRequest))
        }),
        // A second top-level key, a missing key and a repeated key aren't a reply.
        (two_keys, |r| {
            matches!(r, LockNowResult::Unconfirmed(Unconfirmed::Unreadable(_)))
        }),
        (
            lock_applied("{ID}", PENDING).replace(r#""seq":13,"#, ""),
            |r| matches!(r, LockNowResult::Unconfirmed(Unconfirmed::Unreadable(_))),
        ),
        (
            lock_applied("{ID}", PENDING)
                .replace(r#""lockEpoch":4,"#, r#""lockEpoch":4,"lockEpoch":5,"#),
            |r| matches!(r, LockNowResult::Unconfirmed(Unconfirmed::Unreadable(_))),
        ),
        // Refusals: nothing was done, and still not "not locked".
        (r#"{"refused":{"code":"busy"}}"#.to_owned(), |r| {
            let busy = NothingThisTime::Refused(RefusedCode::Busy);
            *r == LockNowResult::NothingThisTime(busy)
        }),
        (r#"{"refused":{"code":"invalidFrame"}}"#.to_owned(), |r| {
            let invalid = NothingThisTime::Refused(RefusedCode::InvalidFrame);
            *r == LockNowResult::NothingThisTime(invalid)
        }),
        (r#"{"refused":{"code":"internal"}}"#.to_owned(), |r| {
            matches!(
                r,
                LockNowResult::Unconfirmed(Unconfirmed::UnclearRefusal(RefusedCode::Internal))
            )
        }),
    ];
    for (reply, expected) in answers {
        let (client, peer) = Peer::pair(4096);
        let (result, id) = tokio::join!(
            lock(client, Instant::now() + TOTAL),
            answer_lock(peer, |id| Some(reply.replace("{ID}", &id.to_string())))
        );
        assert!(expected(&result), "{reply} gave {result:?} for {id}");
    }
}

/// No reply, a reply that stops partway, and silence: always unconfirmed.
#[tokio::test(start_paused = true)]
async fn a_lock_now_without_a_whole_reply_is_unconfirmed() {
    let (client, peer) = Peer::pair(4096);
    let end = Instant::now() + TOTAL;
    let (result, _) = tokio::join!(lock(client, end), answer_lock(peer, |_| None));
    assert_eq!(result, LockNowResult::Unconfirmed(Unconfirmed::NoReply));

    // The reply stops in its header, at its end and in its body, and then the daemon closes.
    for sent in [1usize, 3, 4, 5, 40] {
        let (client, mut peer) = Peer::pair(4096);
        let daemon = async {
            let body = lock_applied(peer.lock_now().await, PENDING);
            let mut bytes = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
            bytes.extend_from_slice(body.as_bytes());
            assert!(sent < bytes.len());
            peer.raw(&bytes[..sent]).await;
            drop(peer);
        };
        let (result, ()) = tokio::join!(lock(client, Instant::now() + TOTAL), daemon);
        let truncated = ConnError::Frame(FrameError::Truncated);
        assert_eq!(
            result,
            LockNowResult::Unconfirmed(Unconfirmed::ReadFailed(truncated)),
            "{sent} bytes of the reply"
        );
    }

    // Silence, and a reply that stalls partway: the one end time covers the whole reply.
    for bytes in [&[][..], &[200, 0, 0, 0, b'{']] {
        let (client, mut peer) = Peer::pair(4096);
        let start = Instant::now();
        let daemon = async {
            peer.lock_now().await;
            peer.raw(bytes).await;
            sleep(Duration::from_secs(60)).await;
        };
        let call = async {
            let result = lock(client, start + TOTAL).await;
            (result, start.elapsed())
        };
        let ((result, took), ()) = tokio::join!(call, daemon);
        assert_eq!(result, LockNowResult::Unconfirmed(Unconfirmed::TimedOut));
        assert_eq!(took, TOTAL, "{bytes:?}");
    }
}

/// A reply just before the end counts. From the end on, it doesn't, even if all of it is there.
#[tokio::test(start_paused = true)]
async fn a_reply_counts_until_just_before_the_end() {
    for (at, in_time) in [(TOTAL - ms(1), true), (TOTAL, false)] {
        let (client, mut peer) = Peer::pair(4096);
        let start = Instant::now();
        let daemon = async {
            let id = peer.lock_now().await;
            tokio::time::sleep_until(start + at).await;
            // If it's late, the client may already have closed.
            let reply = frame(&lock_applied(id, PENDING));
            let write = peer.0.write(&reply, Direction::Response, start + LIMIT);
            let _ = write.await;
        };
        let (result, ()) = tokio::join!(lock(client, start + TOTAL), daemon);
        if in_time {
            assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
        } else {
            let late = LockNowResult::Unconfirmed(Unconfirmed::TimedOut);
            assert_eq!(result, late);
        }
    }
}

/// The call is waiting for the end of the reply when that arrives, but it is only polled again
/// once its time is up, as on a very busy PC. The frame code would still take the data. The
/// client must not. The control is the same without the delay.
#[tokio::test(start_paused = true)]
async fn a_reply_that_is_only_seen_after_the_end_does_not_count() {
    for late in [false, true] {
        let (client, mut peer) = Peer::pair(4096);
        let mut call = Box::pin(lock(client, Instant::now() + TOTAL));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(call.as_mut().poll(&mut cx).is_pending());
        let reply = lock_applied(peer.lock_now().await, PENDING);
        let mut bytes = u32::try_from(reply.len()).unwrap().to_le_bytes().to_vec();
        bytes.extend(reply.as_bytes());
        let (start, rest) = bytes.split_at(10);
        peer.raw(start).await;
        assert!(call.as_mut().poll(&mut cx).is_pending());
        peer.raw(rest).await;
        if late {
            tokio::time::advance(TOTAL).await;
        }
        let std::task::Poll::Ready(result) = call.as_mut().poll(&mut cx) else {
            panic!("the whole reply is there");
        };
        if late {
            let timed_out = LockNowResult::Unconfirmed(Unconfirmed::TimedOut);
            assert_eq!(result, timed_out);
        } else {
            assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
        }
    }
}

/// Windows error 233 (the server disconnected): an end before a reply, a cut-short reply, and
/// an error for a write. Never "not sent", never a failure, always unconfirmed.
#[cfg(windows)]
#[tokio::test]
async fn error_233_after_a_lock_now_was_written_is_unconfirmed() {
    let disconnected = || io::Error::from_raw_os_error(233);
    let failed = ConnError::Frame(FrameError::Io(disconnected().kind()));
    let truncated = ConnError::Frame(FrameError::Truncated);
    for (bytes, writes_fail, expected) in [
        (vec![], false, Unconfirmed::NoReply),
        (
            vec![50, 0, 0, 0, b'{'],
            false,
            Unconfirmed::ReadFailed(truncated),
        ),
        // On the write, it is an error, not an end.
        (vec![], true, Unconfirmed::WriteFailed(failed)),
    ] {
        let stream = Fails {
            bytes,
            error: disconnected,
            writes_fail,
        };
        let result = lock(stream, Instant::now() + TOTAL).await;
        assert_eq!(result, LockNowResult::Unconfirmed(expected));
    }
}

/// Before the first write, everything is "not sent" and nothing is written. From then on,
/// nothing is, even if the very first write fails, panics or times out.
#[tokio::test(start_paused = true)]
async fn only_what_happens_before_the_write_is_not_sent() {
    let reason = |result| match result {
        LockNowResult::NothingThisTime(NothingThisTime::NotSent(reason)) => reason,
        other => panic!("{other:?}"),
    };
    // Encoding. It doesn't even connect.
    let never = async { panic!("it must not connect") };
    let end = Instant::now() + TOTAL;
    let result = run_lock_now(counting, |_| Err(ProtoError::TooLarge), never, end).await;
    assert_eq!(reason(result), NotSentReason::Encode(ProtoError::TooLarge));

    // Connecting.
    for error in [
        ConnectError::Busy,
        ConnectError::Unreachable(2),
        ConnectError::TooManyAttempts,
        ConnectError::UntrustedServer(UntrustedReason::WrongOwner),
    ] {
        let failed = async move { Err(error) };
        let result = run_lock_now(counting, encode_first_frame, failed, end).await;
        assert_eq!(reason(result), NotSentReason::Connect(error));
    }

    // The deadline: before connecting, while connecting, and a connection that is ready exactly
    // at the end. Nothing is written to that one.
    let never = async { panic!("it must not connect") };
    let result = run_lock_now(counting, encode_first_frame, never, Instant::now()).await;
    assert_eq!(reason(result), NotSentReason::DeadlinePassed);

    let start = Instant::now();
    let stuck = std::future::pending();
    let result = run_lock_now(counting, encode_first_frame, stuck, start + TOTAL).await;
    assert_eq!(reason(result), NotSentReason::DeadlinePassed);
    assert_eq!(start.elapsed(), TOTAL);

    let (client, mut peer) = Peer::pair(4096);
    let start = Instant::now();
    let just_late = async {
        tokio::time::sleep_until(start + TOTAL).await;
        Ok(conn(client))
    };
    let result = run_lock_now(counting, encode_first_frame, just_late, start + TOTAL).await;
    assert_eq!(reason(result), NotSentReason::DeadlinePassed);
    assert_eq!(peer.read().await, None);

    // The write fails at once.
    let broken = Fails {
        bytes: Vec::new(),
        error: || io::ErrorKind::BrokenPipe.into(),
        writes_fail: true,
    };
    let result = lock(broken, Instant::now() + TOTAL).await;
    let error = ConnError::Frame(FrameError::Io(io::ErrorKind::BrokenPipe));
    assert_eq!(
        result,
        LockNowResult::Unconfirmed(Unconfirmed::WriteFailed(error))
    );

    // It stalls: the first bytes may already be on the wire.
    let (client, _peer) = Peer::pair(8);
    let start = Instant::now();
    let result = lock(client, start + TOTAL).await;
    assert_eq!(result, LockNowResult::Unconfirmed(Unconfirmed::TimedOut));
    assert_eq!(start.elapsed(), TOTAL);
}

/// The connection and the exchange share one end. Connecting takes 2 s of the 3 s. The daemon
/// takes 900 ms to read the request, and never answers. The end still comes after exactly 3 s.
#[tokio::test(start_paused = true)]
async fn connecting_writing_and_the_reply_share_one_deadline() {
    let (client, daemon) = duplex(8); // too small: the write waits for the daemon to read
    let start = Instant::now();
    let slow_connect = async {
        sleep(ms(2000)).await;
        Ok(conn(client))
    };
    let slow_daemon = async {
        sleep(ms(2900)).await;
        let mut peer = Peer(FramedIo::new(daemon));
        peer.lock_now().await;
        sleep(Duration::from_secs(60)).await;
    };
    let call = async {
        let end = start + TOTAL;
        let result = run_lock_now(counting, encode_first_frame, slow_connect, end).await;
        (result, start.elapsed())
    };
    let ((result, took), ()) = tokio::join!(call, slow_daemon);
    assert_eq!(result, LockNowResult::Unconfirmed(Unconfirmed::TimedOut));
    assert_eq!(took, TOTAL);
}

/// A dropped call has no result at all. The request was written, so the daemon may act on it,
/// and the connection is closed.
#[tokio::test]
async fn a_dropped_lock_now_gives_no_result_and_closes_the_connection() {
    let (client, mut peer) = Peer::pair(4096);
    let end = Instant::now() + TOTAL;
    let (cancelled, _) = tokio::join!(timeout(ms(50), lock(client, end)), peer.lock_now());
    assert!(cancelled.is_err(), "there is no result to report");
    assert_eq!(peer.read().await, None);

    // Dropped before the first poll: nothing is written.
    let (client, mut peer) = Peer::pair(4096);
    drop(lock(client, end));
    assert_eq!(peer.read().await, None);
}

fn answered(reply: &str) -> LockNowResult {
    judge_lock_reply(RequestId::parse(ID).unwrap(), &frame(reply))
}

#[test]
fn only_a_valid_lock_applied_for_this_request_is_confirmed() {
    for (rest, persistence) in [
        (r#""persistence":"pending""#, FrozenPersistence::Pending),
        (r#""persistence":"notSaved""#, FrozenPersistence::NotSaved),
        // From a newer daemon.
        (
            r#""persistence":"somewhere new""#,
            FrozenPersistence::Unrecognized,
        ),
        (
            r#""persistence":"pending","locked":false,"error":{"code":"busy"}"#,
            FrozenPersistence::Pending,
        ),
    ] {
        match answered(&lock_applied(ID, rest)) {
            LockNowResult::Confirmed(applied) => {
                assert_eq!(applied.persistence, persistence);
                assert_eq!(applied.request_id.to_string(), ID);
            }
            other => panic!("{rest}: {other:?}"),
        }
    }
    assert_eq!(
        answered(&lock_applied(OTHER_ID, PENDING)),
        LockNowResult::Unconfirmed(Unconfirmed::OtherRequest)
    );
    for other in [
        format!(r#"{{"stopAccepted":{{"requestId":"{ID}","instanceId":"{INST}","seq":1}}}}"#),
        format!(
            r#"{{"helloMismatch":{{"supported":[2],"daemonVersion":"2","instanceId":"{INST}"}}}}"#
        ),
    ] {
        assert_eq!(
            answered(&other),
            LockNowResult::Unconfirmed(Unconfirmed::OtherReply)
        );
    }
}

#[test]
fn an_unreadable_lock_now_reply_is_unconfirmed() {
    let good = lock_applied(ID, PENDING);
    for reply in [
        "",
        "{}",
        "garbage",
        "\u{feff}{}",
        &good[..good.len() - 1],
        &format!("{good} "),
        &lock_applied(ID, r#""persistence":null"#),
        &lock_applied(ID, r#""persistence":"pending","seq":14"#),
        &good.replacen('{', r#"{"zz":0,"#, 1),
        &good.replace("lockApplied", "lockAppliedV2"),
        r#"{"lockFailed":{}}"#,
        r#"{"refused":{}}"#,
        r#"{"refused":{"code":null}}"#,
        r#"{"refused":{"code":"two words"}}"#,
        r#"{"refused":{"code":"busy","code":"busy"}}"#,
    ] {
        let result = answered(reply);
        assert!(
            matches!(
                result,
                LockNowResult::Unconfirmed(Unconfirmed::Unreadable(_))
            ),
            "{reply}: {result:?}"
        );
    }
}

#[test]
fn only_refusals_that_prove_nothing_ran_count_as_refused() {
    let refused = |code: &str| format!(r#"{{"refused":{{"code":"{code}","zz":1}}}}"#);
    let unclear = Unconfirmed::UnclearRefusal;
    let nothing = NothingThisTime::Refused;
    let id = RequestId::parse(ID).unwrap();
    for (code, lock, stop) in [
        (
            "invalidFrame",
            LockNowResult::NothingThisTime(nothing(RefusedCode::InvalidFrame)),
            StopResult::NothingThisTime(nothing(RefusedCode::InvalidFrame)),
        ),
        (
            "busy",
            LockNowResult::NothingThisTime(nothing(RefusedCode::Busy)),
            StopResult::NothingThisTime(nothing(RefusedCode::Busy)),
        ),
        // Only a stop names an instance.
        (
            "instanceChanged",
            LockNowResult::Unconfirmed(unclear(RefusedCode::InstanceChanged)),
            StopResult::NothingThisTime(nothing(RefusedCode::InstanceChanged)),
        ),
        (
            "internal",
            LockNowResult::Unconfirmed(unclear(RefusedCode::Internal)),
            StopResult::Unconfirmed(unclear(RefusedCode::Internal)),
        ),
        (
            "Busy",
            LockNowResult::Unconfirmed(unclear(RefusedCode::Unrecognized)),
            StopResult::Unconfirmed(unclear(RefusedCode::Unrecognized)),
        ),
    ] {
        assert_eq!(answered(&refused(code)), lock, "{code}");
        let result = judge_stop_reply(id, instance(), &frame(&refused(code)));
        assert_eq!(result, stop, "{code}");
    }
}

// ---------------------------------------------------------------------------
// stopGracefully
// ---------------------------------------------------------------------------

/// The exact frozen frame. Only a reply with its ID and its instance is accepted.
#[tokio::test(start_paused = true)]
async fn stop_gracefully_is_one_request_and_checks_its_reply() {
    let accepted = |id: &str, inst: &str| {
        format!(r#"{{"stopAccepted":{{"requestId":"{id}","instanceId":"{inst}","seq":14}}}}"#)
    };
    for (reply, expected) in [
        (accepted("{ID}", INST), None),
        (accepted(OTHER_ID, INST), Some(Unconfirmed::OtherRequest)),
        (accepted("{ID}", OTHER_ID), Some(Unconfirmed::OtherInstance)),
        (lock_applied("{ID}", PENDING), Some(Unconfirmed::OtherReply)),
        (
            "{}".to_owned(),
            Some(Unconfirmed::Unreadable(ProtoError::Schema)),
        ),
    ] {
        let (client, mut peer) = Peer::pair(4096);
        let daemon = async {
            let text = peer.read().await.unwrap();
            let Ok(FirstFrame::StopGracefully(request)) = decode_first_frame(text.as_bytes())
            else {
                panic!("not a stop: {text}");
            };
            let id = request.request_id;
            let exact = format!(
                r#"{{"stopGracefully":{{"magic":"agettalk-admin","requestId":"{id}","instanceId":"{INST}"}}}}"#
            );
            assert_eq!(text, exact);
            peer.send(&reply.replace("{ID}", &id.to_string())).await;
            assert_eq!(peer.read().await, None, "exactly one request");
            id
        };
        let (result, id) = tokio::join!(stop(client), daemon);
        match expected {
            None => match result {
                StopResult::Accepted(accepted) => assert_eq!(accepted.request_id, id),
                other => panic!("{other:?}"),
            },
            Some(reason) => assert_eq!(result, StopResult::Unconfirmed(reason), "{reply}"),
        }
    }

    // No reply, and the same rules about "not sent".
    let (client, mut peer) = Peer::pair(4096);
    let (result, ()) = tokio::join!(stop(client), async {
        peer.read().await.unwrap();
        drop(peer);
    });
    assert_eq!(result, StopResult::Unconfirmed(Unconfirmed::NoReply));
    let busy = async { Err(ConnectError::Busy) };
    let result = run_stop(counting, instance(), busy, Instant::now() + TOTAL).await;
    let reason = NotSentReason::Connect(ConnectError::Busy);
    let nothing = NothingThisTime::NotSent(reason);
    assert_eq!(result, StopResult::NothingThisTime(nothing));
}

// ---------------------------------------------------------------------------
// Session, from the client's side
// ---------------------------------------------------------------------------

fn hello_ok(protocol: u32, seq: u64) -> String {
    format!(
        r#"{{"helloOk":{{"protocol":{protocol},"daemonVersion":"0.1.0","instanceId":"{INST}","bridgeId":"{OTHER_ID}","seq":{seq}}}}}"#
    )
}

/// A session with a log of its own. A client shares one log between all its sessions: see
/// [`open_in`] for that.
async fn open_session(
    random: Random,
    connect: impl Future<Output = Result<Conn, ConnectError>>,
    end: Instant,
) -> Result<Session, OpenError> {
    open_session_in(&StateLog::new(), random, connect, end).await
}

async fn open_session_in(
    states: &StateLog,
    random: Random,
    connect: impl Future<Output = Result<Conn, ConnectError>>,
    end: Instant,
) -> Result<Session, OpenError> {
    let client = ClientKind::new("cli").unwrap();
    let version = Version::new("0.1.0").unwrap();
    let states = states.clone();
    Session::run_open(random, states, client, version, connect, end).await
}

/// A session whose Hello was answered with `seq` 12.
async fn session_with(random: Random) -> (Session, Peer) {
    session_on(4096, INST, random).await
}

async fn session_on(buffer: usize, inst: &str, random: Random) -> (Session, Peer) {
    open_with(buffer, random, hello_ok(1, 12).replace(INST, inst)).await
}

async fn open_with(buffer: usize, random: Random, hello_reply: String) -> (Session, Peer) {
    open_in(&StateLog::new(), buffer, random, hello_reply).await
}

/// Like [`open_with`], with the client's shared log.
async fn open_in(
    states: &StateLog,
    buffer: usize,
    random: Random,
    hello_reply: String,
) -> (Session, Peer) {
    let (client, mut peer) = Peer::pair(buffer);
    let connected = async { Ok(conn(client)) };
    let (session, ()) = tokio::join!(
        open_session_in(states, random, connected, Instant::now() + TOTAL),
        async {
            let hello = peer.read().await.unwrap();
            assert_eq!(
                hello,
                r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"cli","clientVersion":"0.1.0"}}"#
            );
            peer.send(&hello_reply).await;
        }
    );
    (session.unwrap(), peer)
}

/// A session with a stream that panics in the first poll of the write after it has taken
/// `write_room` more bytes, or else in the first poll of the read.
async fn panicking_session(write_room: usize) -> Session {
    let hello = hello_ok(1, 12);
    let mut bytes = u32::try_from(hello.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend(hello.as_bytes());
    // Enough room for the Hello.
    let hello_room = 4 + r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"cli","clientVersion":"0.1.0"}}"#.len();
    let stream = Panics {
        bytes,
        write_room: hello_room.saturating_add(write_room),
    };
    let connected = async { Ok(conn(stream)) };
    let session = open_session(counting, connected, Instant::now() + TOTAL).await;
    session.unwrap()
}

/// An `operationUnknown` reply. Any `ok` would do.
fn reply_to(id: &str, inst: &str, seq: u64) -> String {
    format!(
        r#"{{"id":"{id}","instanceId":"{inst}","seq":{seq},"result":{{"ok":{{"operationUnknown":{{"operationId":"{ID}"}}}}}}}}"#
    )
}

fn snapshot() -> Command {
    Command::Snapshot(Empty {})
}

/// The daemon's side of one request. Returns its ID.
async fn read_request(peer: &mut Peer) -> RequestId {
    let text = peer.read().await.expect("a request");
    decode_request(text.as_bytes()).unwrap().id
}

#[tokio::test(start_paused = true)]
async fn a_session_matches_each_reply_to_its_request() {
    let (mut session, mut peer) = session_with(counting).await;
    let mut ids = Vec::new();
    for seq in [13, 14, 99] {
        let request = session.request(snapshot()).unwrap();
        let id = request.id();
        let daemon = async {
            assert_eq!(read_request(&mut peer).await, id);
            peer.send(&reply_to(&id.to_string(), INST, seq)).await;
        };
        let (reply, ()) = tokio::join!(request.send(TOTAL), daemon);
        let reply = reply.unwrap();
        assert_eq!((reply.id, reply.instance_id), (id, instance()));
        assert_eq!(reply.seq.get(), seq);
        assert!(!ids.contains(&id));
        ids.push(id);
    }
    assert!(session.is_open());
}

/// Every reply that doesn't certainly belong to the request is unconfirmed and closes the
/// session, so the next request can't even start.
#[tokio::test(start_paused = true)]
async fn an_unexpected_reply_closes_the_session() {
    let invalid = |inst: &str| {
        format!(
            r#"{{"id":null,"instanceId":"{inst}","seq":13,"result":{{"error":{{"code":"invalidRequest"}}}}}}"#
        )
    };
    for (reply, expected) in [
        (reply_to(OTHER_ID, INST, 13), Unconfirmed::OtherRequest),
        (reply_to("{ID}", OTHER_ID, 13), Unconfirmed::OtherInstance),
        // `seq` must be higher than the Hello's, which is 12.
        (reply_to("{ID}", INST, 12), Unconfirmed::OldSeq),
        (reply_to("{ID}", INST, 1), Unconfirmed::OldSeq),
        (invalid(INST), Unconfirmed::InvalidRequest),
        (invalid(OTHER_ID), Unconfirmed::OtherInstance),
        (
            lock_applied("{ID}", PENDING),
            Unconfirmed::Unreadable(ProtoError::Schema),
        ),
    ] {
        let (mut session, mut peer) = session_with(counting).await;
        let request = session.request(snapshot()).unwrap();
        let daemon = async {
            let id = read_request(&mut peer).await.to_string();
            peer.send(&reply.replace("{ID}", &id)).await;
        };
        let (result, ()) = tokio::join!(request.send(TOTAL), daemon);
        assert_eq!(result, Err(RequestError::Unconfirmed(expected)), "{reply}");
        assert!(!session.is_open(), "{reply}");
        assert_eq!(peer.read().await, None, "{reply}: it must close");
        let next = session.request(snapshot()).unwrap_err();
        assert_eq!(next, NotSentReason::SessionClosed);
    }
}

/// `seq` is compared with the last reply, not only with the Hello.
#[tokio::test(start_paused = true)]
async fn seq_must_increase_with_every_reply() {
    for (second, expected) in [(21, Ok(21)), (20, Err(Unconfirmed::OldSeq))] {
        let (mut session, mut peer) = session_with(counting).await;
        let mut results = Vec::new();
        for seq in [20, second] {
            let request = session.request(snapshot()).unwrap();
            let daemon = async {
                let id = read_request(&mut peer).await;
                peer.send(&reply_to(&id.to_string(), INST, seq)).await;
            };
            let (result, ()) = tokio::join!(request.send(TOTAL), daemon);
            results.push(result.map(|reply| reply.seq.get()));
        }
        let expected = expected.map_err(RequestError::Unconfirmed);
        assert_eq!(results, [Ok(20), expected]);
    }
}

/// A late reply to an earlier request arrives where the next request's should be: it has
/// another ID, so it isn't accepted, although everything else about it is right. (The daemon
/// sends this reply twice. A request that times out closes the session, as tested below, so
/// otherwise there couldn't be a late reply at all.)
#[tokio::test(start_paused = true)]
async fn a_late_reply_to_an_earlier_request_is_not_accepted() {
    let (mut session, mut peer) = session_with(counting).await;
    let request = session.request(snapshot()).unwrap();
    let daemon = async {
        let id = read_request(&mut peer).await.to_string();
        peer.send(&reply_to(&id, INST, 13)).await;
        peer.send(&reply_to(&id, INST, 14)).await;
    };
    let (first, ()) = tokio::join!(request.send(TOTAL), daemon);
    assert_eq!(first.unwrap().seq.get(), 13);

    let second = session.request(snapshot()).unwrap().send(TOTAL).await;
    let other = RequestError::Unconfirmed(Unconfirmed::OtherRequest);
    assert_eq!(second, Err(other));
    assert!(!session.is_open());
}

/// A cancelled request, a timeout and the end of the stream all close the session while a reply
/// may be on its way. A request that was never sent doesn't.
#[tokio::test(start_paused = true)]
async fn a_request_without_its_reply_closes_the_session() {
    // Cancelled: in a `select!` loop, after the write.
    let (mut session, mut peer) = session_with(counting).await;
    let send = session.request(snapshot()).unwrap().send(TOTAL);
    let id = tokio::select! {
        result = send => panic!("{result:?}"),
        id = async {
            let id = read_request(&mut peer).await;
            sleep(ms(10)).await;
            id
        } => id,
    };
    assert!(!session.is_open());
    // The reply that would have been late has nowhere to go.
    let late = frame(&reply_to(&id.to_string(), INST, 13));
    let write = peer
        .0
        .write(&late, Direction::Response, Instant::now() + LIMIT);
    assert!(write.await.is_err());

    // Timed out, after exactly the request's time.
    let (mut session, mut peer) = session_with(counting).await;
    let start = Instant::now();
    let (result, _) = tokio::join!(
        session.request(snapshot()).unwrap().send(TOTAL),
        read_request(&mut peer)
    );
    let timed_out = RequestError::Unconfirmed(Unconfirmed::TimedOut);
    assert_eq!(result, Err(timed_out));
    assert_eq!(start.elapsed(), TOTAL);
    assert!(!session.is_open());
    assert_eq!(peer.read().await, None);

    // The daemon closed.
    let (mut session, mut peer) = session_with(counting).await;
    let (result, ()) = tokio::join!(
        session.request(snapshot()).unwrap().send(TOTAL),
        async move {
            read_request(&mut peer).await;
        }
    );
    let no_reply = RequestError::Unconfirmed(Unconfirmed::NoReply);
    assert_eq!(result, Err(no_reply));
    assert!(!session.is_open());

    // Never sent: dropped before `send`, dropped before its first poll, and sent too late. The
    // session stays open, and the daemon sees nothing of them.
    let (mut session, mut peer) = session_with(counting).await;
    drop(session.request(snapshot()).unwrap());
    drop(session.request(snapshot()).unwrap().send(TOTAL));
    let too_late = Err(RequestError::NotSent(NotSentReason::DeadlinePassed));
    let late = session.request(snapshot()).unwrap().send(Duration::ZERO);
    assert_eq!(late.await, too_late);
    // Its time starts with the call, not with the first poll.
    let late = session.request(snapshot()).unwrap().send(ms(100));
    sleep(ms(100)).await;
    assert_eq!(late.await, too_late);
    assert!(session.is_open());
    let request = session.request(snapshot()).unwrap();
    let id = request.id();
    let daemon = async {
        assert_eq!(read_request(&mut peer).await, id, "the first one it sees");
        peer.send(&reply_to(&id.to_string(), INST, 13)).await;
    };
    let (reply, ()) = tokio::join!(request.send(TOTAL), daemon);
    assert_eq!(reply.unwrap().id, id);
}

/// A stream that panics in the very first poll of the write or of the reply.
#[tokio::test(start_paused = true)]
async fn a_panic_during_a_request_closes_the_session() {
    for write_room in [0, usize::MAX] {
        let mut session = panicking_session(write_room).await;
        assert!(panics_when_polled(
            session.request(snapshot()).unwrap().send(TOTAL)
        ));
        assert!(!session.is_open(), "{write_room}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_matching_hello_opens_a_session() {
    type Check = fn(Result<Session, OpenError>) -> bool;
    let mismatch = format!(
        r#"{{"helloMismatch":{{"supported":[2,3],"daemonVersion":"2","instanceId":"{INST}"}}}}"#
    );
    let cases: [(String, Check); 6] = [
        (hello_ok(1, 12), |r| r.is_ok()),
        // It contradicts itself: it accepts the Hello but speaks another version.
        (hello_ok(2, 12), |r| {
            matches!(r, Err(OpenError::NoReply(Unconfirmed::OtherReply)))
        }),
        (
            mismatch,
            |r| matches!(r, Err(OpenError::Mismatch(m)) if m.supported.as_slice().len() == 2),
        ),
        (r#"{"refused":{"code":"busy"}}"#.to_owned(), |r| {
            matches!(r, Err(OpenError::Refused(RefusedCode::Busy)))
        }),
        (lock_applied(ID, PENDING), |r| {
            matches!(r, Err(OpenError::NoReply(Unconfirmed::OtherReply)))
        }),
        ("garbage".to_owned(), |r| {
            matches!(r, Err(OpenError::NoReply(Unconfirmed::Unreadable(_))))
        }),
    ];
    for (reply, expected) in cases {
        let (client, mut peer) = Peer::pair(4096);
        let connected = async { Ok(conn(client)) };
        let (result, ()) = tokio::join!(
            open_session(counting, connected, Instant::now() + TOTAL),
            async {
                peer.read().await.unwrap();
                peer.send(&reply).await;
            }
        );
        assert!(expected(result), "{reply}");
    }
}

/// The pure check behind the tests above, in the order that it decides in.
#[test]
fn the_reply_check_looks_at_the_instance_first() {
    let FirstReply::HelloOk(hello) = decode_first_reply(hello_ok(1, 12).as_bytes()).unwrap() else {
        panic!("not a helloOk");
    };
    let request = decode_request(request_doc(ID, r#"{"snapshot":{}}"#).as_bytes()).unwrap();
    let check = |text: &str| {
        let sent = SentRequest::of(&request);
        check_reply(sent, hello.seq, &frame(text)).map(|r| r.seq.get())
    };
    assert_eq!(check(&reply_to(ID, INST, 13)), Ok(13));
    let wrong_everything = reply_to(OTHER_ID, OTHER_ID, 1);
    assert_eq!(check(&wrong_everything), Err(Unconfirmed::OtherInstance));
    let wrong_id = reply_to(OTHER_ID, INST, 1);
    assert_eq!(check(&wrong_id), Err(Unconfirmed::OtherRequest));
    assert_eq!(check(&reply_to(ID, INST, 12)), Err(Unconfirmed::OldSeq));
}

/// A huge total doesn't overflow, and every total is limited.
#[tokio::test(start_paused = true)]
async fn a_total_is_limited() {
    let (mut session, mut peer) = session_with(counting).await;
    let start = Instant::now();
    let (result, _) = tokio::join!(
        session.request(snapshot()).unwrap().send(Duration::MAX),
        read_request(&mut peer)
    );
    let timed_out = RequestError::Unconfirmed(Unconfirmed::TimedOut);
    assert_eq!(result, Err(timed_out));
    assert_eq!(start.elapsed(), MAX_TOTAL);
}

// ---------------------------------------------------------------------------
// The server's side
// ---------------------------------------------------------------------------

fn first_request(stream: DuplexStream, text: &str) -> FirstRequest {
    let peer = PeerInfo { session_id: None };
    FirstRequest::new(conn(stream), &frame(text), peer)
}

fn first_reply(text: &str) -> FirstReply {
    decode_first_reply(text.as_bytes()).unwrap()
}

/// A client that reads one reply. `None` if there's none.
async fn read_reply(client: &mut FramedIo<DuplexStream>) -> Option<String> {
    let by = ReadDeadline::Until(Instant::now() + LIMIT);
    let frame = client.read(Direction::Response, by).await.unwrap()?;
    Some(String::from_utf8(frame.as_bytes().to_vec()).unwrap())
}

/// Every first frame with every reply, from a server that names its own run: only those that
/// fit are sent. A frame that was decoded never gets `invalidFrame`, and
/// nothing can say that another run sent it, or that it was for another run, unless it was.
#[tokio::test(start_paused = true)]
async fn a_first_frame_only_gets_a_reply_that_fits() {
    let hello = r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"gui","clientVersion":"0.1.0"}}"#;
    let lock = format!(r#"{{"lockNow":{{"magic":"agettalk-admin","requestId":"{ID}"}}}}"#);
    let stop = |inst: &str| {
        format!(
            r#"{{"stopGracefully":{{"magic":"agettalk-admin","requestId":"{ID}","instanceId":"{inst}"}}}}"#
        )
    };
    let stopped = |id: &str, inst: &str| {
        format!(r#"{{"stopAccepted":{{"requestId":"{id}","instanceId":"{inst}","seq":1}}}}"#)
    };
    let mismatch = |inst: &str| {
        format!(
            r#"{{"helloMismatch":{{"supported":[2],"daemonVersion":"2","instanceId":"{inst}"}}}}"#
        )
    };
    let refused = |code: &str| format!(r#"{{"refused":{{"code":"{code}"}}}}"#);
    let other_run_lock = lock_applied(ID, PENDING).replace(INST, OTHER_ID);

    // Each reply, and for which of `hello`, `lock`, a stop for this run, a stop for another
    // run and an unreadable frame it fits, from a server that names its run (`INST`). There is
    // no reply without the run any more (appendix A27). From the design (appendices A8, A15
    // and A25).
    let (t, f) = (true, false);
    let replies = [
        (hello_ok(1, 1), [f, f, f, f, f]),
        (mismatch(INST), [t, f, f, f, f]),
        (mismatch(OTHER_ID), [f, f, f, f, f]),
        (lock_applied(ID, PENDING), [f, t, f, f, f]),
        (lock_applied(OTHER_ID, PENDING), [f; 5]),
        (other_run_lock, [f, f, f, f, f]),
        (stopped(ID, INST), [f, f, t, f, f]),
        (stopped(OTHER_ID, INST), [f; 5]),
        (stopped(ID, OTHER_ID), [f, f, f, f, f]),
        (refused("invalidFrame"), [f, f, f, f, t]),
        (refused("internal"), [t, t, t, f, f]),
        (refused("busy"), [t, f, t, f, f]),
        (refused("instanceChanged"), [f, f, f, t, f]),
        (refused("new"), [f; 5]),
    ];
    let other_stop = stop(OTHER_ID);
    let requests = [hello, &lock, &stop(INST), &other_stop, "garbage"];
    let run = instance();
    for (reply, fits) in replies {
        for (doc, fits) in requests.into_iter().zip(fits) {
            let (server, client) = duplex(4096);
            let mut client = FramedIo::new(client);
            let request = first_request(server, doc);
            let typed = first_reply(&reply);
            let (sent, got) = tokio::join!(request.reply_as(run, &typed), async {
                let got = read_reply(&mut client).await;
                client.close();
                got
            });
            let what = format!("{reply} to {doc}");
            if fits {
                assert_eq!((sent, got), (Ok(()), Some(reply.clone())), "{what}");
            } else {
                let nothing = (Err(ReplyError::WrongReply), None);
                assert_eq!((sent, got), nothing, "{what}");
            }
        }
    }

    // A shortcut for unreadable frames, and only for them.
    for (request, expected) in [
        ("garbage", Some(refused("invalidFrame"))),
        (lock.as_str(), None),
    ] {
        let (server, client) = duplex(4096);
        let mut client = FramedIo::new(client);
        let request = first_request(server, request);
        assert_eq!(request.frame().is_err(), expected.is_some());
        let (sent, got) = tokio::join!(request.refuse_unreadable(), async {
            let got = read_reply(&mut client).await;
            client.close();
            got
        });
        assert_eq!((sent.is_ok(), got), (expected.is_some(), expected));
    }
}

fn hello_reply(protocol: u32) -> HelloOk {
    match first_reply(&hello_ok(protocol, 12)) {
        FirstReply::HelloOk(hello) => hello,
        other => panic!("{other:?}"),
    }
}

async fn server_session(buffer: usize) -> (ServerSession, FramedIo<DuplexStream>) {
    let (server, client) = duplex(buffer);
    let hello = r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"gui","clientVersion":"0.1.0"}}"#;
    let request = first_request(server, hello);
    let mut client = FramedIo::new(client);
    let (session, reply) = tokio::join!(
        request.start_session(hello_reply(1)),
        read_reply(&mut client)
    );
    assert_eq!(reply, Some(hello_ok(1, 12)));
    (session.unwrap(), client)
}

/// No session without a Hello, or with another version.
#[tokio::test]
async fn a_server_session_needs_a_matching_hello() {
    let lock = format!(r#"{{"lockNow":{{"magic":"agettalk-admin","requestId":"{ID}"}}}}"#);
    let hello = |v| {
        format!(
            r#"{{"hello":{{"magic":"agettalk-admin","protocol":{v},"client":"gui","clientVersion":"1"}}}}"#
        )
    };
    for (request, protocol) in [
        (lock, 1),
        (hello(2), 1),
        (hello(1), 2),
        ("{}".to_owned(), 1),
    ] {
        let (server, client) = duplex(4096);
        let session = first_request(server, &request).start_session(hello_reply(protocol));
        assert_eq!(session.await.err(), Some(ReplyError::WrongReply));
        assert_eq!(read_reply(&mut FramedIo::new(client)).await, None);
    }
}

async fn write_request(client: &mut FramedIo<DuplexStream>, text: &str) {
    let end = Instant::now() + LIMIT;
    let request = frame(text);
    let write = client.write(&request, Direction::Request, end);
    write.await.unwrap();
}

fn request_doc(id: &str, cmd: &str) -> String {
    format!(r#"{{"id":"{id}","instanceId":"{INST}","cmd":{cmd}}}"#)
}

/// One request, then one reply, with the IDs that the session knows. The caller chooses neither.
#[tokio::test(start_paused = true)]
async fn a_server_session_answers_each_request_once() {
    let (mut session, mut client) = server_session(4096).await;
    let unknown = || {
        CommandResult::Ok(OkResult::OperationUnknown(OperationRef {
            operation_id: OperationId::parse(ID).unwrap(),
        }))
    };
    let seq = SafeU64::new(13).unwrap();
    let early = session.reply(seq, unknown()).await;
    assert_eq!(early, Err(ReplyError::NoRequest));

    let get = format!(r#"{{"operationGet":{{"operationId":"{ID}"}}}}"#);
    write_request(&mut client, &request_doc(OTHER_ID, &get)).await;
    let request = session.next_request().await.unwrap().unwrap();
    assert_eq!(request.id.to_string(), OTHER_ID);
    let too_soon = session.next_request().await;
    assert_eq!(too_soon.unwrap_err(), SessionReadError::ReplyPending);
    session.reply(seq, unknown()).await.unwrap();
    let expected = reply_to(OTHER_ID, INST, 13);
    assert_eq!(read_reply(&mut client).await, Some(expected));
    assert_eq!(
        session.reply(seq, unknown()).await,
        Err(ReplyError::NoRequest)
    );

    // Unreadable: only `invalidRequest`, without an ID, and then the end.
    write_request(&mut client, &request_doc(OTHER_ID, r#"{"other":{}}"#)).await;
    let unreadable = session.next_request().await.unwrap_err();
    assert_eq!(unreadable, SessionReadError::Unreadable(ProtoError::Schema));
    let closed = SessionReadError::Conn(ConnError::Closed);
    assert_eq!(session.next_request().await.unwrap_err(), closed);
    let reply = session.reply(seq, unknown()).await;
    assert_eq!(reply, Err(ReplyError::NoRequest));
    let (refused, reply) = tokio::join!(session.refuse_unreadable(seq), async {
        let reply = read_reply(&mut client).await;
        client.close();
        reply
    });
    refused.unwrap();
    let expected = format!(
        r#"{{"id":null,"instanceId":"{INST}","seq":13,"result":{{"error":{{"code":"invalidRequest"}}}}}}"#
    );
    assert_eq!(reply, Some(expected));

    // Not before there's something to refuse.
    let (session, _client) = server_session(4096).await;
    let refused = session.refuse_unreadable(seq).await;
    assert_eq!(refused, Err(ReplyError::NoRequest));
}

/// The server's `select!` loop: cancelled reads don't move the idle limit, and a reply starts it
/// again.
#[tokio::test(start_paused = true)]
async fn cancelling_next_request_never_extends_the_idle_limit() {
    let (mut session, mut client) = server_session(4096).await;
    for answered in [false, true] {
        if answered {
            write_request(&mut client, &request_doc(ID, r#"{"snapshot":{}}"#)).await;
            session.next_request().await.unwrap().unwrap();
            let result = CommandResult::Error(ErrorBody {
                code: ErrorCode::Internal,
            });
            let seq = SafeU64::new(13).unwrap();
            session.reply(seq, result).await.unwrap();
            read_reply(&mut client).await.unwrap();
        }
        let start = Instant::now();
        let limit = CONTROL_IDLE_TIMEOUT;
        let stop_after = if answered { limit * 2 } else { limit / 2 };
        let mut cancelled = 0;
        let end = loop {
            tokio::select! {
                request = session.next_request() => break request,
                () = sleep(ms(700)) => cancelled += 1,
            }
            if start.elapsed() >= stop_after {
                break Ok(None);
            }
        };
        assert!(cancelled > 10, "{cancelled}");
        if answered {
            // From the reply on, after many cancelled calls.
            let idle = FrameError::TimedOut(TimeoutKind::Idle);
            let idle = SessionReadError::Conn(ConnError::Frame(idle));
            assert_eq!(end.unwrap_err(), idle);
            assert_eq!(start.elapsed(), limit);
        }
    }
}

/// Cancelling after the first byte closes the connection, as everywhere.
#[tokio::test(start_paused = true)]
async fn cancelling_next_request_partway_closes_the_connection() {
    let (mut session, mut client) = server_session(4096).await;
    client
        .stream_mut()
        .unwrap()
        .write_all(&[9, 0])
        .await
        .unwrap();
    assert!(timeout(ms(100), session.next_request()).await.is_err());
    let closed = SessionReadError::Conn(ConnError::Closed);
    assert_eq!(session.next_request().await.unwrap_err(), closed);
    let read = client.stream_mut().unwrap().read(&mut [0u8; 8]).await;
    assert_eq!(read.unwrap(), 0);
}

/// The limit for writing a reply depends on the request, not on the caller. The client doesn't
/// read.
#[tokio::test(start_paused = true)]
async fn each_kind_of_reply_has_its_own_write_limit() {
    for (cmd, limit) in [
        (r#"{"snapshot":{}}"#, REPLY_WRITE_TIMEOUT),
        (r#"{"auditList":{"limit":5}}"#, AUDIT_REPLY_WRITE_TIMEOUT),
    ] {
        // Enough for the Hello's reply, which the client has read. The reply needs more.
        let (mut session, mut client) = server_session(300).await;
        let request = request_doc(ID, cmd);
        let (_, read) = tokio::join!(write_request(&mut client, &request), session.next_request());
        read.unwrap().unwrap();
        let filler = vec![b' '; 290];
        session_stream(&mut session)
            .write_all(&filler)
            .await
            .unwrap();
        let start = Instant::now();
        let result = CommandResult::Error(ErrorBody {
            code: ErrorCode::Internal,
        });
        let sent = session.reply(SafeU64::new(13).unwrap(), result).await;
        let late = ConnError::Frame(FrameError::TimedOut(TimeoutKind::Write));
        assert_eq!(sent, Err(ReplyError::Conn(late)));
        assert_eq!(start.elapsed(), limit, "{cmd}");
        let closed = SessionReadError::ReplyPending;
        assert_eq!(session.next_request().await.unwrap_err(), closed);
    }
}

fn session_stream(session: &mut ServerSession) -> &mut Box<dyn Stream> {
    session.conn_for_tests().stream_mut().unwrap()
}

// ---------------------------------------------------------------------------
// A reply together with its request, and the whole action (appendices A15 and A20)
// ---------------------------------------------------------------------------

const DEVICE: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";

fn revoke() -> Command {
    Command::DeviceRevoke(DeviceRef {
        device_id: DeviceId::parse(DEVICE).unwrap(),
    })
}

fn result_to(id: impl std::fmt::Display, inst: &str, seq: u64, result: &str) -> String {
    format!(r#"{{"id":"{id}","instanceId":"{inst}","seq":{seq},"result":{result}}}"#)
}

fn error(code: &str) -> String {
    format!(r#"{{"error":{{"code":"{code}"}}}}"#)
}

/// Answers one request with `result`, in which `{ID}` is the request's ID. Returns the request.
async fn answer(peer: &mut Peer, seq: u64, result: &str) -> Request {
    answer_as(peer, INST, seq, result).await
}

async fn answer_as(peer: &mut Peer, inst: &str, seq: u64, result: &str) -> Request {
    let text = peer.read().await.expect("a request");
    let request = decode_request(text.as_bytes()).unwrap();
    assert_eq!(request.instance_id.to_string(), inst);
    let result = result.replace("{ID}", &request.id.to_string());
    peer.send(&result_to(request.id, inst, seq, &result)).await;
    request
}

/// Sends `cmd` for `action` in this session, and answers it.
async fn change_answered(
    (session, peer): (&mut Session, &mut Peer),
    (cmd, action): (Command, &mut Action),
    (inst, seq): (&str, u64),
    result: &str,
) -> ChangeResult {
    let prepared = session.change(cmd, action).expect("it can be sent");
    let daemon = answer_as(peer, inst, seq, result);
    tokio::join!(prepared.send(TOTAL), daemon).0
}

fn revoke_applied(device: &str) -> String {
    format!(r#"{{"ok":{{"revokeApplied":{{"deviceId":"{device}","operationId":"{{ID}}"}}}}}}"#)
}

/// The same code says different things for different commands, and a success for another
/// command or device has no data at all.
#[tokio::test(start_paused = true)]
async fn a_reply_can_only_be_read_together_with_its_request() {
    let not_found = Refusal::Error(ErrorCode::DeviceNotFound);
    let wrong = AttemptProblem::WrongAnswer;
    for (result, problem) in [
        (
            error("deviceNotFound"),
            AttemptProblem::NotAllowed(not_found),
        ),
        (
            error("instanceChanged"),
            AttemptProblem::SameInstanceChanged,
        ),
        (r#"{"ok":{"pairingRejected":{}}}"#.to_owned(), wrong),
        // It did nothing, but a read still has no "not run".
        (
            error("rateLimited"),
            AttemptProblem::Refusal(Refusal::Error(ErrorCode::RateLimited)),
        ),
    ] {
        let (mut session, mut peer) = session_with(counting).await;
        let request = session.request(snapshot()).unwrap();
        let (reply, _) = tokio::join!(request.send(TOTAL), answer(&mut peer, 13, &result));
        let mut reply = reply.unwrap();
        // The public copies aren't what is judged.
        reply.id = RequestId::parse(OTHER_ID).unwrap();
        assert_eq!(reply.into_result(), ReadResult::NoAnswer(problem));
    }

    for (result, expected) in [
        (error("deviceNotFound"), "not run"),
        (revoke_applied(DEVICE), "answered"),
        (revoke_applied(OTHER_ID), "wrong"),
    ] {
        let (mut session, mut peer) = session_with(counting).await;
        let mut action = Action::new(&revoke());
        let both = (&mut session, &mut peer);
        let sent = change_answered(both, (revoke(), &mut action), (INST, 13), &result).await;
        match (expected, sent) {
            ("not run", ChangeResult::NotRun(n)) => assert_eq!(n.refusal(), not_found),
            ("answered", ChangeResult::Answered(answer)) => {
                assert!(!answer.earlier_unknown());
                assert_eq!((answer.seq().get(), answer.instance_id()), (13, instance()));
                let ok = answer.into_answer();
                assert!(matches!(ok, Some(OkResult::RevokeApplied(_))));
            }
            ("wrong", ChangeResult::Unconfirmed(LastAttempt::Unclear(problem))) => {
                assert_eq!(problem, wrong);
            }
            (_, other) => panic!("{expected}: {other:?}"),
        }
    }
}

/// `pairingReject` and `pairingCancel` get `pairingChanged` or `staleSession` after a first
/// attempt that ran. A first attempt gets the same, so these are never "not run" (A29, 3.1).
fn repeat_is_unclear(cmd: &Command) -> bool {
    matches!(cmd, Command::PairingReject(_) | Command::PairingCancel(_))
}

/// Each command that can change something, with the reply that it gets **because the first
/// attempt took effect** (from the design and the daemon's code), and whether that is an answer.
/// `shutdownForce` is below.
fn changes() -> Vec<(Command, String, bool)> {
    let pairing =
        |name: &str| format!(r#"{{"{name}":{{"sessionId":"{ID}","pairingId":"{OTHER_ID}"}}}}"#);
    let approve = format!(
        r#"{{"pairingApprove":{{"shown":{{"sessionId":"{ID}","pairingId":"{OTHER_ID}","sas":"012345","deviceSpkiFingerprint":"sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ","deviceName":"Pixel","platform":"android"}}}}}}"#
    );
    let locked = r#"{"ok":{"lockApplied":{"lockEpoch":5,"lockNumber":"2","connectionsCut":0,"persistence":"pending"}}}"#;
    let changes = [
        (
            r#"{"auditList":{"limit":5}}"#.to_owned(),
            error("rateLimited"),
            false,
        ),
        (
            r#"{"pairingStart":{}}"#.to_owned(),
            error("pairingActive"),
            false,
        ),
        (
            format!(r#"{{"pairingCancel":{{"sessionId":"{ID}"}}}}"#),
            error("staleSession"),
            false,
        ),
        (approve, error("pairingChanged"), false),
        (pairing("pairingReject"), error("staleSession"), false),
        (
            format!(r#"{{"deviceRevoke":{{"deviceId":"{DEVICE}"}}}}"#),
            error("deviceNotFound"),
            false,
        ),
        (
            r#"{"emergencyLock":{}}"#.to_owned(),
            locked.to_owned(),
            true,
        ),
        (
            r#"{"emergencyUnlock":{"expectedLockEpoch":4}}"#.to_owned(),
            error("notLocked"),
            false,
        ),
        (
            r#"{"shutdown":{}}"#.to_owned(),
            shutdown_result(Lifecycle::Draining, &unsaved(6)),
            true,
        ),
    ];
    let parse = |(cmd, reply, answer): (String, String, bool)| {
        let request = decode_request(request_doc(ID, &cmd).as_bytes()).unwrap();
        (request.cmd, reply, answer)
    };
    let changes: Vec<_> = changes.into_iter().map(parse).collect();
    // With the forced shutdown, these are all of them (10 of the 14 commands).
    for (cmd, ..) in &changes {
        assert_eq!(effect(cmd), Effect::Change, "{cmd:?}");
    }
    assert_eq!(changes.len(), 9);
    changes
}

/// F1: the first attempt ran, its reply was lost, and the next one is refused because of that.
/// On the old connection, a new one and a new daemon run, nothing says "not sent" or "not run".
/// The control is the same without the lost attempt.
#[tokio::test(start_paused = true)]
async fn a_retry_after_a_lost_reply_is_never_not_run_for_any_change() {
    for (cmd, reply, is_answer) in changes() {
        let mut fresh = Action::new(&cmd);
        let (mut session, mut peer) = session_with(counting).await;
        let both = (&mut session, &mut peer);
        let control = change_answered(both, (cmd.clone(), &mut fresh), (INST, 13), &reply).await;
        match control {
            ChangeResult::Answered(a) if is_answer => assert!(!a.earlier_unknown()),
            ChangeResult::NotRun(_) if !is_answer && !repeat_is_unclear(&cmd) => {}
            // A reject or cancel can't tell a repeat from a first attempt (appendix A29, 3.1).
            ChangeResult::Unconfirmed(LastAttempt::Unclear(_)) if repeat_is_unclear(&cmd) => {}
            other => panic!("control {cmd:?}: {other:?}"),
        }

        for restarted in [false, true] {
            // The first attempt, or one that a client no longer knows about.
            let mut action = if restarted {
                Action::after_unknown_attempt(&cmd)
            } else {
                Action::new(&cmd)
            };
            let (mut old, mut peer) = session_with(counting).await;
            if restarted {
                old.conn.close();
            } else {
                let prepared = old.change(cmd.clone(), &mut action).unwrap();
                let (lost, _) = tokio::join!(prepared.send(TOTAL), read_request(&mut peer));
                let no_reply = LastAttempt::NoReply(Unconfirmed::TimedOut);
                assert_eq!(lost, ChangeResult::Unconfirmed(no_reply), "{cmd:?}");
            }
            assert_eq!(action.state(), ActionState::Unconfirmed);

            // The old connection: it's closed.
            let closed = old.change(cmd.clone(), &mut action).unwrap_err();
            let not_sent = LastAttempt::NotSent(NotSentReason::SessionClosed);
            assert_eq!(closed, ChangeResult::Unconfirmed(not_sent), "{cmd:?}");

            // New connections, to the same daemon run and to another one.
            for inst in [INST, OTHER_ID] {
                let (mut session, mut peer) = session_on(4096, inst, counting).await;
                let both = (&mut session, &mut peer);
                let request = (cmd.clone(), &mut action);
                let sent = change_answered(both, request, (inst, 13), &reply).await;
                match sent {
                    ChangeResult::Answered(a) if is_answer => {
                        assert!(a.earlier_unknown(), "{cmd:?}");
                    }
                    ChangeResult::Unconfirmed(LastAttempt::Refused(_)) if !is_answer => {}
                    ChangeResult::Unconfirmed(LastAttempt::Unclear(_))
                        if repeat_is_unclear(&cmd) => {}
                    other => panic!("{cmd:?} {inst}: {other:?}"),
                }
                assert_eq!(action.state(), ActionState::Unconfirmed, "{cmd:?}");
            }
        }
    }
}

/// Everything that leaves a transmission unknown.
const LOST: [&str; 19] = [
    "write failed",
    "cut short",
    "dropped after the write",
    "dropped during the write",
    "timeout",
    "timeout during the write",
    "closed",
    "wrong instance",
    "wrong id",
    "old seq",
    "unreadable",
    "no id",
    "panic in the first write",
    "panic in the first read",
    "unclear refusal",
    "refusal of another command",
    "contradictory instanceChanged",
    "success of another command",
    "marked",
];

/// Sends `revoke` for the action, and loses the transmission in this way.
async fn lose(how: &str, action: &mut Action) {
    let write_stalls = how.ends_with("during the write");
    if how == "marked" {
        action.mark_unconfirmed();
        return;
    }
    if how.starts_with("panic") {
        let room = if how.ends_with("write") {
            0
        } else {
            usize::MAX
        };
        let mut session = panicking_session(room).await;
        let prepared = session.change(revoke(), action).unwrap();
        assert!(panics_when_polled(prepared.send(TOTAL)), "{how}");
        assert!(!session.is_open(), "{how}");
        return;
    }
    // With 8 bytes, the frame's header and a bit of its text fit. Nobody reads the rest.
    let buffer = if write_stalls { 8 } else { 4096 };
    let (mut session, mut peer) = session_on(buffer, INST, counting).await;
    let send = session.change(revoke(), action).unwrap().send(TOTAL);
    if how.starts_with("dropped") {
        let cancelled = if write_stalls {
            timeout(ms(10), send).await.is_err()
        } else {
            let sent = async { tokio::join!(read_request(&mut peer), sleep(ms(10))) };
            tokio::select! { _ = send => false, _ = sent => true }
        };
        assert!(cancelled, "{how}");
    } else {
        let daemon = async {
            let reply = |id: &str, inst: &str, seq, result: &str| result_to(id, inst, seq, result);
            match how {
                "write failed" => return None,
                "timeout during the write" => return Some(peer),
                "timeout" => {
                    read_request(&mut peer).await;
                    return Some(peer);
                }
                _ => {}
            }
            let id = read_request(&mut peer).await.to_string();
            let not_found = error("deviceNotFound");
            let text = match how {
                "closed" => return None,
                "cut short" => {
                    peer.raw(&[200, 0, 0, 0, b'{']).await;
                    return None;
                }
                "wrong instance" => reply(&id, OTHER_ID, 13, &not_found),
                "wrong id" => reply(OTHER_ID, INST, 13, &not_found),
                "old seq" => reply(&id, INST, 12, &not_found),
                "unreadable" => "{}".to_owned(),
                "no id" => reply("x", INST, 13, &error("invalidRequest")).replace(r#""x""#, "null"),
                "unclear refusal" => reply(&id, INST, 13, &error("internal")),
                "refusal of another command" => reply(&id, INST, 13, &error("notLocked")),
                "contradictory instanceChanged" => reply(&id, INST, 13, &error("instanceChanged")),
                "success of another command" => {
                    reply(&id, INST, 13, r#"{"ok":{"pairingRejected":{}}}"#)
                }
                other => panic!("{other}"),
            };
            peer.send(&text).await;
            Some(peer)
        };
        // A daemon that is gone before the write, or one that answers.
        let (sent, _peer) = if how == "write failed" {
            let peer = daemon.await;
            (send.await, peer)
        } else {
            tokio::join!(send, daemon)
        };
        if how == "write failed" {
            let failed = LastAttempt::NoReply(Unconfirmed::WriteFailed(ConnError::Frame(
                FrameError::Io(io::ErrorKind::BrokenPipe),
            )));
            assert_eq!(sent, ChangeResult::Unconfirmed(failed));
        }
        assert!(
            matches!(sent, ChangeResult::Unconfirmed(_)),
            "{how}: {sent:?}"
        );
        let matched =
            how.contains("refusal") || how.contains("contradictory") || how.contains("success");
        assert_eq!(session.is_open(), matched, "{how}");
        return;
    }
    assert!(!session.is_open(), "{how}");
}

/// Every way to lose a transmission, before, between and after known ones. From then on, no
/// answer, refusal or unsent attempt ever gives "not sent" or "not run". The control is
/// the same without the lost one.
#[tokio::test(start_paused = true)]
async fn nothing_forgets_a_lost_transmission_in_any_order() {
    let refused = error("deviceNotFound");
    let applied = revoke_applied(DEVICE);
    for how in LOST.into_iter().map(Some).chain([None]) {
        for before in [&[][..], &[&refused], &[&applied], &[&refused, &applied]] {
            let mut action = Action::new(&revoke());
            for &reply in before {
                let (mut session, mut peer) = session_with(counting).await;
                let both = (&mut session, &mut peer);
                let request = (revoke(), &mut action);
                drop(change_answered(both, request, (INST, 13), reply).await);
            }
            let known = action.state();
            if let Some(how) = how {
                lose(how, &mut action).await;
                assert_eq!(action.state(), ActionState::Unconfirmed, "{how}");
            }
            let lost = how.is_some();
            let mut answered = before.contains(&&applied);

            for (seq, reply) in [(13, &refused), (14, &applied), (15, &refused)] {
                let (mut session, mut peer) = session_with(counting).await;
                let both = (&mut session, &mut peer);
                let request = (revoke(), &mut action);
                let sent = change_answered(both, request, (INST, seq), reply).await;
                let what = format!("{how:?} after {known:?}, {reply}: {sent:?}");
                answered |= reply == &applied;
                match sent {
                    ChangeResult::Answered(a) => {
                        assert!(reply == &applied, "{what}");
                        assert_eq!(a.earlier_unknown(), lost, "{what}");
                    }
                    ChangeResult::Unconfirmed(LastAttempt::Refused(_)) => assert!(lost, "{what}"),
                    ChangeResult::AnsweredEarlier(LastAttempt::Refused(_)) => {
                        assert!(!lost && answered, "{what}");
                    }
                    ChangeResult::NotRun(_) => assert!(!lost && !answered, "{what}"),
                    _ => panic!("{what}"),
                }

                // Not sent, in each way. The result still covers everything.
                for reason in [
                    NotSentReason::DeadlinePassed,
                    NotSentReason::SessionClosed,
                    NotSentReason::Random(0xc000_0001),
                ] {
                    let result = not_sent(&mut action, reason).await;
                    let last = LastAttempt::NotSent(reason);
                    match result {
                        ChangeResult::NotSent(e) => {
                            assert!(!lost && !answered, "{what}");
                            assert_eq!(e.reason(), reason);
                        }
                        other if lost => assert_eq!(other, ChangeResult::Unconfirmed(last)),
                        other => {
                            assert!(answered, "{what}");
                            assert_eq!(other, ChangeResult::AnsweredEarlier(last));
                        }
                    }
                }
            }
            let expected = match lost {
                true => ActionState::Unconfirmed,
                false => ActionState::Answered,
            };
            assert_eq!(action.state(), expected, "{how:?}");
            // Every transmission is still known, also the lost one. Each has its own operation,
            // and several of them can be running.
            let sent = before.len() + 3 + usize::from(lost && how != Some("marked"));
            let ids: std::collections::HashSet<_> = action
                .operations()
                .map(|operation| operation.operation_id().as_uuid())
                .collect();
            assert_eq!(ids.len(), sent, "{how:?}");
        }
    }
}

/// An attempt that isn't sent, for this reason.
async fn not_sent(action: &mut Action, reason: NotSentReason) -> ChangeResult {
    let (mut session, mut peer) = session_with(counting).await;
    let mut total = TOTAL;
    match reason {
        NotSentReason::DeadlinePassed => total = Duration::ZERO,
        NotSentReason::SessionClosed => session.conn.close(),
        NotSentReason::Random(_) => session.random = no_random,
        other => panic!("{other:?}"),
    }
    let result = match session.change(revoke(), action) {
        Ok(prepared) => prepared.send(total).await,
        Err(result) => result,
    };
    drop(session);
    assert_eq!(peer.read().await, None, "nothing was sent");
    result
}

/// A future that is dropped before its first poll, or never sent, changes nothing.
#[tokio::test(start_paused = true)]
async fn an_unsent_change_leaves_the_action_as_it_was() {
    let (mut session, mut peer) = session_with(counting).await;
    let mut action = Action::new(&revoke());
    let prepared = session.change(revoke(), &mut action).unwrap();
    let (id, operation) = (prepared.id(), prepared.operation().unwrap());
    assert_eq!(operation.operation_id().as_uuid(), id.as_uuid());
    drop(prepared);
    drop(session.change(revoke(), &mut action).unwrap().send(TOTAL));
    assert_eq!(action.state(), ActionState::NotSent);
    assert_eq!(action.operations().count(), 0);
    assert!(session.is_open());
    drop(session);
    assert_eq!(peer.read().await, None, "nothing was sent");
}

/// A command with a wrong call, or for another action, isn't sent. **That never says "not
/// sent" either**, because the action isn't about this command, not even if there's another
/// reason too.
#[tokio::test(start_paused = true)]
async fn a_wrong_call_sends_nothing_and_says_nothing_about_any_action() {
    for closed in [false, true] {
        let (mut session, mut peer) = session_with(counting).await;
        if closed {
            session.conn.close();
        }
        let parse = |cmd: &str| {
            let request = decode_request(request_doc(ID, cmd).as_bytes());
            request.unwrap().cmd
        };
        let get = parse(&format!(r#"{{"operationGet":{{"operationId":"{ID}"}}}}"#));
        let force = parse(
            r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        );

        // `request` takes no change, also if it was decoded from text.
        let changes = changes().into_iter().map(|(cmd, ..)| cmd);
        for cmd in changes.chain([force.clone(), get.clone()]) {
            let what = format!("{cmd:?}");
            let refused = session.request(cmd).unwrap_err();
            assert_eq!(refused, NotSentReason::WrongCall, "{what}");
        }
        // `change` takes no read and no forced shutdown, whatever the action is.
        for cmd in [snapshot(), get, force] {
            let mut action = Action::new(&cmd);
            let refused = session.change(cmd, &mut action).unwrap_err();
            let wrong = LastAttempt::NotSent(NotSentReason::WrongCall);
            assert_eq!(refused, ChangeResult::Unconfirmed(wrong));
        }
        // Another command, and the same command with another argument.
        let other_epoch = |epoch: u64| {
            let epoch = LockEpoch::from_daemon(epoch);
            Command::EmergencyUnlock(EmergencyUnlock {
                expected_lock_epoch: epoch,
            })
        };
        for (cmd, of) in [
            (Command::EmergencyLock(Empty {}), revoke()),
            (other_epoch(4), other_epoch(5)),
        ] {
            let mut action = Action::new(&of);
            let refused = session.change(cmd, &mut action).unwrap_err();
            let other = LastAttempt::NotSent(NotSentReason::OtherAction);
            assert_eq!(refused, ChangeResult::Unconfirmed(other), "{closed}");
            assert_eq!(action.state(), ActionState::NotSent);
        }
        drop(session);
        assert_eq!(peer.read().await, None, "nothing was sent");
    }
}

/// F1 for the two one-shot calls. They keep nothing between calls, so nothing can hold up or
/// refuse a new LockNow. Whatever happened before, a call that did nothing only says so about
/// itself, and the next one works normally.
#[tokio::test(start_paused = true)]
async fn one_shot_calls_never_say_anything_about_earlier_ones() {
    let end = || Instant::now() + TOTAL;
    for _ in 0..3 {
        // Lost, and it may have locked or stopped the daemon.
        let (client, peer) = Peer::pair(4096);
        let (lost, _) = tokio::join!(lock(client, end()), answer_lock(peer, |_| None));
        assert!(matches!(lost, LockNowResult::Unconfirmed(_)));
        // Now the daemon may be gone because of that.
        for error in [ConnectError::Unreachable(2), ConnectError::TooManyAttempts] {
            let not_sent = NothingThisTime::NotSent(NotSentReason::Connect(error));
            let gone = async move { Err(error) };
            let locked = run_lock_now(counting, encode_first_frame, gone, end()).await;
            assert_eq!(locked, LockNowResult::NothingThisTime(not_sent));
            let gone = async move { Err(error) };
            let stopped = run_stop(counting, instance(), gone, end()).await;
            assert_eq!(stopped, StopResult::NothingThisTime(not_sent));
        }
        // Several at once. A stuck one doesn't hold up the others.
        let stuck = run_lock_now(counting, encode_first_frame, std::future::pending(), end());
        let (client, peer) = Peer::pair(4096);
        let start = Instant::now();
        let quick = async {
            let reply = |id| Some(lock_applied(id, PENDING));
            let both = tokio::join!(lock(client, end()), answer_lock(peer, reply));
            (both.0, start.elapsed())
        };
        let (stuck, (quick, took)) = tokio::join!(stuck, quick);
        assert!(matches!(quick, LockNowResult::Confirmed(_)), "{quick:?}");
        assert_eq!(took, Duration::ZERO);
        let late = NothingThisTime::NotSent(NotSentReason::DeadlinePassed);
        assert_eq!(stuck, LockNowResult::NothingThisTime(late));
    }
}

/// The handle of a revocation, from a session that is gone.
async fn revoke_handle() -> OperationHandle {
    let (mut session, _peer) = session_with(counting).await;
    let mut action = Action::new(&revoke());
    let request = session.change(revoke(), &mut action).unwrap();
    let handle = request.operation().unwrap();
    assert_eq!(handle.instance_id(), instance());
    assert_eq!(handle.operation_id().as_uuid(), request.id().as_uuid());
    handle
}

#[tokio::test(start_paused = true)]
async fn an_operation_is_lost_in_another_run_and_never_did_not_run() {
    let handle = revoke_handle().await;
    let id = handle.operation_id();
    let done = |outcome: &str| {
        format!(
            r#"{{"ok":{{"operationDone":{{"operationId":"{id}","outcome":{outcome},"storeError":"none"}}}}}}"#
        )
    };
    let refused = |code| OperationStatus::NoAnswer(AttemptProblem::Refusal(Refusal::Error(code)));
    let wrong = || OperationStatus::NoAnswer(AttemptProblem::WrongAnswer);
    let saved = format!(r#"{{"revoked":{{"deviceId":"{DEVICE}","save":{{"saved":{{}}}}}}}}"#);
    let other_device = saved.replace(DEVICE, OTHER_ID);
    for (result, expected) in [
        (
            format!(r#"{{"ok":{{"operationRunning":{{"operationId":"{id}"}}}}}}"#),
            OperationStatus::Running,
        ),
        // Evicted, or never there: not "didn't run".
        (
            format!(r#"{{"ok":{{"operationUnknown":{{"operationId":"{id}"}}}}}}"#),
            OperationStatus::Unknown,
        ),
        (
            format!(r#"{{"ok":{{"operationUnknown":{{"operationId":"{OTHER_ID}"}}}}}}"#),
            wrong(),
        ),
        (
            done(r#"{"internal":{}}"#),
            OperationStatus::Done(OperationDone {
                operation_id: id,
                outcome: Outcome::Internal(Empty {}),
                store_error: StoreErrorKind::None,
            }),
        ),
        // Outcomes of other commands, or for another device.
        (done(r#"{"unlocked":{"save":"saved"}}"#), wrong()),
        (done(&other_device), wrong()),
        // It comes from the operation's own run, so it contradicts itself (F6).
        (
            error("instanceChanged"),
            OperationStatus::NoAnswer(AttemptProblem::SameInstanceChanged),
        ),
        // This says that the question didn't run, not that the operation didn't.
        (error("rateLimited"), refused(ErrorCode::RateLimited)),
        // `operationGet` always works during a shutdown.
        (
            error("shuttingDown"),
            OperationStatus::NoAnswer(AttemptProblem::NotAllowed(Refusal::Error(
                ErrorCode::ShuttingDown,
            ))),
        ),
        (error("internal"), refused(ErrorCode::Internal)),
    ] {
        let (mut session, mut peer) = session_with(counting).await;
        let (status, request) = tokio::join!(
            session.operation(&handle, TOTAL),
            answer(&mut peer, 13, &result)
        );
        assert_eq!(status, Ok(expected), "{result}");
        assert!(matches!(request.cmd, Command::OperationGet(o) if o.operation_id == id));
    }
    let (mut session, mut peer) = session_with(counting).await;
    let result = done(&saved);
    let (status, _) = tokio::join!(
        session.operation(&handle, TOTAL),
        answer(&mut peer, 13, &result)
    );
    assert!(matches!(
        status,
        Ok(OperationStatus::Done(OperationDone {
            outcome: Outcome::Revoked(_),
            ..
        }))
    ));

    // A reply from another run closes the session. Only with this question's ID does it say
    // anything about the operation.
    for (right_id, expected) in [
        (true, Ok(OperationStatus::Lost)),
        (
            false,
            Err(RequestError::Unconfirmed(Unconfirmed::OtherInstance)),
        ),
    ] {
        let (mut session, mut peer) = session_with(counting).await;
        let daemon = async {
            let request = read_request(&mut peer).await.to_string();
            let request = if right_id { request.as_str() } else { ID };
            let unknown = format!(r#"{{"ok":{{"operationUnknown":{{"operationId":"{id}"}}}}}}"#);
            peer.send(&result_to(request, OTHER_ID, 13, &unknown)).await;
        };
        let (status, ()) = tokio::join!(session.operation(&handle, TOTAL), daemon);
        assert_eq!(status, expected);
        assert!(!session.is_open());
    }

    // A session with another run doesn't even ask.
    let (client, mut peer) = Peer::pair(4096);
    let connected = async { Ok(conn(client)) };
    let (other, ()) = tokio::join!(
        open_session(counting, connected, Instant::now() + TOTAL),
        async {
            peer.read().await.unwrap();
            peer.send(&hello_ok(1, 12).replace(INST, OTHER_ID)).await;
        }
    );
    let mut other = other.unwrap();
    let status = other.operation(&handle, TOTAL).await;
    assert_eq!(status, Ok(OperationStatus::Lost));
    drop(other);
    assert_eq!(peer.read().await, None, "nothing was sent");
}

// ---------------------------------------------------------------------------
// Forced shutdown, from the client's side (appendices A14 and A15)
// ---------------------------------------------------------------------------

/// One pending lock, one revocation that wasn't saved, and one running operation.
fn unsaved(revision: u64) -> UnsavedInput<'static> {
    UnsavedInput {
        revision,
        lock: LockInput {
            epoch: 4,
            number: 1,
            save: Some(SaveState::Pending),
        },
        revocations: vec![(DEVICE, UnsavedState::NotSaved)],
        running: vec![(OperationKind::LockSave, 1)],
        saving_stopped: false,
        concerns: ShutdownConcerns::default(),
        store_closed: false,
        oldest_operation: Some(ms(71_000)),
        oldest_read: None,
        exit_blockers: vec![ExitBlocker::OperationsRunning, ExitBlocker::Unsaved],
        store_closing_for: None,
    }
}

fn force_state(revision: u64) -> ForceState<'static> {
    ForceState {
        seq: SafeU64::new(13).unwrap(),
        phase: ForcePhase::ShuttingDown,
        unsaved: unsaved(revision),
    }
}

/// The `result` of a `shutdown` reply, as text.
fn shutdown_result(lifecycle: Lifecycle, unsaved: &UnsavedInput<'_>) -> String {
    let response = Response {
        id: Some(RequestId::parse(ID).unwrap()),
        instance_id: instance(),
        seq: SafeU64::new(1).unwrap(),
        result: CommandResult::Ok(OkResult::shutdown(lifecycle, unsaved)),
    };
    let frame = encode_response(&response).unwrap();
    let text = std::str::from_utf8(frame.as_bytes()).unwrap();
    let start = text.find(r#""result":"#).unwrap() + r#""result":"#.len();
    text[start..text.len() - 1].to_owned()
}

const FORCED: &str = r#"{"ok":{"shutdownForced":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false,"abandoned":{"locks":1,"revocations":1,"count":2,"pending":1,"notSaved":1,"unknown":0},"runningOperations":[{"kind":"lockSave","count":1}]}}}"#;

/// Records what a warning shows.
#[derive(Default)]
struct Screen {
    parts: Vec<String>,
    fail_at: Option<usize>,
}

impl Screen {
    fn part(&mut self, text: String) -> Result<(), &'static str> {
        if self.fail_at == Some(self.parts.len()) {
            return Err("can't be shown");
        }
        self.parts.push(text);
        Ok(())
    }
}

impl ForceWarningScreen for Screen {
    type Error = &'static str;
    fn risk(&mut self, risk: ForceRisk) -> Result<(), Self::Error> {
        self.part(format!("{risk:?}"))
    }
    fn counts(&mut self, c: &UnsavedCounts) -> Result<(), Self::Error> {
        let kinds = (c.locks(), c.revocations(), c.total());
        self.part(format!(
            "{kinds:?} {:?}",
            (c.pending(), c.not_saved(), c.unknown())
        ))
    }
    fn items(&mut self, items: &[UnsavedItem], omitted: u64) -> Result<(), Self::Error> {
        self.part(format!("{} items, {omitted} omitted", items.len()))
    }
    fn running(&mut self, running: &[RunningOperations]) -> Result<(), Self::Error> {
        let running: Vec<_> = running.iter().map(|r| (r.kind(), r.count())).collect();
        self.part(format!("{running:?}"))
    }
    fn saving(&mut self, saving: SavingStopped) -> Result<(), Self::Error> {
        self.part(format!("{saving:?}"))
    }
    fn concerns(&mut self, c: &ShutdownConcerns) -> Result<(), Self::Error> {
        let missed = &c.missed_rejections;
        self.part(format!(
            "uncertain {}, behind {}, missing {} + {}, failed {}",
            c.uncertain,
            c.protection_behind,
            missed.missing(),
            missed.maybe_missing(),
            c.shutdown_failed
        ))
    }
    fn observed(
        &mut self,
        observed: Option<&UnsavedObserved>,
        _: std::time::Instant,
    ) -> Result<(), Self::Error> {
        let age = observed.and_then(UnsavedObserved::oldest_operation);
        let blockers = observed.map(|o| o.exit_blockers().collect::<Vec<_>>());
        self.part(format!("{age:?} {blockers:?}"))
    }
}

async fn read_state(
    session: &mut Session,
    peer: &mut Peer,
    seq: u64,
    result: &str,
) -> ChangeAnswer {
    read_state_as(session, peer, (INST, seq), result).await
}

async fn read_state_as(
    session: &mut Session,
    peer: &mut Peer,
    reply: (&str, u64),
    result: &str,
) -> ChangeAnswer {
    let cmd = Command::Shutdown(Empty {});
    let mut action = Action::new(&cmd);
    let both = (session, peer);
    match change_answered(both, (cmd, &mut action), reply, result).await {
        ChangeResult::Answered(answer) => answer,
        other => panic!("{other:?}"),
    }
}

/// The same with `snapshot`, for a reply that may be no answer.
async fn read_reply_to_snapshot(result: &str) -> super::Reply {
    let (mut session, mut peer) = session_with(counting).await;
    let request = session.request(snapshot()).unwrap();
    let (reply, _) = tokio::join!(request.send(TOTAL), answer(&mut peer, 13, result));
    reply.unwrap()
}

/// A minimal snapshot with the same state as this `shutdown` result.
fn as_snapshot(shutdown: &str) -> String {
    shutdown.replacen(r#""shutdown""#, r#""snapshotMinimal""#, 1)
}

async fn shown_warning(session: &mut Session, peer: &mut Peer, seq: u64) -> ShownWarning {
    let state = shutdown_result(Lifecycle::Draining, &unsaved(6));
    let reply = read_state(session, peer, seq, &state).await;
    let warning = reply.force_warning().unwrap();
    warning.show(&mut Screen::default()).unwrap()
}

/// A session with a warning that was shown and confirmed. The state had `seq` 13.
async fn confirmed() -> (Session, Peer, ForceConfirmation) {
    let (mut session, mut peer) = session_with(counting).await;
    let shown = shown_warning(&mut session, &mut peer, 13).await;
    (session, peer, shown.confirm())
}

#[tokio::test(start_paused = true)]
async fn a_warning_shows_everything_and_never_changes() {
    let (mut session, mut peer) = session_with(counting).await;
    let state = shutdown_result(Lifecycle::Draining, &unsaved(6));
    let reply = read_state(&mut session, &mut peer, 13, &state).await;
    let mut screen = Screen::default();
    let warning = reply.force_warning().unwrap();
    let shown = warning.show(&mut screen).unwrap();
    let parts = [
        "LocksMayBeLifted",
        "RevokedDevicesMayReturn",
        "RunningWritesUnknown",
        "NothingIsSaved",
        "(1, 1, 2) (1, 1, 0)",
        "2 items, 0 omitted",
        "[(Some(LockSave), Some(1))]",
        "NotReported",
        "uncertain false, behind false, missing 0 + 0, failed false",
        "Some(71s) Some([Some(OperationsRunning), Some(Unsaved)])",
    ];
    assert_eq!(screen.parts, parts);
    // Each value outside the revision is shown as it is.
    let mut concerned = unsaved(6);
    concerned.concerns = ShutdownConcerns {
        uncertain: true,
        protection_behind: true,
        missed_rejections: MissedRejections::new(2, 3),
        shutdown_failed: true,
    };
    let concerned = shutdown_result(Lifecycle::Draining, &concerned);
    let (mut other, mut other_peer) = session_with(counting).await;
    let other_reply = read_state(&mut other, &mut other_peer, 13, &concerned).await;
    let mut other_screen = Screen::default();
    let other_warning = other_reply.force_warning().unwrap();
    drop(other_warning.show(&mut other_screen).unwrap());
    let all_set = "uncertain true, behind true, missing 2 + 3, failed true";
    assert_eq!(other_screen.parts[parts.len() - 2], all_set);
    assert!(shown.shown_at() >= shown.read_at());
    assert_eq!(shown.instance_id(), instance());
    let mut again = Screen::default();
    shown.show_again(&mut again).unwrap();
    assert_eq!(again.parts, parts);

    // If any part can't be shown, there's nothing to confirm.
    for fail_at in 0..parts.len() {
        let mut screen = Screen {
            fail_at: Some(fail_at),
            ..Screen::default()
        };
        let warning = reply.force_warning().unwrap();
        assert_eq!(warning.show(&mut screen).err(), Some("can't be shown"));
    }

    // While it is on the screen: only a newer state that differs in what is covered, or in
    // whether it can be forced, replaces it. Times and exit blockers don't.
    let mut later = unsaved(6);
    later.oldest_operation = Some(ms(99_000));
    later.exit_blockers.clear();
    let mut other_item = unsaved(6);
    other_item.revocations[0].1 = UnsavedState::Unknown;
    let mut other_running = unsaved(6);
    other_running.running.clear();
    // Not covered by the daemon's revision, but shown: each one alone replaces it.
    let concern = |edit: fn(&mut ShutdownConcerns)| {
        let mut changed = unsaved(6);
        edit(&mut changed.concerns);
        changed
    };
    let mut store_closed = unsaved(6);
    store_closed.store_closed = true;
    for (seq, (lifecycle, state, kept)) in [
        (Lifecycle::Draining, unsaved(6), true),
        (Lifecycle::BlockedUnsaved, later, true),
        (Lifecycle::Draining, unsaved(7), false),
        // The daemon must change the revision for these. The client doesn't rely on it.
        (Lifecycle::Draining, other_item, false),
        (Lifecycle::Draining, other_running, false),
        (Lifecycle::Forced, unsaved(6), false),
        // The daemon doesn't change the revision for these.
        (Lifecycle::Draining, concern(|c| c.uncertain = true), false),
        (
            Lifecycle::Draining,
            concern(|c| c.protection_behind = true),
            false,
        ),
        (
            Lifecycle::Draining,
            concern(|c| c.missed_rejections = MissedRejections::new(1, 0)),
            false,
        ),
        (
            Lifecycle::Draining,
            concern(|c| c.missed_rejections = MissedRejections::new(0, 1)),
            false,
        ),
        (
            Lifecycle::Draining,
            concern(|c| c.shutdown_failed = true),
            false,
        ),
        // Still `closing`, but nothing can be forced any more.
        (Lifecycle::Closing, store_closed, false),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut session, mut peer) = session_with(counting).await;
        let shown = shown_warning(&mut session, &mut peer, 13).await;
        let state = shutdown_result(lifecycle, &state);
        drop(read_state(&mut session, &mut peer, 14, &state).await);
        // The session's own log has the new state. Nothing checks one reply alone.
        assert_eq!(shown.check(&session.states).is_ok(), kept, "{seq}: {state}");
    }
}

/// States that can't be forced give no warning, and neither does an answer that isn't a state.
#[tokio::test(start_paused = true)]
async fn only_a_complete_state_that_can_be_forced_gives_a_warning() {
    let state = |lifecycle, edit: &dyn Fn(&mut UnsavedInput<'static>)| {
        let mut unsaved = unsaved(6);
        edit(&mut unsaved);
        shutdown_result(lifecycle, &unsaved)
    };
    let draining = |edit: &dyn Fn(&mut UnsavedInput<'static>)| state(Lifecycle::Draining, edit);
    let good = draining(&|_| {});
    let nothing = |u: &mut UnsavedInput<'static>| {
        u.lock.save = None;
        u.revocations.clear();
    };
    let mut cases = vec![
        (good.clone(), None),
        (draining(&nothing), Some(NoWarning::NothingUnsaved)),
        (
            draining(&|u| u.revision = MAX_SAFE_INTEGER),
            Some(NoWarning::Inexact),
        ),
        (
            draining(&|u| u.running = vec![(OperationKind::Approval, usize::MAX)]),
            Some(NoWarning::Inexact),
        ),
        (
            good.replace(r#""locks":1"#, r#""locks":0"#),
            Some(NoWarning::NoDetails(NoDetails::Inconsistent)),
        ),
        (
            good.replace(r#""draining""#, r#""somethingNew""#),
            Some(NoWarning::WrongLifecycle),
        ),
        (
            good.replace(r#""persistence":"pending""#, r#""persistence":null"#),
            Some(NoWarning::UnclearLock(UnclearLock::NoPersistence)),
        ),
        (
            good.replace(r#""locked":true"#, r#""locked":false"#),
            Some(NoWarning::UnclearLock(UnclearLock::Contradiction)),
        ),
        // The store has closed: the daemon's force would only say that the shutdown is over.
        (
            state(Lifecycle::Closing, &|u| u.store_closed = true),
            Some(NoWarning::WrongLifecycle),
        ),
        (
            draining(&|u| u.store_closed = true),
            Some(NoWarning::WrongLifecycle),
        ),
    ];
    // Neither `savingStopped` nor any value outside the revision allows a forced shutdown by
    // itself, or prevents one.
    let concerns: [fn(&mut UnsavedInput<'static>); 6] = [
        |u| u.saving_stopped = true,
        |u| u.concerns.uncertain = true,
        |u| u.concerns.protection_behind = true,
        |u| u.concerns.missed_rejections = MissedRejections::new(1, 0),
        |u| u.concerns.missed_rejections = MissedRejections::new(0, 1),
        |u| u.concerns.shutdown_failed = true,
    ];
    for edit in concerns {
        cases.push((draining(&edit), None));
        let alone = |u: &mut UnsavedInput<'static>| {
            nothing(u);
            edit(u);
        };
        cases.push((draining(&alone), Some(NoWarning::NothingUnsaved)));
    }
    // Not an answer, or the answer to another command.
    for result in [
        error("internal"),
        error("unsavedChanged"),
        // The state is fine, but it answers `shutdown`.
        good.clone(),
    ] {
        let reply = read_reply_to_snapshot(&result).await;
        assert_eq!(reply.force_warning().err(), Some(NoWarning::NoState));
    }
    for &lifecycle in Lifecycle::ALL {
        let expected = match lifecycle {
            Lifecycle::Draining | Lifecycle::BlockedUnsaved | Lifecycle::Closing => None,
            _ => Some(NoWarning::WrongLifecycle),
        };
        // The server sends a closed lifecycle only with a closed store.
        let closed = expected.is_some() && !matches!(lifecycle, Lifecycle::Closing);
        cases.push((state(lifecycle, &|u| u.store_closed = closed), expected));
    }
    for (result, expected) in cases {
        let (mut session, mut peer) = session_with(counting).await;
        let reply = read_state(&mut session, &mut peer, 13, &result).await;
        assert_eq!(reply.force_warning().err(), expected, "{result}");
        // The same state in a snapshot gives the same.
        let reply = read_reply_to_snapshot(&as_snapshot(&result)).await;
        assert_eq!(reply.force_warning().err(), expected, "{result}");
    }
}

/// Sends a confirmed force and answers it with `result`.
async fn force_answered(result: &str, action: &mut Action) -> (ForceResult, Request) {
    let (mut session, mut peer, confirmation) = confirmed().await;
    let (sent, request) = tokio::join!(
        session.force_shutdown(confirmation, &session.states.clone(), action, TOTAL),
        answer(&mut peer, 14, result)
    );
    drop(session);
    assert_eq!(peer.read().await, None, "exactly one request");
    (sent, request)
}

/// Only a commit of exactly what was confirmed is a commit.
#[tokio::test(start_paused = true)]
async fn only_the_confirmed_commit_is_committed() {
    let unclear = |problem| ForceResult::Unconfirmed(LastAttempt::Unclear(problem));
    let mut action = Action::force_shutdown();
    let (result, request) = force_answered(FORCED, &mut action).await;
    let ForceResult::Committed(forced) = result else {
        panic!("{result:?}");
    };
    assert_eq!(forced.abandoned().total(), 2);
    assert_eq!(forced.running_operations().len(), 1);
    assert_eq!(action.state(), ActionState::Answered);
    let text = encode_request(&request).unwrap();
    let cmd = r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#;
    let exact = request_doc(&request.id.to_string(), cmd);
    assert_eq!(text.as_bytes(), exact.as_bytes());

    // Unsafe successes: each value is wrong once.
    for (from, to) in [
        (r#""unsavedRevision":6"#, r#""unsavedRevision":7"#),
        (r#""locks":1"#, r#""locks":0"#),
        (r#""revocations":1"#, r#""revocations":2"#),
        (r#""count":2"#, r#""count":3"#),
        (r#""pending":1"#, r#""pending":0"#),
        (r#""notSaved":1"#, r#""notSaved":0"#),
        (r#""unknown":0"#, r#""unknown":1"#),
        (r#""kind":"lockSave""#, r#""kind":"approval""#),
        (r#""count":1}"#, r#""count":2}"#),
        (r#""count":1}"#, r#""count":null}"#),
        (r#"[{"kind":"lockSave","count":1}]"#, "[]"),
        // What the owner confirmed, although the revision doesn't cover it.
        (r#""uncertain":false"#, r#""uncertain":true"#),
        (r#""protectionBehind":false"#, r#""protectionBehind":true"#),
        (r#""missing":0"#, r#""missing":1"#),
        (r#""maybeMissing":0"#, r#""maybeMissing":1"#),
        (r#""shutdownFailed":false"#, r#""shutdownFailed":true"#),
    ] {
        assert!(FORCED.contains(from), "{from}");
        let mut action = Action::force_shutdown();
        let (result, _) = force_answered(&FORCED.replace(from, to), &mut action).await;
        assert_eq!(result, unclear(AttemptProblem::WrongAnswer), "{to}");
        assert_eq!(action.state(), ActionState::Unconfirmed);
    }
    let shutdown = shutdown_result(Lifecycle::Forced, &unsaved(6));
    let mut action = Action::force_shutdown();
    let (result, _) = force_answered(&shutdown, &mut action).await;
    assert_eq!(result, unclear(AttemptProblem::WrongAnswer));
}

/// Every code. Only the three that the daemon checks together with the commit are refusals, and
/// not even those once an earlier transmission is unknown.
#[tokio::test(start_paused = true)]
async fn a_refused_force_only_says_so_if_nothing_earlier_is_unknown() {
    for &code in ErrorCode::ALL {
        if code == ErrorCode::InvalidRequest {
            continue; // It has no ID, so it closes the session.
        }
        let result = error(code.as_str());
        let refusal = Refusal::Error(code);
        let not_run = matches!(
            code,
            ErrorCode::NotShuttingDown | ErrorCode::UnsavedChanged | ErrorCode::NothingUnsaved
        );
        let mut fresh = Action::force_shutdown();
        let (sent, _) = force_answered(&result, &mut fresh).await;
        match sent {
            ForceResult::Refused(n) if not_run => {
                assert_eq!(n.refusal(), refusal);
                assert_eq!(fresh.state(), ActionState::NotRun);
            }
            other => {
                assert!(!not_run, "{code:?}");
                // From the design: only these fit the command.
                let problem = match code {
                    ErrorCode::InstanceChanged => AttemptProblem::SameInstanceChanged,
                    ErrorCode::IdConflict
                    | ErrorCode::ShutdownFinished
                    | ErrorCode::ReplyUnavailable
                    | ErrorCode::Internal => AttemptProblem::Refusal(refusal),
                    _ => AttemptProblem::NotAllowed(refusal),
                };
                let unclear = LastAttempt::Unclear(problem);
                assert_eq!(other, ForceResult::Unconfirmed(unclear), "{code:?}");
                assert_eq!(fresh.state(), ActionState::Unconfirmed, "{code:?}");
            }
        }

        // After a lost one, nothing is a refusal any more.
        let mut action = Action::force_shutdown();
        let (mut session, mut peer, confirmation) = confirmed().await;
        let (lost, _) = tokio::join!(
            session.force_shutdown(confirmation, &session.states.clone(), &mut action, TOTAL),
            read_request(&mut peer)
        );
        let timed_out = LastAttempt::NoReply(Unconfirmed::TimedOut);
        assert_eq!(lost, ForceResult::Unconfirmed(timed_out));
        let (sent, _) = force_answered(&result, &mut action).await;
        assert!(matches!(sent, ForceResult::Unconfirmed(_)), "{code:?}");
        if not_run {
            let refused = LastAttempt::Refused(refusal);
            assert_eq!(sent, ForceResult::Unconfirmed(refused));
        }
        assert_eq!(action.state(), ActionState::Unconfirmed, "{code:?}");
    }
}

/// Dropped futures, a timeout, a broken connection and a wrong instance. The daemon gets at most
/// one request, and the result is never "committed" or "refused".
#[tokio::test(start_paused = true)]
async fn a_force_without_its_reply_is_unconfirmed_and_never_sent_again() {
    // Dropped before its first poll: nothing is sent, and the confirmation is gone (a
    // compile-fail example shows that it can't be used again).
    let (mut session, mut peer, confirmation) = confirmed().await;
    let mut action = Action::force_shutdown();
    drop(session.force_shutdown(confirmation, &session.states.clone(), &mut action, TOTAL));
    assert_eq!(action.state(), ActionState::NotSent);
    assert!(session.is_open());
    drop(session);
    assert_eq!(peer.read().await, None, "nothing was sent");

    // Dropped after that: there's no result, but the action knows.
    let (mut session, mut peer, confirmation) = confirmed().await;
    let cancelled = timeout(
        ms(50),
        session.force_shutdown(confirmation, &session.states.clone(), &mut action, TOTAL),
    );
    let (cancelled, _) = tokio::join!(cancelled, read_request(&mut peer));
    assert!(cancelled.is_err());
    assert_eq!(action.state(), ActionState::Unconfirmed);
    assert!(!session.is_open());
    assert_eq!(peer.read().await, None, "exactly one request");

    // The connection breaks. A reply from another run, also if it says that it's committed.
    for (reply, expected) in [
        (None, Unconfirmed::NoReply),
        (Some(FORCED.to_owned()), Unconfirmed::OtherInstance),
        (Some(error("unsavedChanged")), Unconfirmed::OtherInstance),
    ] {
        let mut action = Action::force_shutdown();
        let (mut session, mut peer, confirmation) = confirmed().await;
        let daemon = async {
            let id = read_request(&mut peer).await;
            if let Some(result) = &reply {
                peer.send(&result_to(id, OTHER_ID, 14, result)).await;
                assert_eq!(peer.read().await, None, "exactly one request");
            }
            drop(peer);
        };
        let force =
            session.force_shutdown(confirmation, &session.states.clone(), &mut action, TOTAL);
        let (result, ()) = tokio::join!(force, daemon);
        let no_reply = LastAttempt::NoReply(expected);
        assert_eq!(result, ForceResult::Unconfirmed(no_reply));
        assert_eq!(action.state(), ActionState::Unconfirmed);
        assert!(!session.is_open());
    }
}

/// Nothing is sent if this session knows that the state has changed, if it is with another run,
/// if it is too late, or if there are no random bytes. All of them use up the confirmation.
#[tokio::test(start_paused = true)]
async fn a_confirmation_of_an_old_state_is_not_sent() {
    for (what, reason) in [
        ("newer state", NotSentReason::WarningChanged),
        ("other run", NotSentReason::WarningChanged),
        ("too late", NotSentReason::DeadlinePassed),
        ("no random", NotSentReason::Random(0xc000_0001)),
        ("closed", NotSentReason::SessionClosed),
        ("other action", NotSentReason::OtherAction),
    ] {
        for earlier_unknown in [false, true] {
            let (mut session, mut peer, confirmation) = confirmed().await;
            let mut total = TOTAL;
            let mut action = Action::force_shutdown();
            match what {
                "newer state" => {
                    let state = shutdown_result(Lifecycle::Draining, &unsaved(7));
                    let reply = read_state(&mut session, &mut peer, 14, &state).await;
                    drop(reply);
                }
                "other run" => session.hello.instance_id = InstanceId::parse(OTHER_ID).unwrap(),
                "too late" => total = Duration::ZERO,
                "no random" => session.random = no_random,
                "closed" => session.conn.close(),
                // It's checked before anything else that is wrong.
                _ => {
                    session.conn.close();
                    action = Action::new(&revoke());
                }
            }
            if earlier_unknown {
                action.mark_unconfirmed();
            }
            let sent =
                session.force_shutdown(confirmation, &session.states.clone(), &mut action, total);
            match sent.await {
                ForceResult::NotSent(e) if !earlier_unknown => {
                    assert_eq!(e.reason(), reason, "{what}");
                    assert_ne!(reason, NotSentReason::OtherAction);
                    assert_eq!(action.state(), ActionState::NotSent);
                }
                // With the wrong action, it's never "not sent".
                ForceResult::Unconfirmed(LastAttempt::NotSent(why)) => {
                    assert_eq!(why, reason, "{what}");
                    assert!(earlier_unknown || what == "other action", "{what}");
                }
                other => panic!("{what}: {other:?}"),
            }
            drop(session);
            assert_eq!(peer.read().await, None, "{what}: nothing was sent");
        }
    }

    // The control: the same state again, with other times, doesn't stop it.
    let (mut session, mut peer, confirmation) = confirmed().await;
    let mut same = unsaved(6);
    same.oldest_operation = None;
    let state = shutdown_result(Lifecycle::Closing, &same);
    drop(read_state(&mut session, &mut peer, 14, &state).await);
    let mut action = Action::force_shutdown();
    let (result, _) = tokio::join!(
        session.force_shutdown(confirmation, &session.states.clone(), &mut action, TOTAL),
        answer(&mut peer, 15, FORCED)
    );
    assert!(matches!(result, ForceResult::Committed(_)), "{result:?}");
}

/// F9: nothing that comes later hides a known commit, or turns an unknown one into "not sent" or
/// "refused". That includes another revision, and a session with another daemon run.
#[tokio::test(start_paused = true)]
async fn a_later_attempt_never_hides_an_earlier_force() {
    for first in ["committed", "unknown", "refused"] {
        for later in [
            "not sent",
            "replaced",
            "refused",
            "other revision",
            "lost",
            "finished",
            "other run",
        ] {
            let mut action = Action::force_shutdown();
            let result = match first {
                "committed" => force_answered(FORCED, &mut action).await.0,
                "unknown" => force_answered("{}", &mut action).await.0,
                _ => {
                    force_answered(&error("unsavedChanged"), &mut action)
                        .await
                        .0
                }
            };
            match first {
                "committed" => assert!(matches!(result, ForceResult::Committed(_))),
                "unknown" => assert!(matches!(result, ForceResult::Unconfirmed(_))),
                _ => assert!(matches!(result, ForceResult::Refused(_))),
            }

            let revision = if later == "other revision" { 9 } else { 6 };
            let inst = if later == "other run" { OTHER_ID } else { INST };
            let (mut session, mut peer) = session_on(4096, inst, counting).await;
            let state = shutdown_result(Lifecycle::Draining, &unsaved(revision));
            let answer = read_state_as(&mut session, &mut peer, (inst, 13), &state).await;
            let warning = answer.force_warning().unwrap();
            let confirmation = warning.show(&mut Screen::default()).unwrap().confirm();
            if later == "replaced" {
                let newer = shutdown_result(Lifecycle::Draining, &unsaved(7));
                let newer = read_state_as(&mut session, &mut peer, (inst, 14), &newer).await;
                drop(newer);
            }
            let reply = match later {
                "refused" | "other run" => Some(error("notShuttingDown")),
                "other revision" => Some(error("unsavedChanged")),
                "finished" => Some(error("shutdownFinished")),
                _ => None,
            };
            let sends = reply.is_some() || later == "lost";
            let total = if later == "not sent" {
                Duration::ZERO
            } else {
                TOTAL
            };
            let daemon = async {
                match &reply {
                    Some(reply) => drop(answer_as(&mut peer, inst, 15, reply).await),
                    None if sends => drop(peer.read().await.expect("a request")),
                    None => {}
                }
            };
            let force =
                session.force_shutdown(confirmation, &session.states.clone(), &mut action, total);
            let (result, ()) = tokio::join!(force, daemon);
            let what = format!("{first}, then {later}: {result:?}");
            let did_nothing = !matches!(later, "lost" | "finished");
            match (first, result) {
                ("committed", ForceResult::CommittedEarlier { forced, .. }) => {
                    assert_eq!(forced.unsaved_revision().get(), 6, "{what}");
                }
                ("unknown", ForceResult::Unconfirmed(_)) => {}
                ("refused", ForceResult::Unconfirmed(_)) => assert!(!did_nothing, "{what}"),
                ("refused", ForceResult::NotSent(_)) => {
                    assert!(did_nothing && !sends, "{what}");
                }
                ("refused", ForceResult::Refused(_)) => assert!(did_nothing && sends, "{what}"),
                _ => panic!("{what}"),
            }
        }
    }
}

/// A newer state from **any** session with the same log replaces the warning, also if it was
/// only newer in between, or arrives late. Nothing is sent then. Reading the same state again
/// doesn't replace it, however long the owner takes.
#[tokio::test(start_paused = true)]
async fn a_state_from_any_session_replaces_a_warning() {
    let state = |revision| shutdown_result(Lifecycle::Draining, &unsaved(revision));
    let mut times = unsaved(6);
    times.oldest_operation = Some(ms(99_000));
    times.exit_blockers.clear();
    let mut saving = unsaved(6);
    saving.saving_stopped = true;
    let mut relocked = unsaved(6);
    relocked.lock.epoch += 1;
    // A contradiction: the lock's save state is unclear.
    let unclear = state(6).replace(
        r#""lockNumber":"1","persistence":"pending""#,
        r#""lockNumber":"1","persistence":"saved""#,
    );
    assert_ne!(unclear, state(6));
    // What the second session receives, in this order, and whether the warning stays. It was
    // read with `seq` 13.
    let closing = |unsaved: &UnsavedInput<'_>| shutdown_result(Lifecycle::Closing, unsaved);
    // The daemon's revision doesn't cover these, so they come with the same revision.
    let concern = |edit: fn(&mut ShutdownConcerns)| {
        let mut changed = unsaved(6);
        edit(&mut changed.concerns);
        vec![(14, closing(&changed))]
    };
    type States = Vec<(u64, String)>;
    let cases: Vec<(&str, States, bool)> = vec![
        ("nothing", vec![], true),
        ("same", vec![(14, state(6)), (20, state(6))], true),
        ("times and blockers", vec![(14, closing(&times))], true),
        ("older", vec![(12, state(5))], true),
        ("newer", vec![(14, state(7))], false),
        (
            "newer in between",
            vec![(14, state(7)), (15, state(6))],
            false,
        ),
        ("saving stopped", vec![(14, closing(&saving))], false),
        ("uncertain", concern(|c| c.uncertain = true), false),
        (
            "protection behind",
            concern(|c| c.protection_behind = true),
            false,
        ),
        (
            "missing",
            concern(|c| c.missed_rejections = MissedRejections::new(1, 0)),
            false,
        ),
        (
            "maybe missing",
            concern(|c| c.missed_rejections = MissedRejections::new(0, 1)),
            false,
        ),
        (
            "shutdown failed",
            concern(|c| c.shutdown_failed = true),
            false,
        ),
        ("another lock", vec![(14, closing(&relocked))], false),
        ("unclear lock", vec![(14, unclear)], false),
        (
            "over",
            vec![(14, shutdown_result(Lifecycle::Forced, &unsaved(6)))],
            false,
        ),
    ];
    // Every session is opened with the client's log, so none of them can miss a state
    // (appendix A27).
    let hello = |inst: &str, seq: u64| hello_ok(1, seq).replace(INST, inst);
    for (what, states, stays) in cases {
        let log = StateLog::new();
        let (mut first, mut first_peer) = open_in(&log, 4096, counting, hello(INST, 12)).await;
        let (mut second, mut second_peer) = open_in(&log, 4096, counting, hello(INST, 1)).await;
        let shown = shown_warning(&mut first, &mut first_peer, 13).await;
        sleep(Duration::from_secs(3600)).await;
        for (seq, state) in &states {
            let answer = read_state(&mut second, &mut second_peer, *seq, state).await;
            drop(answer);
        }
        // A newer state that differs, from any session, always replaces the warning.
        let applies = stays;
        let checked = shown.check(&log);
        assert_eq!(checked.is_ok(), applies, "{what}");

        // Sending checks by itself, also if the caller didn't check.
        let shown = shown_warning(&mut first, &mut first_peer, 13 + 100).await;
        for (seq, state) in &states {
            let seq = seq + 100;
            if what != "older" {
                let answer = read_state(&mut second, &mut second_peer, seq, state).await;
                drop(answer);
            }
        }
        let mut action = Action::force_shutdown();
        let force = first.force_shutdown(shown.confirm(), &log, &mut action, TOTAL);
        if applies {
            let (sent, _) = tokio::join!(force, answer(&mut first_peer, 200, FORCED));
            assert!(
                matches!(sent, ForceResult::Committed(_)),
                "{what}: {sent:?}"
            );
        } else {
            match force.await {
                ForceResult::NotSent(e) => {
                    assert_eq!(e.reason(), NotSentReason::WarningChanged, "{what}");
                }
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    // A newer state arrives first, and then, late, one from in between that differs.
    let log = StateLog::new();
    let (mut first, mut first_peer) = open_in(&log, 4096, counting, hello(INST, 12)).await;
    let (mut second, mut second_peer) = open_in(&log, 4096, counting, hello(INST, 1)).await;
    let (mut third, mut third_peer) = open_in(&log, 4096, counting, hello(INST, 1)).await;
    let shown = shown_warning(&mut first, &mut first_peer, 13).await;
    drop(read_state(&mut second, &mut second_peer, 20, &state(6)).await);
    let shown = shown.check(&log).unwrap();
    drop(read_state(&mut third, &mut third_peer, 15, &state(7)).await);
    assert_eq!(shown.check(&log).err(), Some(WarningChanged));

    // A state from another run, also if the first run answers again after that.
    for then_first in [false, true] {
        let log = StateLog::new();
        let (mut first, mut first_peer) = open_in(&log, 4096, counting, hello(INST, 12)).await;
        let shown = shown_warning(&mut first, &mut first_peer, 13).await;
        let (mut other, mut other_peer) = open_in(&log, 4096, counting, hello(OTHER_ID, 12)).await;
        let other_state = state(6);
        let seq = (OTHER_ID, 13);
        drop(read_state_as(&mut other, &mut other_peer, seq, &other_state).await);
        if then_first {
            drop(read_state(&mut first, &mut first_peer, 14, &state(6)).await);
        }
        assert_eq!(
            shown.check(&log).err(),
            Some(WarningChanged),
            "{then_first}"
        );
    }

    // A session can't force with another log than the one it was opened with: that would hide
    // the states that the other sessions record. Nothing is sent, and nothing is said about
    // the action.
    let log = StateLog::new();
    let (mut first, mut first_peer) = open_in(&log, 4096, counting, hello(INST, 12)).await;
    let shown = shown_warning(&mut first, &mut first_peer, 13).await;
    let mut action = Action::force_shutdown();
    let other_log = StateLog::new();
    let sent = first.force_shutdown(shown.confirm(), &other_log, &mut action, TOTAL);
    let wrong = LastAttempt::NotSent(NotSentReason::OtherStateLog);
    assert_eq!(sent.await, ForceResult::Unconfirmed(wrong));
    assert_eq!(action.state(), ActionState::NotSent);
    drop(first);
    assert_eq!(first_peer.read().await, None, "nothing was sent");
}

// ---------------------------------------------------------------------------
// Forced shutdown, on both sides
// ---------------------------------------------------------------------------

fn seq(n: u64) -> SafeU64 {
    SafeU64::new(n).unwrap()
}

/// The phase and the record are one value, as `ForcePermit` requires.
#[derive(Debug)]
enum ModelPhase {
    Running,
    /// Also while closing the store. Like the daemon's phase, it can own something whose drop
    /// does more than free memory: here, a probe.
    Draining(#[allow(dead_code)] Option<PhaseProbe>), // only kept for its drop
    /// Still shown as `closing` while a late save ends, but nothing may be forced.
    StoreClosed,
    Forced(ForceRecord),
}

/// Records whether the model's mutex was held when the old phase was dropped (1: no, 2: yes),
/// and panics if it was, like an old phase whose drop locks or waits could deadlock.
#[derive(Debug)]
struct PhaseProbe {
    mutex: std::sync::Weak<Mutex<ModelState>>,
    held: std::sync::Arc<std::sync::atomic::AtomicU8>,
}

impl Drop for PhaseProbe {
    fn drop(&mut self) {
        use std::sync::TryLockError;
        let Some(mutex) = self.mutex.upgrade() else {
            return; // The model itself is being dropped.
        };
        let held = matches!(mutex.try_lock(), Err(TryLockError::WouldBlock));
        let order = std::sync::atomic::Ordering::SeqCst;
        self.held.store(if held { 2 } else { 1 }, order);
        assert!(!held, "the old phase was dropped with the mutex held");
    }
}

/// What the daemon's `Saves::inner` would hold, in the same kinds of collections: revocations
/// by device ID, and one entry for each running operation.
struct ModelState {
    phase: ModelPhase,
    revision: u64,
    saving_stopped: bool,
    concerns: ShutdownConcerns,
    lock: LockInput,
    revocations: BTreeMap<String, UnsavedState>,
    permits: Vec<OperationKind>,
    commits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum PanicAt {
    Check,
    BeforeCommit,
    AfterCommit,
}

/// A small daemon. It compares its **own** state, and knows nothing of what the server prepared.
struct Model {
    inner: std::sync::Arc<Mutex<ModelState>>,
    panic_at: Option<PanicAt>,
}

struct ModelPermit<'g> {
    state: MutexGuard<'g, ModelState>,
    panic_at: Option<PanicAt>,
}

impl ForceGate for Model {
    type Permit<'g> = ModelPermit<'g>;

    fn check<'g>(&'g self, expected: &ForceExpectation) -> Result<ModelPermit<'g>, ForceRefusal> {
        let Ok(state) = self.inner.lock() else {
            return Err(ForceRefusal::StateUnclear);
        };
        assert_ne!(self.panic_at, Some(PanicAt::Check), "an expected panic");
        let revocations = state.revocations.iter();
        expected.check(ForceNow {
            phase: state.force_phase(),
            revision: state.revision,
            saving_stopped: state.saving_stopped,
            concerns: state.concerns,
            lock: state.lock,
            revocations: revocations.map(|(id, state)| (id.as_str(), *state)),
            running: state.permits.iter().map(|kind| (*kind, 1)),
        })?;
        Ok(ModelPermit {
            state,
            panic_at: self.panic_at,
        })
    }
}

impl ForcePermit for ModelPermit<'_> {
    /// As `ForcePermit` requires: one `mem::replace`, then the mutex is released, and only then
    /// is the old phase dropped.
    fn commit(self, record: ForceRecord) {
        let ModelPermit {
            mut state,
            panic_at,
        } = self;
        assert_ne!(panic_at, Some(PanicAt::BeforeCommit), "an expected panic");
        let old = std::mem::replace(&mut state.phase, ModelPhase::Forced(record));
        state.commits += 1;
        // Under the mutex, so it poisons it.
        assert_ne!(panic_at, Some(PanicAt::AfterCommit), "an expected panic");
        drop(state);
        drop(old);
    }
}

impl ModelState {
    fn force_phase(&self) -> ForcePhase {
        match self.phase {
            ModelPhase::Running => ForcePhase::Running,
            ModelPhase::Draining(_) => ForcePhase::ShuttingDown,
            ModelPhase::StoreClosed | ModelPhase::Forced(_) => ForcePhase::Over,
        }
    }
}

/// What the server reads in one critical section before it prepares a reply.
#[derive(Clone)]
struct ModelRead {
    phase: ForcePhase,
    revision: u64,
    saving_stopped: bool,
    concerns: ShutdownConcerns,
    lock: LockInput,
    revocations: Vec<(String, UnsavedState)>,
    running: Vec<(OperationKind, usize)>,
}

impl ModelRead {
    /// With the `seq` that the daemon would have assigned when it read this.
    fn state(&self, seq: SafeU64) -> ForceState<'_> {
        let revocations = self.revocations.iter();
        ForceState {
            seq,
            phase: self.phase,
            unsaved: UnsavedInput {
                revision: self.revision,
                lock: self.lock,
                revocations: revocations.map(|(id, s)| (id.as_str(), *s)).collect(),
                running: self.running.clone(),
                saving_stopped: self.saving_stopped,
                concerns: self.concerns,
                store_closed: false,
                oldest_operation: Some(ms(71_000)),
                oldest_read: None,
                exit_blockers: vec![ExitBlocker::OperationsRunning, ExitBlocker::Unsaved],
                store_closing_for: None,
            },
        }
    }
}

impl Model {
    /// The same state as `unsaved(6)`.
    fn new() -> Self {
        Model {
            inner: std::sync::Arc::new(Mutex::new(ModelState {
                phase: ModelPhase::Draining(None),
                revision: 6,
                saving_stopped: false,
                concerns: ShutdownConcerns::default(),
                lock: unsaved(6).lock,
                revocations: BTreeMap::from([(DEVICE.to_owned(), UnsavedState::NotSaved)]),
                permits: vec![OperationKind::LockSave],
                commits: 0,
            })),
            panic_at: None,
        }
    }

    fn panics(at: PanicAt) -> Self {
        Model {
            panic_at: Some(at),
            ..Self::new()
        }
    }

    /// A change that follows the daemon's rule: it also changes the revision.
    fn change(&self, edit: impl FnOnce(&mut ModelState)) {
        let mut state = self.inner.lock().unwrap();
        edit(&mut state);
        state.revision += 1;
    }

    fn read(&self) -> ModelRead {
        let state = self.inner.lock().unwrap();
        ModelRead {
            phase: state.force_phase(),
            revision: state.revision,
            saving_stopped: state.saving_stopped,
            concerns: state.concerns,
            lock: state.lock,
            // In another order than the daemon's.
            revocations: state
                .revocations
                .iter()
                .rev()
                .map(|(id, s)| (id.clone(), *s))
                .collect(),
            running: state.permits.iter().map(|kind| (*kind, 1)).collect(),
        }
    }

    /// How a server looks for a commit: it takes the record out of the mutex at once, also after
    /// a panic. The assignment of the record is all or nothing, so if it's there, it's whole.
    fn committed(&self) -> (Option<ForceRecord>, u32) {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &state.phase {
            ModelPhase::Forced(record) => (Some(record.clone()), state.commits),
            _ => (None, state.commits),
        }
    }
}

/// A client session and a server session that talk to each other.
async fn both_sides() -> (Session, ServerSession) {
    let (client, server) = duplex(4096);
    let connected = async { Ok(conn(client)) };
    let hello = r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"cli","clientVersion":"0.1.0"}}"#;
    let server = async {
        let mut server = FramedIo::new(server);
        let by = ReadDeadline::Until(Instant::now() + LIMIT);
        let first = server.read(Direction::Request, by).await.unwrap().unwrap();
        assert_eq!(first.as_bytes(), hello.as_bytes());
        let peer = PeerInfo { session_id: None };
        let request = FirstRequest::new(server.boxed(), &first, peer);
        request.start_session(hello_reply(1)).await.unwrap()
    };
    let client = open_session(counting, connected, Instant::now() + TOTAL);
    let (client, server) = tokio::join!(client, server);
    (client.unwrap(), server)
}

/// The whole way, with the typed calls of both sides: state, warning, confirmation, commit and
/// reply. The second time, the daemon's state changes before the commit: nothing is committed,
/// and the client gets a refusal without a revision.
#[tokio::test(start_paused = true)]
async fn a_forced_shutdown_works_end_to_end_or_commits_nothing() {
    for changes in [false, true] {
        let (mut client, mut server) = both_sides().await;
        let model = Model::new();
        let mut action = Action::force_shutdown();
        let client_side = async {
            let shutdown = Command::Shutdown(Empty {});
            let mut stop = Action::new(&shutdown);
            let request = client.change(shutdown, &mut stop).unwrap();
            let ChangeResult::Answered(answer) = request.send(TOTAL).await else {
                panic!("no answer");
            };
            let warning = answer.force_warning().unwrap();
            let shown = warning.show(&mut Screen::default()).unwrap();
            let confirmation = shown.confirm();
            client
                .force_shutdown(confirmation, &client.states.clone(), &mut action, TOTAL)
                .await
        };
        let server_side = async {
            server.next_request().await.unwrap().unwrap();
            let read = model.read();
            let state = OkResult::shutdown(Lifecycle::Draining, &read.state(seq(13)).unsaved);
            server
                .reply(seq(13), CommandResult::Ok(state))
                .await
                .unwrap();

            let request = server.next_request().await.unwrap().unwrap();
            assert!(matches!(&request.cmd, Command::ShutdownForce(f)
                if f.unsaved_revision().get() == 6));
            let read = model.read();
            let prepared = server.prepare_force(&read.state(seq(14)));
            let prepared = prepared.unwrap().unwrap();
            if changes {
                model.change(|s| s.lock.epoch += 1);
            }
            // The result borrows the session until it is dropped, so the refusal is taken out
            // of it first.
            let refused = match prepared.commit(&model) {
                Ok(committed) => committed.send().await.map(|()| None).unwrap(),
                Err(refusal) => Some(refusal),
            };
            if let Some(refusal) = refused {
                assert_eq!(refusal, ForceRefusal::UnsavedChanged);
                let refusal = refusal.into_result();
                server.reply(seq(15), refusal).await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(client_side, server_side);
        let (record, commits) = model.committed();
        if changes {
            let ForceResult::Refused(not_run) = result else {
                panic!("{result:?}");
            };
            let changed = Refusal::Error(ErrorCode::UnsavedChanged);
            assert_eq!(not_run.refusal(), changed);
            assert!(record.is_none() && commits == 0, "nothing was committed");
            assert_eq!(action.state(), ActionState::NotRun);
        } else {
            assert!(matches!(result, ForceResult::Committed(_)), "{result:?}");
            assert!(record.is_some() && commits == 1);
            assert_eq!(action.state(), ActionState::Answered);
        }
    }
}

/// A server session whose last request is this one.
async fn server_with(request: &str) -> (ServerSession, FramedIo<DuplexStream>) {
    let (mut session, mut client) = server_session(4096).await;
    write_request(&mut client, request).await;
    session.next_request().await.unwrap().unwrap();
    (session, client)
}

fn force_doc(id: &str, revision: u64) -> String {
    let cmd = format!(
        r#"{{"shutdownForce":{{"unsavedRevision":{revision},"uncertain":false,"protectionBehind":false,"missedRejections":{{"missing":0,"maybeMissing":0}},"shutdownFailed":false}}}}"#
    );
    request_doc(id, &cmd)
}

/// The exact bytes that were prepared are sent. If **anything** in the model's own state differs
/// from what was prepared, it doesn't commit, and the prepared reply is never sent. Most of the
/// changes below deliberately don't change the revision (a bug in the daemon), so each value has
/// to be compared by itself. Each is the only difference.
#[tokio::test(start_paused = true)]
async fn a_prepared_reply_is_only_sent_after_a_commit_of_the_same_values() {
    let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
    let model = Model::new();
    let prepared = session.prepare_force(&model.read().state(seq(13)));
    let committed = prepared.unwrap().unwrap().commit(&model);
    let (sent, got) = tokio::join!(committed.unwrap().send(), read_reply(&mut client));
    sent.unwrap();
    assert_eq!(got.unwrap(), result_to(ID, INST, 13, FORCED));
    assert_eq!(model.committed().1, 1);

    use ForceRefusal::{NotShuttingDown, NothingUnsaved, ShutdownFinished, UnsavedChanged};
    type Edit = fn(&mut ModelState);
    fn set(state: &mut ModelState, id: &str, to: UnsavedState) {
        state.revocations.insert(id.to_owned(), to);
    }
    let changes: Vec<(&str, Edit, ForceRefusal)> = vec![
        ("revision up", |s| s.revision = 7, UnsavedChanged),
        ("revision down", |s| s.revision = 5, UnsavedChanged),
        (
            "revision exhausted",
            |s| s.revision = MAX_SAFE_INTEGER,
            UnsavedChanged,
        ),
        (
            "lock state",
            |s| s.lock.save = Some(SaveState::Unknown),
            UnsavedChanged,
        ),
        (
            "lock saved",
            |s| s.lock.save = Some(SaveState::Saved),
            UnsavedChanged,
        ),
        ("unlocked", |s| s.lock.save = None, UnsavedChanged),
        ("another lock", |s| s.lock.epoch += 1, UnsavedChanged),
        (
            "revocation state",
            |s| set(s, DEVICE, UnsavedState::Unknown),
            UnsavedChanged,
        ),
        (
            "one more device",
            |s| set(s, OTHER_ID, UnsavedState::NotSaved),
            UnsavedChanged,
        ),
        ("no revocation", |s| s.revocations.clear(), UnsavedChanged),
        (
            // The same totals, with another device.
            "swapped device",
            |s| {
                s.revocations.clear();
                set(s, OTHER_ID, UnsavedState::NotSaved);
            },
            UnsavedChanged,
        ),
        (
            "one more operation",
            |s| s.permits.push(OperationKind::LockSave),
            UnsavedChanged,
        ),
        (
            "another kind of operation",
            |s| s.permits = vec![OperationKind::Unlock],
            UnsavedChanged,
        ),
        ("no operation", |s| s.permits.clear(), UnsavedChanged),
        (
            "saving stopped",
            |s| s.saving_stopped = true,
            UnsavedChanged,
        ),
        // The daemon's revision doesn't cover these, so they always come without a new one.
        ("uncertain", |s| s.concerns.uncertain = true, UnsavedChanged),
        (
            "protection behind",
            |s| s.concerns.protection_behind = true,
            UnsavedChanged,
        ),
        (
            "an audit entry missing",
            |s| s.concerns.missed_rejections = MissedRejections::new(1, 0),
            UnsavedChanged,
        ),
        (
            "an audit entry maybe missing",
            |s| s.concerns.missed_rejections = MissedRejections::new(0, 1),
            UnsavedChanged,
        ),
        (
            "shutdown task failed",
            |s| s.concerns.shutdown_failed = true,
            UnsavedChanged,
        ),
        (
            "nothing unsaved",
            |s| {
                s.lock.save = Some(SaveState::SavedRollbackProtectionBehind);
                s.revocations.clear();
            },
            NothingUnsaved,
        ),
        (
            "running",
            |s| s.phase = ModelPhase::Running,
            NotShuttingDown,
        ),
        (
            "store closed",
            |s| s.phase = ModelPhase::StoreClosed,
            ShutdownFinished,
        ),
    ];
    for (what, edit, expected) in changes {
        let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
        let model = Model::new();
        let prepared = session.prepare_force(&model.read().state(seq(13)));
        let prepared = prepared.unwrap().unwrap();
        edit(&mut model.inner.lock().unwrap());
        assert_eq!(prepared.commit(&model).err(), Some(expected), "{what}");
        let (record, commits) = model.committed();
        assert!(record.is_none() && commits == 0, "{what}");
        // The only reply that the client gets is the refusal.
        let result = expected.into_result();
        session.reply(seq(14), result).await.unwrap();
        let got = read_reply(&mut client).await.unwrap();
        assert!(
            !got.contains("shutdownForced") && !got.contains("evision"),
            "{got}"
        );
        drop(session);
        assert_eq!(read_reply(&mut client).await, None);
    }

    // Two devices swap their states: the same totals and the same devices. And one of 60
    // devices that a state reply can't all list is replaced.
    let last = |n: u32| format!("ffffffff-0000-4000-8000-{n:012}");
    for swap_states in [true, false] {
        let (mut session, _client) = server_with(&force_doc(ID, 6)).await;
        let model = Model::new();
        {
            let mut state = model.inner.lock().unwrap();
            set(&mut state, OTHER_ID, UnsavedState::Pending);
            for n in 0..if swap_states { 0 } else { 58 } {
                set(&mut state, &last(n), UnsavedState::Pending);
            }
        }
        let prepared = session.prepare_force(&model.read().state(seq(13)));
        let prepared = prepared.unwrap().unwrap();
        {
            let mut state = model.inner.lock().unwrap();
            if swap_states {
                set(&mut state, DEVICE, UnsavedState::Pending);
                set(&mut state, OTHER_ID, UnsavedState::NotSaved);
            } else {
                state.revocations.remove(&last(57)).unwrap();
                set(&mut state, &last(99), UnsavedState::Pending);
            }
        }
        assert_eq!(prepared.commit(&model).err(), Some(UnsavedChanged));
        assert_eq!(model.committed().1, 0);
    }

    // `saving_stopped` by itself neither prevents it nor allows it.
    for (saving_stopped, unsaved) in [(true, true), (true, false)] {
        let (mut session, _client) = server_with(&force_doc(ID, 6)).await;
        let model = Model::new();
        {
            let mut state = model.inner.lock().unwrap();
            state.saving_stopped = saving_stopped;
            if !unsaved {
                state.lock.save = None;
                state.revocations.clear();
            }
        }
        match session.prepare_force(&model.read().state(seq(13))) {
            Some(Ok(prepared)) if unsaved => drop(prepared.commit(&model).unwrap()),
            Some(Err(NothingUnsaved)) if !unsaved => {}
            other => panic!("{unsaved}: {:?}", other.map(|r| r.map(drop))),
        }
        assert_eq!(model.committed().1, u32::from(unsaved));
    }
}

/// One device's revocation gets saved, and another one with the same state takes its place. No
/// total changes. The model follows the daemon's rule, so the revision does: an old confirmation
/// is refused, whether its reply was prepared before the swap or after it. The client sees
/// other items, too.
#[tokio::test(start_paused = true)]
async fn a_device_swap_with_the_same_totals_is_caught_by_the_revision() {
    let swap = |model: &Model| {
        model.change(|state| {
            let saved = state.revocations.remove(DEVICE).unwrap();
            state.revocations.insert(OTHER_ID.to_owned(), saved);
        });
    };
    let model = Model::new();
    let before = model.read();
    let (mut session, _client) = server_with(&force_doc(ID, 6)).await;
    let prepared = session.prepare_force(&before.state(seq(13)));
    let prepared = prepared.unwrap().unwrap();
    swap(&model);
    let after = model.read();
    assert_ne!(before.revision, after.revision);
    let changed = ForceRefusal::UnsavedChanged;
    assert_eq!(prepared.commit(&model).err(), Some(changed));
    let again = session.prepare_force(&after.state(seq(14))).unwrap();
    assert_eq!(again.err(), Some(changed));
    assert_eq!(model.committed().1, 0);

    // The check works on the revision alone: here the items look the same again.
    let (mut session, _client) = server_with(&force_doc(ID, 6)).await;
    let model = Model::new();
    let prepared = session.prepare_force(&model.read().state(seq(13)));
    let prepared = prepared.unwrap().unwrap();
    swap(&model);
    model.change(|state| {
        state.revocations = BTreeMap::from([(DEVICE.to_owned(), UnsavedState::NotSaved)]);
    });
    assert_eq!(prepared.commit(&model).err(), Some(changed));

    // The client's warning is replaced.
    let (mut session, mut peer) = session_with(counting).await;
    let shown = shown_warning(&mut session, &mut peer, 13).await;
    let state = shutdown_result(Lifecycle::Draining, &after.state(seq(14)).unsaved);
    drop(read_state(&mut session, &mut peer, 14, &state).await);
    assert!(shown.check(&session.states).is_err());
}

/// Three or four unsaved revocations, which the server reads in every order while the daemon
/// keeps them in its own, really commit a forced shutdown through the model's gate (appendices
/// A25 and A27). The sorted order and the reversed one are among them, and so is every other.
#[tokio::test(start_paused = true)]
async fn shuffled_revocations_still_commit_a_forced_shutdown() {
    const IDS: [&str; 4] = [
        DEVICE,
        OTHER_ID,
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
    ];
    use UnsavedState::{NotSaved, Pending, Unknown};
    let states = [NotSaved, Pending, Unknown, Pending];
    let mut commits = 0;
    for size in [3usize, 4] {
        for n in 0..size * size * size * size {
            let order: Vec<usize> = (0..size).map(|i| n / size.pow(i as u32) % size).collect();
            if n >= size.pow(size as u32) || !(0..size).all(|i| order.contains(&i)) {
                continue;
            }
            let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
            let model = Model::new();
            // The same revision: this is the state that the owner confirmed.
            model.inner.lock().unwrap().revocations =
                (0..size).map(|i| (IDS[i].to_owned(), states[i])).collect();
            let mut read = model.read();
            read.revocations = order
                .iter()
                .map(|&i| (IDS[i].to_owned(), states[i]))
                .collect();
            let prepared = session.prepare_force(&read.state(seq(13)));
            let prepared = prepared.unwrap().unwrap();
            let committed = prepared.commit(&model);
            let committed = committed.unwrap_or_else(|e| panic!("{order:?}: {e:?}"));
            let (sent, got) = tokio::join!(committed.send(), read_reply(&mut client));
            sent.unwrap();
            let got = got.unwrap();
            let revocations = format!(r#""revocations":{size},"count":{}"#, size + 1);
            assert!(got.contains(&revocations), "{order:?}: {got}");
            assert_eq!(model.committed().1, 1, "{order:?}");
            commits += 1;
        }
    }
    assert_eq!(commits, 6 + 24);
}

/// The server keeps an approval's code, and every entry, for at least as long as any call of
/// the typed client lasts. `proto` can't check that itself: it is also compiled without the
/// transport (appendix A27).
#[test]
fn the_replay_window_covers_the_longest_client_call() {
    assert!(
        REPLAY_WINDOW >= MAX_TOTAL,
        "REPLAY_WINDOW {REPLAY_WINDOW:?} < MAX_TOTAL {MAX_TOTAL:?}"
    );
    assert!(MAX_CODE_AGE >= REPLAY_WINDOW);
}

/// A panic in the gate, on each side of the commit. It is never an error from `commit`, and the
/// session can't send anything afterwards: no refusal and no success. Even if the daemon can
/// still use its mutex, it doesn't take the state for normal. Only a whole record counts.
#[tokio::test(start_paused = true)]
async fn a_panic_around_the_commit_never_looks_like_not_committed() {
    for at in [PanicAt::Check, PanicAt::BeforeCommit, PanicAt::AfterCommit] {
        let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
        let model = Model::panics(at);
        let read = model.read();
        let prepared = session.prepare_force(&read.state(seq(13)));
        let prepared = prepared.unwrap().unwrap();
        let commit = std::panic::AssertUnwindSafe(|| prepared.commit(&model).map(drop));
        let result = std::panic::catch_unwind(commit);
        assert!(result.is_err(), "{at:?}: {result:?}");

        // The session can't say "not committed" any more, or anything else.
        let refusal = ForceRefusal::UnsavedChanged.into_result();
        let replied = session.reply(seq(14), refusal).await;
        assert_eq!(replied, Err(ReplyError::NoRequest), "{at:?}");
        let again = session.prepare_force(&read.state(seq(14)));
        assert!(again.is_none(), "{at:?}");
        let closed = SessionReadError::Conn(ConnError::Closed);
        assert_eq!(session.next_request().await.unwrap_err(), closed);
        assert_eq!(read_reply(&mut client).await, None, "{at:?}");

        // The record is there exactly if the assignment happened.
        let (record, _) = model.committed();
        let committed = at == PanicAt::AfterCommit;
        assert_eq!(record.is_some(), committed, "{at:?}");

        // The mutex is poisoned. A new request is never committed, or refused as "not forced",
        // also by a gate that doesn't panic itself.
        let calm = Model {
            inner: model.inner.clone(),
            panic_at: None,
        };
        let (mut session, mut client) = server_with(&force_doc(OTHER_ID, 6)).await;
        match record {
            Some(record) => session.replay_forced(seq(20), &record).await.unwrap(),
            None => {
                let prepared = session.prepare_force(&read.state(seq(20)));
                let refusal = prepared.unwrap().unwrap().commit(&calm).err();
                assert_eq!(refusal, Some(ForceRefusal::StateUnclear), "{at:?}");
                let result = refusal.unwrap().into_result();
                session.reply(seq(20), result).await.unwrap();
            }
        }
        let got = read_reply(&mut client).await.unwrap();
        let expected = match committed {
            true => FORCED.to_owned(),
            false => error("internal"),
        };
        assert_eq!(got, result_to(OTHER_ID, INST, 20, &expected), "{at:?}");

        // With the record read through the poison, a new force is still never committed: not
        // for another revision, and not for the same one, which the record answers.
        for revision in [6, 7] {
            let id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
            let (mut session, _client) = server_with(&force_doc(id, revision)).await;
            let mut read = read.clone();
            read.revision = revision;
            let prepared = session.prepare_force(&read.state(seq(21)));
            let refusal = prepared.unwrap().unwrap().commit(&calm).err();
            assert_eq!(
                refusal,
                Some(ForceRefusal::StateUnclear),
                "{at:?} {revision}"
            );
            let (again, commits) = model.committed();
            assert_eq!(commits, u32::from(committed), "{at:?} {revision}");
            // Only the whole record that was there before.
            assert_eq!(again.is_some(), committed);
        }
    }
}

/// What can't be prepared: other requests, another instance, and a count that can't be sent.
#[tokio::test(start_paused = true)]
async fn only_a_matching_force_request_can_be_prepared() {
    let (mut idle, _client) = server_session(4096).await;
    assert!(idle.prepare_force(&force_state(6)).is_none());
    let (mut session, _client) = server_with(&request_doc(ID, r#"{"shutdown":{}}"#)).await;
    assert!(session.prepare_force(&force_state(6)).is_none());

    let mut uncountable = force_state(6);
    uncountable.unsaved.running = vec![(OperationKind::Approval, usize::MAX)];
    let exhausted = MAX_SAFE_INTEGER;
    for (request, state, expected) in [
        (
            force_doc(ID, 6).replace(INST, OTHER_ID),
            force_state(6),
            ForceRefusal::InstanceChanged,
        ),
        (force_doc(ID, 6), uncountable, ForceRefusal::CannotReply),
        (
            force_doc(ID, exhausted),
            force_state(exhausted),
            ForceRefusal::UnsavedChanged,
        ),
        (
            force_doc(ID, exhausted),
            force_state(u64::MAX),
            ForceRefusal::UnsavedChanged,
        ),
    ] {
        let (mut session, _client) = server_with(&request).await;
        let prepared = session.prepare_force(&state).unwrap();
        assert_eq!(prepared.err(), Some(expected), "{request}");
        // Each refusal can be sent.
        let sent = session.reply(seq(14), expected.into_result()).await;
        assert_eq!(sent, Ok(()), "{expected:?}");
    }
}

/// A committed result is only ever sent by `send` and `replay_forced`. Repeats get it with their
/// own ID and a new `seq`. Other requests don't, and nothing else is sent for them.
#[tokio::test(start_paused = true)]
async fn a_commit_is_replayed_only_for_the_same_revision() {
    let (mut session, _client) = server_with(&force_doc(ID, 6)).await;
    let model = Model::new();
    let prepared = session.prepare_force(&model.read().state(seq(13)));
    drop(prepared.unwrap().unwrap().commit(&model).unwrap());
    let record = model.committed().0.unwrap();

    let shutdown = r#"{"shutdown":{}}"#;
    for (request, expected, refusal) in [
        (force_doc(ID, 6), ForceRepeat::Committed, None),
        (force_doc(OTHER_ID, 6), ForceRepeat::Committed, None),
        (
            force_doc(ID, 7),
            ForceRepeat::Conflict,
            Some(ErrorCode::IdConflict),
        ),
        (
            request_doc(ID, shutdown),
            ForceRepeat::Conflict,
            Some(ErrorCode::IdConflict),
        ),
        (
            force_doc(OTHER_ID, 7),
            ForceRepeat::Finished,
            Some(ErrorCode::ShutdownFinished),
        ),
        (
            request_doc(OTHER_ID, shutdown),
            ForceRepeat::Unrelated,
            Some(ErrorCode::Internal),
        ),
        (
            force_doc(ID, 6).replace(INST, OTHER_ID),
            ForceRepeat::OtherInstance,
            Some(ErrorCode::InstanceChanged),
        ),
    ] {
        let decoded = decode_request(request.as_bytes()).unwrap();
        assert_eq!(record.compare(&decoded), expected, "{request}");
        let (mut session, mut client) = server_with(&request).await;
        let replayed = session.replay_forced(seq(20), &record).await;
        match refusal {
            None => {
                replayed.unwrap();
                let got = read_reply(&mut client).await.unwrap();
                assert_eq!(got, result_to(decoded.id, INST, 20, FORCED));
                let again = session.replay_forced(seq(21), &record).await;
                assert_eq!(again, Err(ReplyError::NoRequest));
            }
            Some(code) => {
                assert_eq!(replayed, Err(ReplyError::WrongReply), "{request}");
                // Nothing was sent, and the request can still get its reply.
                let result = CommandResult::Error(ErrorBody { code });
                session.reply(seq(20), result).await.unwrap();
                let got = read_reply(&mut client).await.unwrap();
                assert_eq!(got, result_to(decoded.id, INST, 20, &error(code.as_str())));
            }
        }
    }
}

/// Two connections have each prepared a reply for the same revision, and commit at the same time
/// on two real threads. Exactly one commits. The other finds the record and sends the same
/// result.
#[tokio::test(start_paused = true)]
async fn two_connections_commit_once_and_get_the_same_result() {
    let mut first_won = 0;
    for _ in 0..200 {
        let (mut first, mut first_client) = server_with(&force_doc(ID, 6)).await;
        let (mut second, mut second_client) = server_with(&force_doc(OTHER_ID, 6)).await;
        let model = Model::new();
        let read = model.read();
        let one = first.prepare_force(&read.state(seq(13)));
        let two = second.prepare_force(&read.state(seq(14)));
        let (one, two) = (one.unwrap().unwrap(), two.unwrap().unwrap());
        let barrier = std::sync::Barrier::new(2);
        let (model_ref, barrier_ref) = (&model, &barrier);
        let commit = |prepared: super::super::PreparedForce<'_>| {
            barrier_ref.wait();
            prepared.commit(model_ref).map(drop)
        };
        let (one, two) = std::thread::scope(|scope| {
            let one = scope.spawn(|| commit(one));
            let two = scope.spawn(|| commit(two));
            (one.join().unwrap(), two.join().unwrap())
        });
        let finished = Err(ForceRefusal::ShutdownFinished);
        let first_is_winner = one.is_ok();
        let expected = if first_is_winner {
            (Ok(()), finished)
        } else {
            (finished, Ok(()))
        };
        assert_eq!((one, two), expected);
        first_won += u32::from(first_is_winner);
        let (record, commits) = model.committed();
        assert_eq!(commits, 1);
        let record = record.unwrap();
        let (loser, client, id) = if first_is_winner {
            (&mut second, &mut second_client, OTHER_ID)
        } else {
            (&mut first, &mut first_client, ID)
        };
        loser.replay_forced(seq(20), &record).await.unwrap();
        let got = read_reply(client).await.unwrap();
        assert_eq!(got, result_to(id, INST, 20, FORCED));
    }
    eprintln!("NUMBERS concurrent commits: 200, the first session won {first_won}");
}

/// Both sides with the plain reply: every command with every error code and `notStarted`
/// reason, written out from the design in `protocol.rs`. Here, over a real session: what isn't
/// allowed isn't sent, the caller gets an error, and nothing is sent instead.
#[tokio::test(start_paused = true)]
async fn a_server_session_refuses_a_reply_that_the_command_never_gets() {
    let parse = |result: &str| {
        let doc = result_to(ID, INST, 13, result);
        decode_response(doc.as_bytes()).unwrap().result
    };
    let revoked = |device: &str| parse(&revoke_applied(device).replace("{ID}", ID));
    let not_started = |reason: &str| parse(&format!(r#"{{"notStarted":{{"reason":"{reason}"}}}}"#));
    let revoke = format!(r#"{{"deviceRevoke":{{"deviceId":"{DEVICE}"}}}}"#);
    let get = format!(r#"{{"operationGet":{{"operationId":"{ID}"}}}}"#);
    let done = format!(
        r#"{{"ok":{{"operationDone":{{"operationId":"{ID}","outcome":{{"internal":{{}}}},"storeError":"none"}}}}}}"#
    );
    let snapshot = r#"{"snapshot":{}}"#;
    let start = r#"{"pairingStart":{}}"#;
    for (request, result, fits) in [
        (force_doc(ID, 6), parse(FORCED), false),
        (request_doc(ID, r#"{"shutdown":{}}"#), parse(FORCED), false),
        (request_doc(ID, &revoke), revoked(DEVICE), true),
        (request_doc(ID, &revoke), revoked(OTHER_ID), false),
        (
            request_doc(ID, snapshot),
            parse(r#"{"ok":{"pairingRejected":{}}}"#),
            false,
        ),
        // These must work while shutting down, so they never get this error.
        (
            request_doc(ID, snapshot),
            parse(&error("shuttingDown")),
            false,
        ),
        (request_doc(ID, &get), parse(&error("shuttingDown")), false),
        (
            request_doc(ID, r#"{"auditList":{"limit":5}}"#),
            parse(&error("shuttingDown")),
            true,
        ),
        // `operationDone` needs its own call, which knows the operation.
        (request_doc(ID, &get), parse(&done), false),
        // Checked before a start is accepted, so the server may send it (appendix A30 (f)).
        (request_doc(ID, start), not_started("savingStopped"), true),
        (
            request_doc(ID, &revoke),
            not_started("savingStopped"),
            false,
        ),
        // Codes that can't be sent aren't turned into something else.
        (request_doc(ID, start), parse(&error("newCode")), false),
        (request_doc(ID, start), not_started("newReason"), false),
        // A contradiction, and a reply to another run's request.
        (
            request_doc(ID, snapshot),
            parse(&error("instanceChanged")),
            false,
        ),
        (
            request_doc(ID, snapshot).replace(INST, OTHER_ID),
            parse(&error("instanceChanged")),
            true,
        ),
    ] {
        let (mut session, mut client) = server_with(&request).await;
        let sent = session.reply(seq(13), result).await;
        if fits {
            assert_eq!(sent, Ok(()), "{request}");
            assert!(read_reply(&mut client).await.is_some());
        } else {
            // The bug is visible to the server.
            assert_eq!(sent, Err(ReplyError::WrongReply), "{request}");
            // Nothing was sent. The session still has to answer, and can.
            let code = ErrorCode::Internal;
            let result = CommandResult::Error(ErrorBody { code });
            session.reply(seq(13), result).await.unwrap();
            let got = read_reply(&mut client).await.unwrap();
            assert!(got.contains(r#""error":{"code":"internal"}"#), "{got}");
        }
    }
    // Another run's request gets nothing else, not even `internal`.
    let other_run = request_doc(ID, snapshot).replace(INST, OTHER_ID);
    let (mut session, _client) = server_with(&other_run).await;
    for code in ["internal", "replyUnavailable", "idConflict", "rateLimited"] {
        let sent = session.reply(seq(13), parse(&error(code))).await;
        assert_eq!(sent, Err(ReplyError::WrongReply), "{code}");
    }
}

/// While the daemon shuts down, and after the forced commit, `snapshot` and `operationGet` still
/// get their real answers, over both typed sides. The outcome can only be sent for the
/// operation that the stored request started.
#[tokio::test(start_paused = true)]
async fn a_server_answers_snapshot_and_operation_get_while_shutting_down() {
    for lifecycle in [
        Lifecycle::Draining,
        Lifecycle::BlockedUnsaved,
        Lifecycle::Closing,
        Lifecycle::Forced,
    ] {
        let (mut client, mut server) = both_sides().await;
        let mut action = Action::new(&revoke());
        let client_side = async {
            let request = client.change(revoke(), &mut action).unwrap();
            let sent = request.send(TOTAL).await;
            assert!(matches!(sent, ChangeResult::Answered(_)), "{sent:?}");
            let request = client.request(snapshot()).unwrap();
            let reply = request.send(TOTAL).await.unwrap();
            let ReadResult::Answered(OkResult::Snapshot(state)) = reply.into_result() else {
                panic!("not a snapshot");
            };
            assert_eq!(state.lifecycle.known(), Some(lifecycle));
            let lock = state.lock();
            assert!(lock.locked);
            let pending = LockPersistence::Known(SaveState::Pending);
            assert_eq!(lock.persistence, pending);
            let operation = action.operations().next().unwrap();
            client.operation(&operation, TOTAL).await.unwrap()
        };
        let server_side = async {
            let request = server.next_request().await.unwrap().unwrap();
            let stored = StoredRequest::new(request);
            let operation = stored.operation().unwrap();
            let operation_id = operation.operation_id();
            let device_id = DeviceId::parse(DEVICE).unwrap();
            let applied = OkResult::RevokeApplied(RevokeApplied {
                device_id,
                operation_id,
            });
            let applied = server.reply(seq(13), CommandResult::Ok(applied)).await;
            applied.unwrap();

            server.next_request().await.unwrap().unwrap();
            let input = SnapshotInput {
                lifecycle,
                mode: Mode::Normal,
                server_name: "PC",
                service_addr: None,
                server_key_fingerprint: "",
                server_cert: None,
                first_run: false,
                pairing: None,
                device_count: 1,
                connected_device_count: 0,
                devices_revision: 1,
                unsaved: unsaved(6),
            };
            let state = CommandResult::Ok(OkResult::snapshot(&input));
            server.reply(seq(14), state).await.unwrap();

            let request = server.next_request().await.unwrap().unwrap();
            assert!(matches!(request.cmd, Command::OperationGet(o)
                if o.operation_id == operation_id));
            let outcome = |device_id| {
                Outcome::Revoked(RevokeSave {
                    device_id,
                    save: SaveResult::NotSaved(NotSaved {
                        reason: NotSavedReason::WriteFailed,
                    }),
                })
            };
            // Another device, and another command's outcome.
            let other = DeviceId::parse(OTHER_ID).unwrap();
            for wrong in [outcome(other), Outcome::StillLocked(Empty {})] {
                let error = StoreErrorKind::Permanent;
                let sent = server.reply_done(seq(15), &operation, wrong, error).await;
                assert_eq!(sent, Err(ReplyError::WrongReply));
            }
            let error = StoreErrorKind::Permanent;
            let sent = server.reply_done(seq(15), &operation, outcome(device_id), error);
            sent.await.unwrap();
            outcome(device_id)
        };
        let (status, outcome) = tokio::join!(client_side, server_side);
        let OperationStatus::Done(done) = status else {
            panic!("{status:?}");
        };
        // What is on disk and whether the error is permanent are separate facts.
        assert_eq!(done.outcome, outcome);
        assert_eq!(done.store_error, StoreErrorKind::Permanent);
    }
}

/// An outcome whose code can't be sent, and a hint to try again after a permanent error, are
/// the server's bugs. They are never replaced by something else.
#[tokio::test(start_paused = true)]
async fn a_server_never_sends_an_outcome_that_hides_its_bug() {
    let start = request_doc(ID, r#"{"pairingStart":{}}"#);
    let approve = changes().swap_remove(3).0;
    assert!(matches!(approve, Command::PairingApprove(_)));
    let start = StoredRequest::new(decode_request(start.as_bytes()).unwrap());
    let approve = StoredRequest::new(Request {
        id: RequestId::parse(ID).unwrap(),
        instance_id: instance(),
        cmd: approve,
    });
    let failed = |code| Outcome::PairingStartFailed(PairingStartFailed { code });
    let stopped = |code| Outcome::ApprovalStopped(ApprovalStopped { code });
    let not_registered = |retry| Outcome::NotRegistered(NotRegistered { retry });
    let permanent = StoreErrorKind::Permanent;
    for (stored, outcome, store_error, fits) in [
        (
            &start,
            failed(PairingStartFailure::NothingCanBeSaved),
            permanent,
            true,
        ),
        (
            &start,
            failed(PairingStartFailure::Unrecognized),
            permanent,
            false,
        ),
        (
            &approve,
            stopped(ApprovalStop::Unrecognized),
            StoreErrorKind::None,
            false,
        ),
        (&approve, not_registered(RetryHint::Never), permanent, true),
        (
            &approve,
            not_registered(RetryHint::CheckSnapshot),
            permanent,
            false,
        ),
        (
            &approve,
            not_registered(RetryHint::CheckSnapshot),
            StoreErrorKind::NotPermanent,
            true,
        ),
    ] {
        let get = format!(r#"{{"operationGet":{{"operationId":"{ID}"}}}}"#);
        let (mut session, mut client) = server_with(&request_doc(OTHER_ID, &get)).await;
        let operation = stored.operation().unwrap();
        let what = format!("{outcome:?}");
        let sent = session.reply_done(seq(13), &operation, outcome, store_error);
        let sent = sent.await;
        if fits {
            assert_eq!(sent, Ok(()), "{what}");
        } else {
            assert_eq!(sent, Err(ReplyError::WrongReply), "{what}");
            drop(session);
            assert_eq!(read_reply(&mut client).await, None, "{what}");
        }
    }
}

/// The reply of a commit that can't be sent: the limit applies, and the commit stays.
#[tokio::test(start_paused = true)]
async fn a_committed_reply_has_the_normal_write_limit() {
    let (mut session, mut client) = server_session(300).await;
    let request = force_doc(ID, 6);
    let (_, read) = tokio::join!(write_request(&mut client, &request), session.next_request());
    read.unwrap().unwrap();
    let model = Model::new();
    let prepared = session.prepare_force(&model.read().state(seq(13)));
    let committed = prepared.unwrap().unwrap().commit(&model);
    let start = Instant::now();
    let sent = committed.unwrap().send().await;
    let late = ConnError::Frame(FrameError::TimedOut(TimeoutKind::Write));
    assert_eq!(sent, Err(ReplyError::Conn(late)));
    assert_eq!(start.elapsed(), REPLY_WRITE_TIMEOUT);
    assert!(model.committed().0.is_some());
    // Nothing else can be sent after it: the connection is closed.
    let refusal = ForceRefusal::UnsavedChanged.into_result();
    assert_eq!(
        session.reply(seq(14), refusal).await,
        Err(ReplyError::NoRequest)
    );
    let closed = SessionReadError::Conn(ConnError::Closed);
    assert_eq!(session.next_request().await.unwrap_err(), closed);
}

/// How a committed reply can fail to go out: it is dropped unsent, its send fails, panics or is
/// cancelled. After each, **nothing** can be sent for the request, in particular no refusal that
/// says "not forced". The connection is closed, and the client says "unconfirmed". The commit
/// stays. (Appendix A25.)
#[tokio::test(start_paused = true)]
async fn after_a_commit_only_the_commit_can_be_sent() {
    let refusals = [
        ForceRefusal::NotShuttingDown,
        ForceRefusal::UnsavedChanged,
        ForceRefusal::NothingUnsaved,
    ];
    for how in ["dropped", "fails", "panics", "cancelled"] {
        let room = if how == "cancelled" { 64 } else { 4096 };
        let (mut session, mut client) = server_session(room).await;
        let request = force_doc(ID, 6);
        let (_, read) = tokio::join!(write_request(&mut client, &request), session.next_request());
        read.unwrap().unwrap();
        match how {
            "fails" => {
                *session_stream(&mut session) = Box::new(Fails {
                    bytes: Vec::new(),
                    error: || io::ErrorKind::BrokenPipe.into(),
                    writes_fail: true,
                });
            }
            "panics" => {
                *session_stream(&mut session) = Box::new(Panics {
                    bytes: Vec::new(),
                    write_room: 10,
                });
            }
            _ => {}
        }
        let model = Model::new();
        let prepared = session.prepare_force(&model.read().state(seq(13)));
        let committed = prepared.unwrap().unwrap().commit(&model).unwrap();
        match how {
            "dropped" => drop(committed),
            "fails" => assert!(matches!(committed.send().await, Err(ReplyError::Conn(_)))),
            "panics" => assert!(panics_when_polled(committed.send())),
            _ => assert!(timeout(ms(10), committed.send()).await.is_err(), "pending"),
        }
        assert_eq!(model.committed().1, 1, "{how}: the commit stays");
        for refusal in refusals {
            let sent = session.reply(seq(14), refusal.into_result()).await;
            assert_eq!(sent, Err(ReplyError::NoRequest), "{how}");
        }
        let internal = CommandResult::Error(ErrorBody {
            code: ErrorCode::Internal,
        });
        assert_eq!(
            session.reply(seq(14), internal).await,
            Err(ReplyError::NoRequest)
        );
        assert!(
            session
                .prepare_force(&model.read().state(seq(14)))
                .is_none()
        );
        let closed = SessionReadError::Conn(ConnError::Closed);
        assert_eq!(session.next_request().await.unwrap_err(), closed, "{how}");
        if how == "dropped" {
            assert_eq!(read_reply(&mut client).await, None, "nothing was sent");
        }
    }
}

/// Both typed sides: the server commits and drops the reply. The client gets nothing, and says
/// "unconfirmed", never "refused" or "committed". So does the action, whatever comes later.
#[tokio::test(start_paused = true)]
async fn a_commit_whose_reply_is_dropped_is_unconfirmed_for_the_client() {
    let (mut client, mut server) = both_sides().await;
    let model = Model::new();
    let mut action = Action::force_shutdown();
    let client_side = async {
        let shutdown = Command::Shutdown(Empty {});
        let mut stop = Action::new(&shutdown);
        let request = client.change(shutdown, &mut stop).unwrap();
        let ChangeResult::Answered(answer) = request.send(TOTAL).await else {
            panic!("no answer");
        };
        let shown = answer.force_warning().unwrap();
        let confirmation = shown.show(&mut Screen::default()).unwrap().confirm();
        let states = client.states.clone();
        let result = client
            .force_shutdown(confirmation, &states, &mut action, TOTAL)
            .await;
        (result, client.is_open())
    };
    let server_side = async {
        server.next_request().await.unwrap().unwrap();
        let read = model.read();
        let state = OkResult::shutdown(Lifecycle::Draining, &read.state(seq(13)).unsaved);
        server
            .reply(seq(13), CommandResult::Ok(state))
            .await
            .unwrap();
        server.next_request().await.unwrap().unwrap();
        let prepared = server.prepare_force(&model.read().state(seq(14)));
        drop(prepared.unwrap().unwrap().commit(&model).unwrap());
        // A refusal can't follow. It is checked after the client's result.
        let refusal = ForceRefusal::UnsavedChanged.into_result();
        server.reply(seq(15), refusal).await
    };
    let ((result, open), refused) = tokio::join!(client_side, server_side);
    let no_reply = LastAttempt::NoReply(Unconfirmed::NoReply);
    assert_eq!(result, ForceResult::Unconfirmed(no_reply));
    assert_eq!(action.state(), ActionState::Unconfirmed);
    assert!(!open);
    assert_eq!(refused, Err(ReplyError::NoRequest));
    assert_eq!(model.committed().1, 1);
}

/// Once a session has committed (or replayed) a forced shutdown and sent it, a later
/// `shutdownForce` on it can't be refused as "not forced": only the commit again, or
/// `shutdownFinished`, which is "unconfirmed".
#[tokio::test(start_paused = true)]
async fn a_session_that_forced_never_says_not_forced_again() {
    for replayed in [false, true] {
        let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
        let model = Model::new();
        if replayed {
            let (mut first, _first_client) = server_with(&force_doc(OTHER_ID, 6)).await;
            let prepared = first.prepare_force(&model.read().state(seq(12)));
            drop(prepared.unwrap().unwrap().commit(&model).unwrap());
            let record = model.committed().0.unwrap();
            session.replay_forced(seq(13), &record).await.unwrap();
        } else {
            let prepared = session.prepare_force(&model.read().state(seq(13)));
            let committed = prepared.unwrap().unwrap().commit(&model).unwrap();
            committed.send().await.unwrap();
        }
        assert_eq!(
            read_reply(&mut client).await.unwrap(),
            result_to(ID, INST, 13, FORCED)
        );
        let later = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
        write_request(&mut client, &force_doc(later, 7)).await;
        session.next_request().await.unwrap().unwrap();
        for code in ["notShuttingDown", "unsavedChanged", "nothingUnsaved"] {
            let doc = result_to(later, INST, 14, &error(code));
            let result = decode_response(doc.as_bytes()).unwrap().result;
            let sent = session.reply(seq(14), result).await;
            assert_eq!(sent, Err(ReplyError::WrongReply), "{replayed} {code}");
        }
        let prepared = session.prepare_force(&model.read().state(seq(14)));
        let finished = ForceRefusal::ShutdownFinished;
        assert_eq!(prepared.unwrap().err(), Some(finished));
        session
            .reply(seq(14), finished.into_result())
            .await
            .unwrap();
        let got = read_reply(&mut client).await.unwrap();
        assert_eq!(got, result_to(later, INST, 14, &error("shutdownFinished")));

        // A request for another daemon run is still `instanceChanged` after the commit: the
        // instance is checked first (appendix A27).
        let other_run = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        let doc = force_doc(other_run, 6).replace(INST, OTHER_ID);
        write_request(&mut client, &doc).await;
        session.next_request().await.unwrap().unwrap();
        let prepared = session.prepare_force(&model.read().state(seq(15)));
        let changed = ForceRefusal::InstanceChanged;
        assert_eq!(prepared.unwrap().err(), Some(changed), "{replayed}");
        session.reply(seq(15), changed.into_result()).await.unwrap();
        let got = read_reply(&mut client).await.unwrap();
        let expected = result_to(other_run, INST, 15, &error("instanceChanged"));
        assert_eq!(got, expected, "{replayed}");
        assert_eq!(model.committed().1, 1, "{replayed}");
    }
}

/// The daemon's state may own anything, so the commit drops the old phase only after the mutex
/// is released (appendix A25). The probe in the old phase checks that, and would panic.
#[tokio::test(start_paused = true)]
async fn the_old_phase_is_dropped_after_the_mutex_is_released() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let held = std::sync::Arc::new(AtomicU8::new(0));
    let model = Model::new();
    let probe = PhaseProbe {
        mutex: std::sync::Arc::downgrade(&model.inner),
        held: held.clone(),
    };
    model.inner.lock().unwrap().phase = ModelPhase::Draining(Some(probe));
    let (mut session, mut client) = server_with(&force_doc(ID, 6)).await;
    let prepared = session.prepare_force(&model.read().state(seq(13)));
    let committed = prepared.unwrap().unwrap().commit(&model).unwrap();
    assert_eq!(held.load(Ordering::SeqCst), 1, "dropped, without the mutex");
    assert!(!model.inner.is_poisoned());
    let (sent, got) = tokio::join!(committed.send(), read_reply(&mut client));
    sent.unwrap();
    assert_eq!(got.unwrap(), result_to(ID, INST, 13, FORCED));
    assert_eq!(model.committed().1, 1);
}

/// A random source that repeats itself gives the same request ID twice. A reply could then
/// belong to either transmission, so the action is never "not run" again, also if both are
/// refused, and an answer always says that an earlier one is unknown.
#[tokio::test(start_paused = true)]
async fn a_reused_request_id_is_never_not_run() {
    fn same(bytes: &mut [u8; 16]) -> Result<(), u32> {
        *bytes = [7; 16];
        Ok(())
    }
    let (mut session, mut peer) = session_with(same).await;
    let mut action = Action::new(&revoke());
    let not_found = error("deviceNotFound");
    // The first one is refused before it started anything.
    let request = session.change(revoke(), &mut action).unwrap();
    let first_id = request.id();
    let (sent, _) = tokio::join!(request.send(TOTAL), answer(&mut peer, 13, &not_found));
    assert!(matches!(sent, ChangeResult::NotRun(_)), "{sent:?}");
    assert_eq!(action.state(), ActionState::NotRun);
    // The second has the same ID.
    let request = session.change(revoke(), &mut action).unwrap();
    assert_eq!(request.id(), first_id);
    let (sent, _) = tokio::join!(request.send(TOTAL), answer(&mut peer, 14, &not_found));
    let refused = Refusal::Error(ErrorCode::DeviceNotFound);
    assert_eq!(
        sent,
        ChangeResult::Unconfirmed(LastAttempt::Refused(refused))
    );
    assert_eq!(action.state(), ActionState::Unconfirmed);
    // An answer to a third one doesn't clear it either.
    let request = session.change(revoke(), &mut action).unwrap();
    let applied = revoke_applied(DEVICE);
    let (sent, _) = tokio::join!(request.send(TOTAL), answer(&mut peer, 15, &applied));
    let ChangeResult::Answered(answer) = sent else {
        panic!("{sent:?}");
    };
    assert!(answer.earlier_unknown());
    assert_eq!(action.state(), ActionState::Unconfirmed);
}

/// Every new future can move between threads, like the others. Compiling is the test.
#[allow(dead_code)]
fn the_new_futures_can_move_between_threads(
    session: &mut Session,
    server: &mut ServerSession,
    (handle, action): (&OperationHandle, &mut Action),
    (confirmation, record): (ForceConfirmation, &ForceRecord),
    (change, committed): (
        super::PreparedChange<'static, 'static>,
        super::super::CommittedForce<'_>,
    ),
    outcome: Outcome,
) {
    fn is_send(_: impl Send) {}
    is_send(session.operation(handle, TOTAL));
    is_send(session.force_shutdown(confirmation, &session.states.clone(), action, TOTAL));
    is_send(change.send(TOTAL));
    is_send(server.replay_forced(seq(1), record));
    is_send(server.reply_done(seq(1), handle, outcome, StoreErrorKind::None));
    is_send(committed.send());
}
