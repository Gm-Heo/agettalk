//! What happens to pending I/O when the thread that started it exits.
//!
//! Measured on Windows 11 26200: the exit cancels pending connects and reads that have an
//! event, with or without a completion port or the low bit. With a port and no event, as in
//! mio, they continue. Our server's operations have an event and no port, so only the I/O
//! thread starts them. Nothing here shows why, or that other builds do the same. If the first
//! test fails on another build, look at [`IoThread`] again.

use std::sync::Barrier;

use tokio::runtime::{Builder, Handle, RuntimeFlavor};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_SYNCHRONIZE};

use super::*;

/// One overlapped pipe instance that mio doesn't know about.
pub(super) fn raw_pipe(name: &str) -> OwnedHandle {
    let name = wide(name);
    // SAFETY: the name is NUL-terminated and default attributes are allowed.
    let raw = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            0,
            1,
            4096,
            4096,
            0,
            null(),
        )
    };
    assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", last_error());
    // SAFETY: the call succeeded and only we own the handle.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

/// A new completion port for `pipe`.
pub(super) fn attach_port(pipe: &OwnedHandle) -> OwnedHandle {
    // SAFETY: the pipe is open and overlapped. Null creates a new port.
    let port = unsafe { CreateIoCompletionPort(pipe.as_raw_handle(), null_mut(), 7, 1) };
    assert!(!port.is_null(), "{}", last_error());
    // SAFETY: the call succeeded and only we own the handle.
    unsafe { OwnedHandle::from_raw_handle(port) }
}

/// Whether a packet arrives in time. Its pointer is only compared with null.
pub(super) fn packet_arrives(port: &OwnedHandle, ms: u32) -> bool {
    let (mut bytes, mut key, mut done) = (0, 0, null_mut());
    // SAFETY: the port is open and the outputs are writable.
    unsafe {
        GetQueuedCompletionStatus(port.as_raw_handle(), &mut bytes, &mut key, &mut done, ms);
    }
    !done.is_null()
}

// ---------------------------------------------------------------------------
// Plain overlapped I/O
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Port {
    /// An event, but no port.
    None,
    /// A completion port and an event.
    Normal,
    /// A completion port and no event, as in mio. Only the packet shows the completion.
    NoEvent,
    /// A completion port and an event with its low bit set, as in `DirectOp`.
    LowBit,
}

/// What happens after the operation starts. The thread uses a duplicate handle, because
/// closing a handle could have effects of its own.
#[derive(Debug, Clone, Copy, PartialEq)]
enum After {
    /// The thread exits. Every handle stays open.
    Exit,
    /// The thread exits, and its handle is closed.
    ExitAndClose,
    /// Control: the thread lives on, and its handle is closed.
    Close,
    /// Control: the thread lives on, and every handle stays open.
    Nothing,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Aborted,
    /// Still pending after 300 ms, then completed normally.
    Survived,
}

struct RawState {
    overlapped: OVERLAPPED,
    buf: [u8; 8],
}

struct SendPtr(*mut RawState);
// SAFETY: only used to start one operation on another thread, while its owner waits.
unsafe impl Send for SendPtr {}

impl SendPtr {
    fn get(&self) -> *mut RawState {
        self.0
    }
}

/// One operation that another thread starts. Also returns whether a packet was queued.
fn raw_case(port: Port, kind: OpKind, after: After) -> (Outcome, bool) {
    let name = unique_pipe();
    let pipe = raw_pipe(&name);
    let iocp = (port != Port::None).then(|| attach_port(&pipe));
    let event = new_event(true).unwrap();
    let mut client = (kind == OpKind::Read).then(|| identified(&name));

    let h_event = event.as_raw_handle();
    // Leaked if anything below fails, so Windows can never write to freed memory.
    let state = Box::into_raw(Box::new(RawState {
        overlapped: OVERLAPPED {
            hEvent: match port {
                Port::NoEvent => null_mut(),
                Port::LowBit => h_event.map_addr(|a| a | 1),
                Port::None | Port::Normal => h_event,
            },
            ..OVERLAPPED::default()
        },
        buf: [0; 8],
    }));
    let shared = SendPtr(state);
    let handle = Arc::new(pipe.try_clone().unwrap());
    let closes = matches!(after, After::ExitAndClose | After::Close);
    let kept = (!closes).then(|| handle.clone());
    let exits = matches!(after, After::Exit | After::ExitAndClose);
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let (started, has_started) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let state = shared.get();
        // SAFETY: the state outlives the operation, and the pipe is open and overlapped.
        let (ok, code) = unsafe {
            let overlapped = &raw mut (*state).overlapped;
            let ok = match kind {
                OpKind::Connect => ConnectNamedPipe(handle.as_raw_handle(), overlapped),
                OpKind::Read => {
                    let buf = (&raw mut (*state).buf).cast();
                    ReadFile(handle.as_raw_handle(), buf, 1, null_mut(), overlapped)
                }
                OpKind::Write => unreachable!("not tested here"),
            };
            (ok, last_error())
        };
        assert_eq!((ok, code), (0, ERROR_IO_PENDING));
        // Closes it, unless the other thread keeps it.
        drop(handle);
        started.send(()).unwrap();
        if !exits {
            other.wait();
        }
    });
    has_started.recv_timeout(Duration::from_secs(5)).unwrap();
    let thread = if exits {
        thread.join().unwrap(); // the thread has ended, not only its closure
        None
    } else {
        Some(thread)
    };

    let packet = |ms| iocp.as_ref().is_some_and(|port| packet_arrives(port, ms));
    let ended = |ms: u32| match port {
        Port::NoEvent => packet(ms),
        _ => system_wait(event.as_handle(), Duration::from_millis(ms.into())).unwrap(),
    };
    let early = ended(300);
    if !early {
        match &mut client {
            Some(client) => client.write_all(b"x").unwrap(),
            none => *none = Some(identified(&name)),
        }
        assert!(ended(5000), "never completed");
    }
    let mut n = 0;
    // SAFETY: its event or packet shows that it has ended; this only reads its status.
    let (ok, code) = unsafe {
        let overlapped = &raw const (*state).overlapped;
        let ok = GetOverlappedResult(pipe.as_raw_handle(), overlapped, &mut n, 0);
        (ok, last_error())
    };
    let outcome = match (early, ok) {
        (true, 0) if code == ERROR_OPERATION_ABORTED => Outcome::Aborted,
        (false, 1) => Outcome::Survived,
        other => panic!("unexpected: {other:?}, error {code}"),
    };
    let packet = port == Port::NoEvent || packet(200);
    if let Some(thread) = thread {
        barrier.wait();
        thread.join().unwrap();
    }
    // SAFETY: the operation has ended, and nothing else uses the state.
    drop(unsafe { Box::from_raw(state) });
    drop((kept, client));
    (outcome, packet)
}

#[test]
fn a_thread_exit_cancels_its_operations_that_have_an_event() {
    run(async {
        let mut cases = Vec::new();
        for after in [
            After::Exit,
            After::ExitAndClose,
            After::Close,
            After::Nothing,
        ] {
            for port in [Port::None, Port::Normal, Port::NoEvent, Port::LowBit] {
                for kind in [OpKind::Connect, OpKind::Read] {
                    let thread = std::thread::spawn(move || raw_case(port, kind, after));
                    cases.push((after, port, (kind == OpKind::Read), thread));
                }
            }
        }
        for (after, port, read, thread) in cases {
            let (outcome, packet) = thread.join().unwrap();
            println!("{after:?}, {port:?}, read {read}: {outcome:?}, packet {packet}");
            let exits = matches!(after, After::Exit | After::ExitAndClose);
            let expected = if exits && port != Port::NoEvent {
                Outcome::Aborted
            } else {
                Outcome::Survived
            };
            let what = format!("{after:?}, {port:?}, read {read}");
            assert_eq!(outcome, expected, "{what}");
            let has_packet = matches!(port, Port::Normal | Port::NoEvent);
            assert_eq!(packet, has_packet, "{what}");
        }
    });
}

// ---------------------------------------------------------------------------
// Threads that exit
// ---------------------------------------------------------------------------

/// Where to run something. Except for `Alive`, its thread has ended before `on` returns.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    /// Control: a thread that lives on for 3 seconds, longer than any use of this.
    Alive,
    Std,
    /// A Tokio blocking thread, which ends after the keep-alive time.
    Blocking,
    /// A Tokio worker that hands over its work in `block_in_place`, and then ends like a
    /// blocking thread.
    Worker,
}

/// This thread, for waiting until it has ended.
fn this_thread() -> OwnedHandle {
    // SAFETY: the ID belongs to this running thread.
    let raw = unsafe { OpenThread(THREAD_SYNCHRONIZE, 0, GetCurrentThreadId()) };
    assert!(!raw.is_null(), "{}", last_error());
    // SAFETY: the call succeeded and only we own the handle.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

/// Used only if Tokio has no `rt-multi-thread`. Otherwise, the glob import below hides it.
#[allow(dead_code)]
fn block_in_place(_: impl FnOnce()) {
    unreachable!("there is no multi-thread runtime");
}

/// Used only if Tokio has no `rt-multi-thread`. Otherwise, Tokio's own function has priority.
/// The runtime's flavor shows which one was used.
#[allow(dead_code)]
trait WithoutMultiThread {
    fn new_multi_thread() -> Builder {
        Builder::new_current_thread()
    }
}

impl WithoutMultiThread for Builder {}

fn hand_over_this_worker() {
    #[allow(unused_imports)]
    use tokio::task::*;
    block_in_place(|| std::thread::sleep(Duration::from_millis(200)));
}

async fn on<T: Send + 'static>(place: Place, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (thread, value) = match place {
        Place::Alive | Place::Std => {
            let runtime = Handle::current();
            let (send, result) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                let _runtime = runtime.enter();
                let _ = send.send(f());
                if place == Place::Alive {
                    std::thread::sleep(Duration::from_secs(3));
                }
            });
            let value = result.recv_timeout(Duration::from_secs(5)).unwrap();
            if place == Place::Std {
                thread.join().unwrap();
            }
            return value;
        }
        Place::Blocking => tokio::task::spawn_blocking(move || (this_thread(), f()))
            .await
            .unwrap(),
        Place::Worker => tokio::spawn(async move {
            let thread = this_thread();
            hand_over_this_worker();
            (thread, f())
        })
        .await
        .unwrap(),
    };
    for _ in 0..250 {
        if system_wait(thread.as_handle(), Duration::ZERO).unwrap() {
            return value;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("{place:?}: the thread didn't end, so this would test nothing");
}

fn poll_once<F: Future>(f: F) -> Poll<F::Output> {
    let mut f = std::pin::pin!(f);
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// A verified request and a reply on every instance at once.
async fn use_every_instance(target: &AdminTarget, listener: &mut AdminListener) {
    let mut held = Vec::new();
    for _ in 0..PIPE_INSTANCES {
        let mut client = connect(target, soon()).await.unwrap();
        client.write_request(&frame(LOCK_NOW)).await.unwrap();
        let pending = timeout(Duration::from_secs(5), listener.accept()).await;
        let pending = pending.expect("accept is stuck").unwrap();
        let (mut conn, first, _) = pending.verify_raw().await.unwrap();
        assert_eq!(first.as_bytes(), LOCK_NOW);
        conn.write_reply(&frame(b"reply")).await.unwrap();
        let next = ReadDeadline::idle_from_now();
        let reply = client.read_reply(next).await.unwrap().unwrap();
        assert_eq!(reply.as_bytes(), b"reply");
        held.push((client, conn));
    }
    drop(held);
    none_lost(listener).await;
}

/// Every step that can start or leave I/O, on threads that exit right afterwards.
async fn every_step(place: Place) {
    let next = ReadDeadline::idle_from_now();
    let pause = || sleep(Duration::from_millis(100));
    let dir = TempDir::new();
    let process = process();
    let target = AdminTarget::for_existing_dir(&dir.0, &process).unwrap();

    // `bind` starts listening on all instances.
    let path = dir.0.clone();
    let mut listener = on(place, move || AdminListener::bind(&path, &process).unwrap()).await;
    pause().await;
    use_every_instance(&target, &mut listener).await;

    // `accept` is polled and cancelled.
    listener = on(place, move || {
        assert!(poll_once(listener.accept()).is_pending());
        listener
    })
    .await;
    pause().await;
    use_every_instance(&target, &mut listener).await;

    // Each drop makes an instance listen again: before the check, with a read pending, and
    // after the check. Threads that take longer to end do one drop per step.
    let drops = match place {
        Place::Alive | Place::Std => PIPE_INSTANCES,
        Place::Blocking | Place::Worker => 1,
    };
    for step in 0..3 {
        for _ in 0..drops {
            let mut client = connect(&target, soon()).await.unwrap();
            let pending = listener.accept().await.unwrap();
            if step == 0 {
                on(place, move || drop(pending)).await;
            } else if step == 1 {
                let mut read = Box::pin(pending.verify_raw());
                on(place, move || {
                    assert!(poll_once(read.as_mut()).is_pending());
                })
                .await;
            } else {
                client.write_request(&frame(b"one")).await.unwrap();
                let (conn, _, _) = pending.verify_raw().await.unwrap();
                on(place, move || drop(conn)).await;
            }
        }
        pause().await;
        use_every_instance(&target, &mut listener).await;
    }

    // The client connects there. Then the first read starts there and continues here.
    // (Opening it has a thread of its own anyway. Handing it to Tokio is what could matter.)
    let remote = target.clone();
    eventually("an instance is free", || {
        listener
            .shared
            .workers
            .desk()
            .phases
            .contains(&Phase::Listening)
    })
    .await;
    let mut client = on(place, move || {
        let pipe = UnverifiedPipe::open(&remote.name).unwrap();
        let pipe = pipe.verify(&remote.user).unwrap_or_else(|e| panic!("{e}"));
        FramedIo::new(pipe.into_stream().unwrap()).boxed()
    })
    .await;
    let pending = listener.accept().await.unwrap();
    let mut read = Box::pin(pending.verify_raw());
    let read = on(place, move || {
        assert!(poll_once(read.as_mut()).is_pending());
        read
    })
    .await;
    pause().await;
    client.write_request(&frame(b"first")).await.unwrap();
    let (conn, first, _) = read.await.unwrap();
    assert_eq!(first.as_bytes(), b"first");

    // After the check: reads and writes by both sides.
    let (mut client, mut conn) = on(place, move || {
        let (mut client, mut conn) = (client, conn);
        assert!(poll_once(conn.read_request(next)).is_pending());
        assert!(poll_once(client.read_reply(next)).is_pending());
        (client, conn)
    })
    .await;
    pause().await;
    // A frame takes two writes. The first starts there, and the second may start here.
    let mut write = Box::pin(async move {
        conn.write_reply(&frame(b"reply")).await.unwrap();
        client.write_request(&frame(b"second")).await.unwrap();
        (client, conn)
    });
    let started = on(place, move || match poll_once(write.as_mut()) {
        Poll::Ready(done) => Ok(done),
        Poll::Pending => Err(write),
    })
    .await;
    pause().await;
    (client, conn) = match started {
        Ok(done) => done,
        Err(write) => write.await,
    };
    for _ in 0..2 {
        let second = conn.read_request(next).await.unwrap().unwrap();
        assert_eq!(second.as_bytes(), b"second");
        let reply = client.read_reply(next).await.unwrap().unwrap();
        assert_eq!(reply.as_bytes(), b"reply");
        conn.write_reply(&frame(b"reply")).await.unwrap();
        client.write_request(&frame(b"second")).await.unwrap();
    }
    none_lost(&listener).await;
    assert_eq!(listener.shared.io.leaked.load(Ordering::SeqCst), 0);
}

#[test]
fn no_step_depends_on_the_thread_that_ran_it() {
    run(every_step(Place::Std));
}

#[test]
fn no_step_depends_on_a_blocking_thread() {
    let runtime = Builder::new_current_thread()
        .thread_keep_alive(Duration::from_millis(20))
        .enable_all()
        .build()
        .unwrap();
    run_on(runtime, every_step(Place::Blocking));
}

/// Both kinds of Tokio threads, on a multi-thread runtime.
#[test]
fn no_step_depends_on_a_multi_thread_runtimes_threads() {
    for place in [Place::Blocking, Place::Worker] {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_keep_alive(Duration::from_millis(20))
            .enable_all()
            .build()
            .unwrap();
        if runtime.handle().runtime_flavor() != RuntimeFlavor::MultiThread {
            return skipped(
                "thread exits on a multi-thread runtime",
                "needs `--features tokio/rt-multi-thread`",
            );
        }
        run_on(runtime, every_step(place));
    }
}

// ---------------------------------------------------------------------------
// mio's own operations
// ---------------------------------------------------------------------------

/// Writes one byte, and expects to read exactly that byte.
async fn one_byte(mut to: impl AsyncWrite + Unpin, from: &mut (impl AsyncRead + Unpin)) {
    to.write_all(b"x").await.unwrap();
    let first = timeout(Duration::from_secs(2), from.read_u8()).await;
    assert_eq!(first.unwrap().unwrap(), b'x');
    let again = timeout(Duration::from_millis(100), from.read_u8()).await;
    assert!(again.is_err(), "{again:?}");
}

/// Tokio's pipes without our listener. Each step starts one mio operation. `Alive` is the
/// control. Only the client still uses mio. The server cases stay, because the read-ahead
/// control and the other PC tests use such a server.
#[test]
fn mio_operations_survive_a_thread_exit() {
    run(async {
        let pause = || sleep(Duration::from_millis(200));
        for place in [Place::Std, Place::Alive] {
            // A server's connect.
            let name = unique_pipe();
            let server = raw_server(&name);
            let server = on(place, move || {
                assert!(poll_once(server.connect()).is_pending());
                server
            })
            .await;
            pause().await;
            let _client = identified(&name);
            let connected = timeout(Duration::from_secs(2), server.connect()).await;
            connected.unwrap().unwrap();

            // Opening a client starts its read.
            let name = unique_pipe();
            let server = raw_server(&name);
            let mut client = on(place, move || tokio_client(&name)).await;
            server.connect().await.unwrap();
            pause().await;
            one_byte(server, &mut client).await;

            // Taking the buffered byte makes mio start the next read.
            let name = unique_pipe();
            let server = raw_server(&name);
            let mut client = tokio_client(&name);
            server.connect().await.unwrap();
            client.write_all(b"a").await.unwrap();
            server.readable().await.unwrap();
            let mut server = on(place, move || {
                assert_eq!(server.try_read(&mut [0u8; 8]).unwrap(), 1);
                server
            })
            .await;
            pause().await;
            one_byte(client, &mut server).await;

            // A large write that stays pending until the client reads it.
            const SIZE: usize = 1024 * 1024;
            let name = unique_pipe();
            let mut server = raw_server(&name);
            let mut client = tokio_client(&name);
            server.connect().await.unwrap();
            server.writable().await.unwrap();
            let server = on(place, move || {
                let data = vec![7u8; SIZE];
                let written = poll_once(server.write(&data));
                assert!(matches!(written, Poll::Ready(Ok(SIZE))), "{written:?}");
                // mio refuses a second write while the first is pending.
                assert!(poll_once(server.write(b"x")).is_pending());
                server
            })
            .await;
            pause().await;
            let mut got = vec![0u8; SIZE];
            let read = timeout(Duration::from_secs(5), client.read_exact(&mut got)).await;
            read.unwrap().unwrap();
            assert!(got.iter().all(|&b| b == 7));
            drop(server);
        }
    });
}
