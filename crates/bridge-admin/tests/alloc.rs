//! Proves with a counting allocator that a refused length allocates nothing for the body, and
//! that buffers with secrets never grow. This test binary has its own global allocator, which
//! counts per thread: the unit tests of the included modules also run here, at the same time.
//! Everything that is measured runs on the test's own thread. The allocator is test-only.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Duration;

use bridge_protocol::pairing::QrPayload;
use frame::{Direction, Frame, FrameError, FrameReader, MAX_RESPONSE_BYTES, ReadDeadline};
use proto::*;

/// The framing module and the functions that encode raw frames are private to the crate. This
/// compiles the same source files as the crate, so it tests the real code. (Their own unit tests
/// also run here.)
#[path = "../src/frame.rs"]
#[allow(dead_code)]
mod frame;
#[path = "../src/proto.rs"]
// clippy skips the exported types of a library for that lint, but here they aren't exported.
#[allow(dead_code, clippy::enum_variant_names)]
mod proto;

struct Counting;

// `const` and without a destructor, so using them never allocates.
thread_local! {
    /// Largest single allocation this thread requested since the last reset.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// Largest allocation it has grown since the last reset (its size before growing).
    static LARGEST_GROWN: Cell<usize> = const { Cell::new(0) };
    /// While set, each block that this thread frees or moves is searched for these first.
    static SECRETS: Cell<Option<&'static [&'static [u8]]>> = const { Cell::new(None) };
    /// How many such blocks still held a secret: copies that nobody wiped.
    static UNWIPED: Cell<usize> = const { Cell::new(0) };
    /// How many of them were found when a block was moved or grown (`realloc`).
    static UNWIPED_MOVED: Cell<usize> = const { Cell::new(0) };
    /// The address of each block that this thread allocated while it looked for secrets, and
    /// hasn't freed. 0 is a free place. Blocks from before aren't in here, so freeing one of
    /// them can't hide a new block that is kept.
    static LIVE: Cell<[usize; LIVE_MAX]> = const { Cell::new([0; LIVE_MAX]) };
    /// Set if a block didn't fit into `LIVE`: then nothing can be said about kept blocks.
    static LIVE_FULL: Cell<bool> = const { Cell::new(false) };
    /// Blocks from before the scan that this thread freed during it. Only for the report.
    static FREED_FROM_BEFORE: Cell<usize> = const { Cell::new(0) };
}

/// More than any scan here allocates at once.
const LIVE_MAX: usize = 1024;

fn record(counter: &'static std::thread::LocalKey<Cell<usize>>, size: usize) {
    let _ = counter.try_with(|c| c.set(c.get().max(size)));
}

fn add_one(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    let _ = counter.try_with(|c| c.set(c.get().saturating_add(1)));
}

fn scanning() -> bool {
    matches!(SECRETS.try_with(Cell::get), Ok(Some(_)))
}

/// Counts the block if it still holds a secret while this thread is looking for them. Returns
/// whether it did.
///
/// # Safety
/// `ptr` is a live block of `size` bytes from this allocator. Every byte of it is initialized,
/// because this allocator zeroes all memory that it hands out.
unsafe fn look_for_secrets(ptr: *const u8, size: usize) -> bool {
    let Ok(Some(secrets)) = SECRETS.try_with(Cell::get) else {
        return false;
    };
    // SAFETY: see above.
    let block = unsafe { std::slice::from_raw_parts(ptr, size) };
    let has = |secret: &[u8]| block.windows(secret.len()).any(|w| w == secret);
    let found = secrets.iter().any(|secret| has(secret));
    if found {
        add_one(&UNWIPED);
    }
    found
}

/// Replaces the place holding `from` with `to`. Nothing here allocates or panics: it only uses
/// `Cell`s, never a reference into the array, and no index that can be out of bounds.
fn swap_live(from: usize, to: usize) -> bool {
    let swapped = LIVE.try_with(|live| {
        let live: &Cell<[usize]> = live;
        let place = live.as_slice_of_cells().iter().find(|p| p.get() == from);
        place.map(|p| p.set(to)).is_some()
    });
    swapped.unwrap_or(false)
}

/// A block that this thread allocated during the scan.
fn allocated(ptr: *mut u8) {
    if scanning() && !ptr.is_null() && !swap_live(0, ptr as usize) {
        let _ = LIVE_FULL.try_with(|full| full.set(true));
    }
}

/// A block that this thread freed during the scan.
fn freed(ptr: *mut u8) {
    if scanning() && !swap_live(ptr as usize, 0) {
        add_one(&FREED_FROM_BEFORE);
    }
}

/// A block that this thread moved or grew during the scan. Only one that was allocated during
/// the scan is followed: a block from before stays one from before.
fn moved(from: *mut u8, to: *mut u8) {
    if scanning() && !to.is_null() && from != to {
        swap_live(from as usize, to as usize);
    }
}

// SAFETY: forwards every call to the system allocator. It only records sizes and addresses in
// thread-local `Cell`s, zeroes the memory that it hands out (all of it, also after growing),
// and reads blocks before they are freed or moved. Nothing in here allocates or panics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(&LARGEST, layout.size());
        let ptr = unsafe { System.alloc_zeroed(layout) };
        allocated(ptr);
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(&LARGEST, layout.size());
        let ptr = unsafe { System.alloc_zeroed(layout) };
        allocated(ptr);
        ptr
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(&LARGEST, new_size);
        record(&LARGEST_GROWN, layout.size());
        // The old block may be freed as it is, and nobody wiped it.
        if unsafe { look_for_secrets(ptr, layout.size()) } {
            add_one(&UNWIPED_MOVED);
        }
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() && new_size > layout.size() {
            let grown = new_size - layout.size();
            unsafe { new.add(layout.size()).write_bytes(0, grown) };
        }
        moved(ptr, new);
        new
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { look_for_secrets(ptr, layout.size()) };
        freed(ptr);
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// What [`unwiped_copies`] found.
#[derive(Debug, PartialEq, Eq)]
struct Scan {
    /// Freed or moved blocks that still held a secret.
    unwiped: usize,
    /// Of those, the ones found when a block was moved or grown.
    unwiped_moved: usize,
    /// Blocks that were allocated during the scan and are still there. Freeing a block from
    /// before doesn't change this. A copy that is never freed can't be searched, but it is
    /// counted here. `None` if there were too many to follow.
    kept: Option<usize>,
    /// Blocks from before that were freed during the scan.
    freed_from_before: usize,
}

/// Runs `f` while every block that this thread frees or moves is searched for `secrets`, and
/// returns its output and what was found.
fn unwiped_copies<T>(secrets: &'static [&'static [u8]], f: impl FnOnce() -> T) -> (T, Scan) {
    UNWIPED.set(0);
    UNWIPED_MOVED.set(0);
    LIVE.set([0; LIVE_MAX]);
    LIVE_FULL.set(false);
    FREED_FROM_BEFORE.set(0);
    SECRETS.set(Some(secrets));
    let out = f();
    SECRETS.set(None);
    let live = LIVE.get().iter().filter(|p| **p != 0).count();
    let scan = Scan {
        unwiped: UNWIPED.get(),
        unwiped_moved: UNWIPED_MOVED.get(),
        kept: (!LIVE_FULL.get()).then_some(live),
        freed_from_before: FREED_FROM_BEFORE.get(),
    };
    (out, scan)
}

/// How much a buffer without secrets may have had before it grew, while a secret message is made.
/// serde_json doubles its unescape buffer up to the longest escaped string here (256 bytes), so
/// it grows from 128 bytes at most. Anything larger that grows is a bug.
const GROWS_AT_MOST: usize = 256 / 2 + 1;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn largest_allocation_of<F: std::future::Future>(
    rt: &tokio::runtime::Runtime,
    f: F,
) -> (F::Output, usize) {
    LARGEST.set(0);
    let out = rt.block_on(f);
    (out, LARGEST.get())
}

async fn read_frame(
    r: &mut &[u8],
    direction: Direction,
    deadline: ReadDeadline,
) -> Result<Option<Frame>, FrameError> {
    FrameReader::new().read(r, direction, deadline).await
}

#[test]
fn allocations() {
    refused_lengths_allocate_nothing_large();
    secret_buffers_never_grow();
}

/// Each message uses the longest possible values. Its buffer has 16 KiB from the start and is
/// never reallocated. (Decoding, which the encoder uses to check itself, may grow serde_json's
/// small unescape buffer and lists without secrets. That's a known limit, and each stays below
/// its own limit here.) No block that is freed or moved while a secret message is made still
/// holds the code or the token: every copy is wiped, also a small one.
fn secret_buffers_never_grow() {
    const SECRET_BUFFER: usize = 16 * 1024;
    const FP: &str = "sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    const ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    /// The code, and a part of the token, which nothing else here contains.
    const SECRETS: &[&[u8]] = &[b"975318", b"tttttttttttttttt"];
    fn measure<T>(what: &str, f: impl FnOnce() -> T) -> T {
        measure_up_to(what, GROWS_AT_MOST, f)
    }
    fn measure_up_to<T>(what: &str, limit: usize, f: impl FnOnce() -> T) -> T {
        LARGEST.set(0);
        LARGEST_GROWN.set(0);
        let (out, Scan { unwiped, .. }) = unwiped_copies(SECRETS, f);
        let (largest, grown) = (LARGEST.get(), LARGEST_GROWN.get());
        eprintln!("NUMBERS {what}: largest {largest}, grown from {grown}, unwiped {unwiped}");
        assert_eq!(largest, SECRET_BUFFER, "{what}: largest allocation");
        assert!(grown < limit, "{what}: a buffer of {grown} bytes grew");
        assert_eq!(unwiped, 0, "{what}: copies of a secret that weren't wiped");
        out
    }

    // The control: a copy of six bytes is found, and a wiped one isn't.
    let ((), scan) = unwiped_copies(SECRETS, || {
        let copy = std::hint::black_box(format!("{}{}", "975", "318"));
        drop(copy);
        let wiped = zeroize::Zeroizing::new(format!("{}{}", "975", "318"));
        drop(std::hint::black_box(wiped));
    });
    assert_eq!(
        (scan.unwiped, scan.unwiped_moved, scan.kept),
        (1, 0, Some(0)),
        "the scan doesn't see a small copy"
    );
    // A copy that is never freed isn't searched, but it is still there.
    let ((), scan) = unwiped_copies(SECRETS, || {
        std::mem::forget(std::hint::black_box(format!("{}{}", "975", "318")));
    });
    assert_eq!(
        (scan.unwiped, scan.kept),
        (0, Some(1)),
        "a copy that is kept isn't counted"
    );
    // The control for `realloc`: a block with the code grows, so it is moved or grown in
    // place. Only the old block holds it unwiped: the new one is wiped before it is freed.
    let ((), scan) = unwiped_copies(SECRETS, || {
        let mut grown = String::with_capacity(6);
        grown.push_str(std::hint::black_box("975318"));
        grown.reserve(4096);
        drop(zeroize::Zeroizing::new(std::hint::black_box(grown)));
    });
    assert_eq!(
        (scan.unwiped, scan.unwiped_moved, scan.kept),
        (1, 1, Some(0)),
        "the scan doesn't see a copy that is left behind when a block grows"
    );
    // Freeing a block from before the scan doesn't hide one that the scan made and kept.
    let before = std::hint::black_box(vec![0u8; 32]);
    let ((), scan) = unwiped_copies(SECRETS, move || {
        drop(before);
        std::mem::forget(std::hint::black_box(vec![1u8; 32]));
    });
    let expected = Scan {
        unwiped: 0,
        unwiped_moved: 0,
        kept: Some(1),
        freed_from_before: 1,
    };
    assert_eq!(scan, expected, "a block from before hides a kept one");
    let name = "\"".repeat(256);
    let respond = |ok| Response {
        id: Some(RequestId::parse(ID).unwrap()),
        instance_id: InstanceId::parse(ID).unwrap(),
        seq: SafeU64::new(MAX_SAFE_INTEGER).unwrap(),
        result: CommandResult::Ok(ok),
    };

    let payload = QrPayloadSecret::new(QrPayload {
        v: 1,
        bridge_id: ID.to_owned(),
        server_name: name.clone(),
        endpoint: "\"".repeat(256),
        pairing_endpoint: "\\".repeat(256),
        server_key_fingerprint: FP.to_owned(),
        pairing_token: "t".repeat(256),
        expires_at: "\"".repeat(64),
    })
    .unwrap();
    let json = measure("QR code", || payload.to_qr_json().unwrap());
    let (qr_json_len, capacity) = (json.len(), json.capacity());
    assert_eq!(capacity, SECRET_BUFFER);
    let session_id = SessionId::parse(ID).unwrap();
    let qr = respond(OkResult::PairingQr(PairingQr {
        session_id,
        payload,
    }));
    let qr = measure("pairingQr", || encode_response(&qr).unwrap());

    let sas = Sas::new("975318").unwrap();
    let fingerprint = Fingerprint::new(FP).unwrap();
    let request = Request {
        id: RequestId::parse(ID).unwrap(),
        instance_id: InstanceId::parse(ID).unwrap(),
        cmd: Command::PairingApprove(PairingApprove {
            shown: Shown {
                session_id,
                pairing_id: PairingId::parse(ID).unwrap(),
                sas: sas.clone(),
                device_spki_fingerprint: fingerprint,
                device_name: DisplayName::new(name.as_str()).unwrap(),
                platform: Platform::Android,
            },
        }),
    };
    let approve = measure("pairingApprove", || encode_request(&request).unwrap());

    // A stored approval: decoded, kept, read, wiped after the replay window, and dropped. No
    // copy of its code is left unwiped on the way.
    let ((), scan) = unwiped_copies(SECRETS, || {
        let start = std::time::Instant::now();
        let request = decode_request(approve.as_bytes()).unwrap();
        let id = request.id;
        let mut table = StoredRequests::new();
        assert_eq!(table.insert(request, start), Ok(None));
        let kept = table.find(id, start).unwrap();
        let sas = |c: Option<StoredCommand<'_>>| match c {
            Some(StoredCommand::Approval(a)) => a.sas() == "975318",
            _ => false,
        };
        assert!(sas(kept.command()));
        assert!(table.ended(id, start));
        let later = start + REPLAY_WINDOW;
        assert!(!table.find(id, later).unwrap().has_code());
        drop(table);
    });
    // Nothing that was made is still there, so no copy can be either.
    assert_eq!((scan.unwiped, scan.kept), (0, Some(0)), "a stored approval");

    // More than 50 unsaved items (50 are listed), and every kind of operation and blocker.
    let ids: Vec<String> = (0..60)
        .map(|i| format!("{i:08x}-0000-4000-8000-000000000000"))
        .collect();
    let snapshot = respond(OkResult::snapshot(&SnapshotInput {
        lifecycle: Lifecycle::BlockedUnsaved,
        mode: Mode::Normal,
        server_name: &name,
        service_addr: Some(
            "[fe80::1111:2222:3333:4444%4294967295]:65535"
                .parse()
                .unwrap(),
        ),
        server_key_fingerprint: FP,
        server_cert: None,
        first_run: false,
        pairing: Some(PairingInput {
            session_id,
            phase: PairingPhase::Pending,
            remaining_ms: u64::MAX,
            request: Some(PairingRequestInput {
                pairing_id: ID,
                device_name: &name,
                platform: "android",
                device_spki_fingerprint: FP,
                sas: Some(sas.expose()),
            }),
        }),
        device_count: usize::MAX,
        connected_device_count: usize::MAX,
        devices_revision: u64::MAX,
        unsaved: UnsavedInput {
            revision: u64::MAX,
            lock: LockInput {
                epoch: u64::MAX,
                number: MAX_SAFE_INTEGER,
                save: Some(SaveState::NotSaved),
            },
            revocations: ids
                .iter()
                .map(|id| (id.as_str(), UnsavedState::NotSaved))
                .collect(),
            running: OperationKind::ALL
                .iter()
                .map(|kind| (*kind, MAX_SAFE_INTEGER as usize))
                .collect(),
            saving_stopped: true,
            concerns: ShutdownConcerns {
                uncertain: true,
                protection_behind: true,
                missed_rejections: MissedRejections::new(u64::MAX, u64::MAX),
                shutdown_failed: true,
            },
            store_closed: true,
            oldest_operation: Some(Duration::from_millis(MAX_SAFE_INTEGER)),
            oldest_read: Some(Duration::from_millis(MAX_SAFE_INTEGER)),
            exit_blockers: ExitBlocker::ALL.to_vec(),
            store_closing_for: None,
        },
    }));
    let CommandResult::Ok(OkResult::Snapshot(full)) = &snapshot.result else {
        panic!("not the full snapshot");
    };
    let details = full.unsaved.details().unwrap();
    assert_eq!(details.items().len(), UNSAVED_ITEMS_MAX);
    assert_eq!(details.items_omitted(), 61 - 50);
    // The only buffer with the secret is the output. While it is written, nothing grows.
    let json = measure_up_to("snapshot, only written", 1, || {
        to_json(&snapshot, MAX_RESPONSE_BYTES, true).unwrap()
    });
    // Decoding it again also grows the list of unsaved items, which holds no secret, up to 64
    // places. An output buffer that started smaller would grow from at least 8 KiB.
    let limit = 32 * size_of::<UnsavedItem>() + 1;
    assert!(limit < SECRET_BUFFER / 2, "{limit}");
    let frame = measure_up_to("snapshot", limit, || encode_response(&snapshot).unwrap());
    assert_eq!(frame.as_bytes(), &json[..]);
    assert!(frame.len() > SECRET_BUFFER / 4, "{} bytes", frame.len());
    assert!(frame.as_bytes().windows(6).any(|w| w == b"975318"));
    let frame2 = measure_up_to("snapshot, with fallback", limit, || {
        encode_response_or_fallback(&snapshot).unwrap()
    });
    assert_eq!(frame.as_bytes(), frame2.as_bytes());
    eprintln!(
        "NUMBERS largest secrets: QR code {qr_json_len}, pairingQr {}, pairingApprove {}, \
         snapshot {} of {SECRET_BUFFER} bytes",
        qr.len(),
        approve.len(),
        frame.len()
    );
}

fn refused_lengths_allocate_nothing_large() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dl = ReadDeadline::Until(tokio::time::Instant::now() + std::time::Duration::from_secs(60));

    // Sanity: the counter sees a real body allocation (a valid 4096-byte request).
    let mut ok = 4096u32.to_le_bytes().to_vec();
    ok.extend(vec![b'x'; 4096]);
    let mut r: &[u8] = &ok;
    let (res, largest) = largest_allocation_of(&rt, read_frame(&mut r, Direction::Request, dl));
    assert!(res.unwrap().is_some());
    assert!(largest >= 4096, "counter not working: {largest}");
    assert!(largest < 4096 + 512, "{largest}");

    // Refused lengths, each followed by plenty of bytes.
    let cases = [
        (Direction::Request, 4097u32, FrameError::TooLarge),
        (Direction::Request, 262_144, FrameError::TooLarge),
        (Direction::Request, u32::MAX, FrameError::TooLarge),
        (Direction::Request, 0, FrameError::Empty),
        (Direction::Response, 262_145, FrameError::TooLarge),
        (Direction::Response, u32::MAX, FrameError::TooLarge),
        (Direction::Response, 0, FrameError::Empty),
    ];
    for (dir, len, want) in cases {
        let mut data = len.to_le_bytes().to_vec();
        data.extend(vec![b'x'; 8192]);
        let mut r: &[u8] = &data;
        let (res, largest) = largest_allocation_of(&rt, read_frame(&mut r, dir, dl));
        assert_eq!(res.err(), Some(want), "{dir:?} {len}");
        assert!(
            largest < 1024,
            "{dir:?} length {len}: allocated {largest} bytes before refusing"
        );
        assert_eq!(r.len(), 8192, "{dir:?} {len}: read past the header");
    }
}
