//! The Unix socket transport, on real sockets in folders below `AGETTALK_TEST_ROOT` (see
//! `tests/common/test_dir.rs`). `$XDG_RUNTIME_DIR` is never used here: each test passes its own
//! per-user folder.
//!
//! The tests of another account (`cross_account_*`) need a second uid. They run only from
//! `scripts/linux-check.sh cross-account`, which starts both sides at once in the container;
//! otherwise they say that they were skipped.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::super::{LockNowResult, lock_now};
use super::*;
use crate::proto::{
    FirstFrame, FirstReply, FrozenPersistence, InstanceId, LockAppliedFrame, LockEpoch, SafeU64,
};

#[path = "../../tests/common/test_dir.rs"]
pub(crate) mod test_dir;

pub(crate) const LIMIT: Duration = Duration::from_secs(20);
const LOCK_NOW: &[u8] =
    br#"{"lockNow":{"magic":"agettalk-admin","requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}"#;
/// Set to `1` to make every skip fail.
const REQUIRE_ALL: &str = "AGETTALK_REQUIRE_ALL";
/// The shared folder of the cross-account tests (root-owned, sticky).
const CROSS_DIR: &str = "AGETTALK_ADMIN_CROSS_DIR";

pub(crate) fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub(crate) fn me() -> u32 {
    bridge_os::ids::current_uid()
}

fn process() -> AllowedProcess {
    crate::process_token::check_current_process().unwrap()
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir(path: &Path, mode: u32) {
    fs::create_dir(path).unwrap();
    set_mode(path, mode);
}

/// A skip is never a pass: with [`REQUIRE_ALL`] it fails.
pub(crate) fn skipped(test: &str, reason: &str) {
    assert!(
        std::env::var_os(REQUIRE_ALL).is_none_or(|v| v != "1"),
        "{test} would be skipped ({reason}), and {REQUIRE_ALL}=1"
    );
    let _ = writeln!(io::stderr(), "\nSKIPPED (not passed): {test}: {reason}");
}

/// A data folder and a per-user folder of its own, in a new folder that is deleted afterwards.
struct Place {
    root: PathBuf,
    data: PathBuf,
    base: PathBuf,
}

impl Place {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::AtomicU64;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = test_dir::create(&format!("adm-{tag}-{}-{n}", std::process::id()));
        let (data, base) = (root.join("data"), root.join("run"));
        mkdir(&data, 0o700);
        mkdir(&base, 0o700);
        Place { root, data, base }
    }

    fn target(&self) -> AdminTarget {
        AdminTarget::in_base(&self.data, &process(), self.base.clone()).unwrap()
    }

    fn bind(&self) -> Result<AdminListener, BindError> {
        AdminListener::bind_in(&self.data, &process(), self.base.clone())
    }

    fn folder(&self) -> PathBuf {
        self.base.join(FOLDER)
    }

    fn name(&self) -> OsString {
        socket_name(&self.data).unwrap()
    }

    fn socket(&self) -> PathBuf {
        socket_path(&self.base, &self.name())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_id() -> InstanceId {
    InstanceId::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap()
}

/// Answers one LockNow on `pending`. `false` if the client closed before its first frame, as
/// the probe of a second `bind` does.
async fn answer(pending: PendingConn) -> bool {
    let first = match pending.verify_after_first_read().await {
        Ok(first) => first,
        Err(PeerError::Closed) => return false,
        Err(e) => panic!("{e:?}"),
    };
    let Ok(FirstFrame::LockNow(lock)) = first.frame() else {
        panic!("not a LockNow: {first:?}");
    };
    let reply = FirstReply::LockApplied(LockAppliedFrame {
        request_id: lock.request_id,
        instance_id: run_id(),
        seq: SafeU64::new(1).unwrap(),
        lock_epoch: LockEpoch::from_daemon(2),
        connections_cut: 0,
        persistence: FrozenPersistence::Pending,
    });
    first.reply_as(run_id(), &reply).await.unwrap();
    true
}

/// Answers `count` LockNows, one client at a time. Returns the listener.
async fn serve(mut listener: AdminListener, count: usize) -> AdminListener {
    let mut answered = 0;
    while answered < count {
        let pending = listener.accept().await.unwrap();
        answered += usize::from(answer(pending).await);
    }
    listener
}

/// A whole frame: length, then the bytes.
pub(crate) fn frame_bytes(body: &[u8]) -> Vec<u8> {
    let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
    bytes.extend(body);
    bytes
}

async fn connect_error(target: &AdminTarget) -> Option<ConnectError> {
    connect(target, Lane::LockNow, Instant::now() + LIMIT)
        .await
        .err()
}

// ---------------------------------------------------------------------------
// Binding, the folder and the socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_lock_now_goes_through_the_socket() {
    let place = Place::new("rt");
    let server = tokio::spawn(serve(place.bind().unwrap(), 1));
    let result = lock_now(&place.target(), LIMIT).await;
    assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    drop(timeout(LIMIT, server).await.unwrap().unwrap());
}

#[tokio::test]
async fn the_folder_and_the_socket_are_private_and_the_socket_goes_with_the_listener() {
    let place = Place::new("pv");
    let listener = place.bind().unwrap();
    let folder = fs::symlink_metadata(place.folder()).unwrap();
    assert!(folder.is_dir());
    assert_eq!(mode_of(&place.folder()), 0o700);
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&folder), me());
    let socket = fs::symlink_metadata(place.socket()).unwrap();
    assert!(socket.file_type().is_socket());
    assert_eq!(mode_of(&place.socket()), 0o600);
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&socket), me());
    drop(listener);
    assert!(fs::symlink_metadata(place.socket()).is_err(), "socket left");
    assert!(place.folder().is_dir());
    // Binding again uses the folder as it is.
    drop(place.bind().unwrap());
}

#[tokio::test]
async fn a_second_listener_is_refused_and_the_first_one_still_serves() {
    let place = Place::new("2nd");
    let mut first = place.bind().unwrap();
    let second = place.bind().err();
    assert_eq!(
        second,
        Some(BindError::NameInUse(libc::EADDRINUSE as u32)),
        "{second:?}"
    );
    // Its probe connected and closed again without a byte: the first server sees a client
    // that closed before its first frame.
    let probe = timeout(LIMIT, first.accept()).await.unwrap().unwrap();
    let probe = probe.verify_after_first_read().await;
    assert!(matches!(probe, Err(PeerError::Closed)), "{probe:?}");
    let server = tokio::spawn(serve(first, 1));
    let result = lock_now(&place.target(), LIMIT).await;
    assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    drop(timeout(LIMIT, server).await.unwrap().unwrap());
}

#[tokio::test]
async fn only_a_leftover_socket_is_removed() {
    let place = Place::new("lo");
    mkdir(&place.folder(), 0o700);
    // A socket that nobody listens on (std doesn't remove it on drop).
    drop(std::os::unix::net::UnixListener::bind(place.socket()).unwrap());
    assert_eq!(probe(&place.socket()), Probe::Refused);
    let mut listener = place.bind().unwrap();
    // Now something listens there: the new socket.
    assert_eq!(probe(&place.socket()), Probe::Live);
    let ghost = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    drop(ghost);
    drop(listener);

    // Nothing else at the name is ever removed.
    let elsewhere = place.root.join("elsewhere.sock");
    drop(std::os::unix::net::UnixListener::bind(&elsewhere).unwrap());
    type Make = fn(&Path, &Path);
    let kinds: [(&str, Make); 4] = [
        ("file", |p, _| fs::write(p, b"keep").unwrap()),
        ("folder", |p, _| mkdir(p, 0o700)),
        ("link to a dead socket", |p, target| {
            symlink(target, p).unwrap()
        }),
        ("link to nothing", |p, _| {
            symlink("/nonexistent", p).unwrap()
        }),
    ];
    for (what, make) in kinds {
        make(&place.socket(), &elsewhere);
        let before = fs::symlink_metadata(place.socket()).unwrap();
        let result = place.bind().err();
        assert!(
            matches!(result, Some(BindError::NameInUse(_))),
            "{what}: {result:?}"
        );
        let after = fs::symlink_metadata(place.socket()).unwrap();
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&before),
            std::os::unix::fs::MetadataExt::ino(&after),
            "{what}"
        );
        if after.is_dir() {
            fs::remove_dir(place.socket()).unwrap();
        } else {
            fs::remove_file(place.socket()).unwrap();
        }
    }
    assert!(
        fs::symlink_metadata(&elsewhere)
            .unwrap()
            .file_type()
            .is_socket()
    );
}

/// Linux only: macOS refuses a connect to a full queue with `ECONNREFUSED`, which can't be told
/// from a leftover (see the module docs of `unix.rs`).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_live_socket_is_never_removed_even_with_a_full_queue() {
    let place = Place::new("lv");
    mkdir(&place.folder(), 0o700);
    // A listener of this account that never accepts, with a queue of one.
    let squatter = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    // SAFETY: plain call on a valid listening socket. Linux lets `listen` change the length of
    // the queue.
    assert_eq!(unsafe { libc::listen(squatter.as_raw_fd(), 1) }, 0);
    let before = fs::symlink_metadata(place.socket()).unwrap();
    assert_eq!(probe(&place.socket()), Probe::Live);
    // Fill its queue, so that a blocking connect would wait forever.
    let mut queued = Vec::new();
    loop {
        match UnixStream::connect(place.socket()).await {
            Ok(stream) => queued.push(stream),
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => break,
            Err(e) => panic!("{e}"),
        }
        assert!(queued.len() < 100, "the queue doesn't fill");
    }
    assert_eq!(probe(&place.socket()), Probe::Live);
    // A client sees "busy" until its deadline.
    let target = place.target();
    let end = Instant::now() + ms(200);
    let busy = connect(&target, Lane::LockNow, end).await.err();
    assert_eq!(busy, Some(ConnectError::Busy));
    let result = tokio::task::spawn_blocking({
        let (data, base) = (place.data.clone(), place.base.clone());
        move || AdminListener::bind_in(&data, &process(), base).err()
    });
    let result = timeout(LIMIT, result).await.expect("bind waited").unwrap();
    assert_eq!(result, Some(BindError::NameInUse(libc::EADDRINUSE as u32)));
    let after = fs::symlink_metadata(place.socket()).unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&before),
        std::os::unix::fs::MetadataExt::ino(&after)
    );
    drop((squatter, queued));
}

/// macOS, for the owner (Mac checklist ③, design S6 ④; docs/MACOS-ko.md): what a live socket
/// with a full queue looks like on this Mac. It prints what it sees and asserts only that nothing
/// waits for ever. Expected from the macOS documentation (not verified): the connect that finds
/// the queue full is refused with `ECONNREFUSED`, the probe then says `Leftover`, and a bind over
/// it removes the live socket (the limit in the module text of `unix.rs`). Run:
/// `cargo test -p bridge-admin --lib a_full_queue_on_this_mac -- --ignored --nocapture`
#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "a diagnostic for the owner's Mac: it prints what it sees"]
async fn a_full_queue_on_this_mac() {
    use std::os::unix::fs::MetadataExt;
    let place = Place::new("fq");
    mkdir(&place.folder(), 0o700);
    // A listener of this account that never accepts, with a queue of one.
    let squatter = std::os::unix::net::UnixListener::bind(place.socket()).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&squatter);
    // SAFETY: plain call on a valid listening socket.
    assert_eq!(unsafe { libc::listen(fd, 1) }, 0);
    let before = fs::symlink_metadata(place.socket()).unwrap().ino();
    eprintln!("empty queue: probe = {:?}", probe(&place.socket()));
    let mut queued = Vec::new();
    let why = loop {
        match timeout(ms(500), tokio::net::UnixStream::connect(place.socket())).await {
            Ok(Ok(stream)) => queued.push(stream),
            Ok(Err(e)) => break format!("refused: {e} (errno {:?})", e.raw_os_error()),
            Err(_) => break "a connect waited 500 ms".to_owned(),
        }
        if queued.len() >= 200 {
            break "200 connections queued without a refusal".to_owned();
        }
    };
    eprintln!("after {} queued connections: {why}", queued.len());
    eprintln!("full queue: probe = {:?}", probe(&place.socket()));
    let target = place.target();
    let client = connect(&target, Lane::LockNow, Instant::now() + ms(200))
        .await
        .err();
    eprintln!("a client now gets: {client:?}");
    let result = tokio::task::spawn_blocking({
        let (data, base) = (place.data.clone(), place.base.clone());
        move || AdminListener::bind_in(&data, &process(), base).err()
    });
    let result = timeout(LIMIT, result).await.expect("bind waited").unwrap();
    eprintln!("a bind over it gives: {result:?} (None: it bound)");
    let after = fs::symlink_metadata(place.socket()).map(|m| m.ino());
    eprintln!(
        "the live socket afterwards: {}",
        if after.as_ref().ok() == Some(&before) {
            "kept"
        } else {
            "REMOVED or replaced"
        }
    );
    drop((squatter, queued));
}

#[tokio::test]
async fn a_replaced_socket_is_lost_for_good_and_never_removed() {
    let place = Place::new("rp");
    let listener = place.bind().unwrap();
    let monitor = listener.monitor();
    let health = monitor.health().await;
    assert!(health.is_healthy(), "{health:?}");
    assert_eq!(health.listening, PIPE_INSTANCES);
    assert_eq!(listener.usable_instances(), PIPE_INSTANCES);

    fs::remove_file(place.socket()).unwrap();
    fs::write(place.socket(), b"someone else's").unwrap();
    let health = monitor.health().await;
    assert_eq!(health.lost_for_good(), PIPE_INSTANCES, "{health:?}");
    assert_eq!(health.recovery(), super::super::Recovery::OnlyRestart);
    assert!(health.cannot_serve_new_clients());
    assert_eq!(listener.usable_instances(), 0);

    drop(listener);
    assert_eq!(fs::read(place.socket()).unwrap(), b"someone else's");
    let health = monitor.health().await;
    assert_eq!(health.io_thread, ThreadHealth::Dead);
    assert_eq!(health.closed, PIPE_INSTANCES);
}

#[tokio::test]
async fn the_folders_must_be_private_and_are_never_repaired() {
    let place = Place::new("fd");
    let target = place.target();
    let refused = |p| Some(BindError::Target(TargetError::RuntimeDir(p)));
    let untrusted = |p| {
        Some(ConnectError::UntrustedServer(
            UntrustedReason::UnsafeFolder(p),
        ))
    };

    // The per-user folder.
    set_mode(&place.base, 0o750);
    assert_eq!(
        place.bind().err(),
        refused(FolderProblem::NotPrivate(0o750))
    );
    assert_eq!(
        connect_error(&target).await,
        untrusted(FolderProblem::NotPrivate(0o750))
    );
    assert_eq!(mode_of(&place.base), 0o750);
    assert!(
        !place.folder().exists(),
        "made a folder in a loose per-user folder"
    );
    set_mode(&place.base, 0o700);

    // Its `agettalk` folder: loose, a link, or not a folder.
    mkdir(&place.folder(), 0o711);
    assert_eq!(
        place.bind().err(),
        refused(FolderProblem::NotPrivate(0o711))
    );
    assert_eq!(
        connect_error(&target).await,
        untrusted(FolderProblem::NotPrivate(0o711))
    );
    assert_eq!(mode_of(&place.folder()), 0o711);
    fs::remove_dir(place.folder()).unwrap();

    let private = place.root.join("private");
    mkdir(&private, 0o700);
    symlink(&private, place.folder()).unwrap();
    assert_eq!(place.bind().err(), refused(FolderProblem::Link));
    assert_eq!(connect_error(&target).await, untrusted(FolderProblem::Link));
    assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
    fs::remove_file(place.folder()).unwrap();

    fs::write(place.folder(), b"").unwrap();
    assert_eq!(place.bind().err(), refused(FolderProblem::NotAFolder));
    fs::remove_file(place.folder()).unwrap();

    // The per-user folder through a link, missing, or not absolute.
    let link = place.root.join("run-link");
    symlink(&place.base, &link).unwrap();
    let through_link = AdminListener::bind_in(&place.data, &process(), link.clone()).err();
    assert_eq!(through_link, refused(FolderProblem::Link));
    let missing = place.root.join("missing");
    let result = AdminListener::bind_in(&place.data, &process(), missing.clone()).err();
    assert_eq!(result, refused(FolderProblem::Os(libc::ENOENT)));
    let target = AdminTarget::in_base(&place.data, &process(), missing).unwrap();
    let result = connect_error(&target).await;
    assert_eq!(result, Some(ConnectError::Unreachable(libc::ENOENT as u32)));
    let relative = AdminListener::bind_in(&place.data, &process(), "run".into()).err();
    assert_eq!(relative, refused(FolderProblem::NotAbsolute));

    // Linux: only an absolute $XDG_RUNTIME_DIR, and nothing instead of a missing one.
    assert_eq!(linux_base(None), Err(FolderProblem::NotSet));
    assert_eq!(linux_base(Some("".into())), Err(FolderProblem::NotSet));
    assert_eq!(
        linux_base(Some("run/user".into())),
        Err(FolderProblem::NotAbsolute)
    );
    assert_eq!(
        linux_base(Some("/run/user/1000".into())),
        Ok("/run/user/1000".into())
    );
}

/// S6 review F3, macOS only (compile-checked, not run yet: the Mac checklist in unix-bridge.md):
/// an extended ACL on the socket's folder lets others in whatever the mode says, so it is refused
/// on both sides, and left as it is.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_folder_with_an_extended_acl_is_refused() {
    let place = Place::new("acl");
    mkdir(&place.folder(), 0o700);
    let added = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone allow list"])
        .arg(place.folder())
        .status()
        .unwrap();
    assert!(added.success());
    assert_eq!(
        place.bind().err(),
        Some(BindError::Target(TargetError::RuntimeDir(
            FolderProblem::ExtendedAcl
        )))
    );
    assert_eq!(
        connect_error(&place.target()).await,
        Some(ConnectError::UntrustedServer(
            UntrustedReason::UnsafeFolder(FolderProblem::ExtendedAcl)
        ))
    );
}

/// The folders that the container's root made for bridge-os (`AGETTALK_OS_FIXTURES`): another
/// account's, root's and a shared folder are refused as the per-user folder; a private folder of
/// this account inside root's sticky folder (like one in `/tmp`) is fine.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn per_user_folders_of_other_accounts_are_refused() {
    const TEST: &str = "per_user_folders_of_other_accounts_are_refused";
    let (Some(fixtures), Some(other)) = (
        std::env::var_os("AGETTALK_OS_FIXTURES"),
        std::env::var_os("AGETTALK_OS_OTHER_UID"),
    ) else {
        return skipped(
            TEST,
            "AGETTALK_OS_FIXTURES or AGETTALK_OS_OTHER_UID is not set",
        );
    };
    let fixtures = PathBuf::from(fixtures);
    let other: u32 = other.to_str().unwrap().parse().unwrap();
    let place = Place::new("fx");
    let bind = |base: &str| AdminListener::bind_in(&place.data, &process(), fixtures.join(base));
    let refused = |p| Some(BindError::Target(TargetError::RuntimeDir(p)));
    for (base, problem) in [
        ("foreign-0755", FolderProblem::Owner(other)),
        ("foreign-sticky", FolderProblem::Owner(other)),
        ("foreign-private", FolderProblem::Os(libc::EACCES)),
        ("root-0755", FolderProblem::Owner(0)),
        ("root-sticky", FolderProblem::Owner(0)),
        ("root-other-w", FolderProblem::NotPrivate(0o777)),
        // A private folder of this account below another account's.
        ("foreign-0755/mine", FolderProblem::Owner(other)),
    ] {
        assert_eq!(bind(base).err(), refused(problem), "{base}");
    }
    let listener = bind("root-sticky/mine").unwrap();
    drop(listener);
    fs::remove_dir(fixtures.join("root-sticky/mine").join(FOLDER)).unwrap();
}

// ---------------------------------------------------------------------------
// Peer checks
// ---------------------------------------------------------------------------

/// Each check of the client on its own, then together. The client writes only after
/// `connect_in` returned a stream.
#[tokio::test]
async fn the_client_checks_the_socket_owner_and_the_server_uid_before_writing() {
    let place = Place::new("cc");
    let mut listener = place.bind().unwrap();
    let folder = open_folder(&place.base, me(), false).unwrap();
    let name = place.name();
    let other = me() + 1;
    let wrong_owner = Some(ConnectError::UntrustedServer(UntrustedReason::WrongOwner));

    // Who owns the socket.
    assert_eq!(check_socket(&folder, &name, other).err(), wrong_owner);
    assert_eq!(check_socket(&folder, &name, me()).err(), None);
    // Who listens on it.
    let stream = UnixStream::connect(place.socket()).await.unwrap();
    assert_eq!(verify_server(&stream, other).err(), wrong_owner);
    assert_eq!(verify_server(&stream, me()).err(), None);
    drop(stream);
    // The server got nothing from that connection.
    let mut pending = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    let raw = &mut pending.io.stream_mut().unwrap().stream;
    let mut buf = [0u8; 8];
    assert_eq!(
        timeout(LIMIT, raw.read(&mut buf)).await.unwrap().unwrap(),
        0
    );
    drop(pending);

    // Together.
    let end = Instant::now() + LIMIT;
    assert_eq!(
        connect_in(&folder, &name, other, end).await.err(),
        wrong_owner
    );
    assert!(connect_in(&folder, &name, me(), end).await.is_ok());
}

/// The server's check on its own: a client of "another uid" (the listener is told to expect
/// one) is refused before anything is read, and gets no reply. The control gets through.
#[tokio::test]
async fn the_server_refuses_another_uid_before_reading() {
    let place = Place::new("sv");
    let mut listener = place.bind().unwrap();
    let path = place.socket();
    for (expected, refused) in [(me() + 1, true), (me(), false)] {
        listener.uid = expected;
        let client = tokio::spawn({
            let path = path.clone();
            async move {
                let mut stream = UnixStream::connect(path).await.unwrap();
                // A refusal can come before this write (broken pipe) or after it, and a
                // server that closes with unread bytes makes the read an error.
                let _ = stream.write_all(&frame_bytes(LOCK_NOW)).await;
                let mut reply = Vec::new();
                let _ = timeout(LIMIT, stream.read_to_end(&mut reply)).await;
                reply
            }
        });
        let pending = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let checked = pending.verify_after_first_read().await;
        if refused {
            let e = checked.unwrap_err();
            assert!(
                matches!(e, PeerError::Refused(PeerRefusal::WrongUser)),
                "{e:?}"
            );
            assert_eq!(
                timeout(LIMIT, client).await.unwrap().unwrap(),
                Vec::<u8>::new()
            );
        } else {
            let first = checked.unwrap();
            assert!(
                matches!(first.frame(), Ok(FirstFrame::LockNow(_))),
                "{first:?}"
            );
            assert_eq!(first.peer(), PeerInfo { session_id: None });
            drop(first);
            drop(timeout(LIMIT, client).await.unwrap().unwrap());
        }
    }
    assert_eq!(evaluate_peer(0, 1000), Err(PeerRefusal::WrongUser));
    assert_eq!(evaluate_peer(1000, 1000), Ok(()));
}

// ---------------------------------------------------------------------------
// Capacity and health
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sixteen_connections_at_most_and_a_lock_now_fits_beside_fifteen() {
    let place = Place::new("cap");
    let mut listener = place.bind().unwrap();
    let monitor = listener.monitor();
    let path = place.socket();
    let mut clients = Vec::new();
    let mut held = Vec::new();
    for _ in 0..PIPE_INSTANCES {
        clients.push(UnixStream::connect(&path).await.unwrap());
        held.push(timeout(LIMIT, listener.accept()).await.unwrap().unwrap());
    }
    let health = monitor.health().await;
    assert_eq!((health.in_use, health.listening), (PIPE_INSTANCES, 0));
    assert!(health.cannot_serve_new_clients() && health.lost_for_good() == 0);

    // The 17th connects (it waits in the kernel's queue) but isn't accepted.
    clients.push(UnixStream::connect(&path).await.unwrap());
    assert!(timeout(ms(300), listener.accept()).await.is_err());
    // A connection ends: the 17th gets its place.
    held.pop();
    held.push(timeout(LIMIT, listener.accept()).await.unwrap().unwrap());
    assert_eq!(monitor.health().await.in_use, PIPE_INSTANCES);

    // With 15 places taken, a LockNow still gets through.
    held.truncate(PIPE_INSTANCES - 1);
    let health = monitor.health().await;
    assert_eq!((health.in_use, health.listening), (PIPE_INSTANCES - 1, 1));
    let server = tokio::spawn(serve(listener, 1));
    let result = lock_now(&place.target(), LIMIT).await;
    assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    let listener = timeout(LIMIT, server).await.unwrap().unwrap();
    drop((held, clients));
    let end = Instant::now() + LIMIT;
    while monitor.health().await.in_use != 0 {
        assert!(Instant::now() < end, "places weren't freed");
        tokio::time::sleep(ms(10)).await;
    }
    drop(listener);
}

/// S6 review F5: a client that connected while it waited in the queue, wrote its whole frame and
/// closed, before the server accepted it, still has its frame read (a LockNow is not lost
/// because its client gave up). Once with free places, once with every place held first.
#[tokio::test]
async fn a_frame_written_and_closed_before_accept_is_still_read() {
    async fn send_and_close(path: &Path) {
        let mut client = UnixStream::connect(path).await.unwrap();
        client.write_all(&frame_bytes(LOCK_NOW)).await.unwrap();
        drop(client);
    }
    async fn read_lock_now(pending: PendingConn) {
        let first = pending.verify_after_first_read().await.unwrap();
        assert!(
            matches!(first.frame(), Ok(FirstFrame::LockNow(_))),
            "{first:?}"
        );
    }
    let place = Place::new("wc");
    let mut listener = place.bind().unwrap();
    let path = place.socket();

    send_and_close(&path).await;
    tokio::time::sleep(ms(50)).await;
    read_lock_now(timeout(LIMIT, listener.accept()).await.unwrap().unwrap()).await;

    let mut clients = Vec::new();
    let mut held = Vec::new();
    for _ in 0..PIPE_INSTANCES {
        clients.push(UnixStream::connect(&path).await.unwrap());
        held.push(timeout(LIMIT, listener.accept()).await.unwrap().unwrap());
    }
    send_and_close(&path).await;
    assert!(timeout(ms(300), listener.accept()).await.is_err());
    held.pop();
    read_lock_now(timeout(LIMIT, listener.accept()).await.unwrap().unwrap()).await;
    drop((held, clients));
}

/// S6 review F1 (Linux): the kernel's queue is short, so once it is full a client sees `Busy`
/// at once (and tries again) instead of waiting behind thousands of connections.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_queue_is_short_and_a_full_one_makes_clients_busy() {
    let place = Place::new("bq");
    // Bound and listening, never accepting.
    let listener = place.bind().unwrap();
    let backlog = LISTEN_BACKLOG as usize;
    let mut queued = Vec::new();
    loop {
        match UnixStream::connect(place.socket()).await {
            Ok(stream) => queued.push(stream),
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => break,
            Err(e) => panic!("{e}"),
        }
        assert!(
            queued.len() <= backlog + 1,
            "the queue is longer than {backlog}"
        );
    }
    // Linux takes one more than the length it was given.
    assert!(queued.len() >= backlog, "{}", queued.len());
    let end = Instant::now() + ms(200);
    let busy = connect(&place.target(), Lane::LockNow, end).await.err();
    assert_eq!(busy, Some(ConnectError::Busy));
    drop((queued, listener));
}

// ---------------------------------------------------------------------------
// Client errors, names, random bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn without_a_daemon_nothing_is_reachable() {
    let place = Place::new("un");
    let target = place.target();
    let unreachable = |code: i32| Some(ConnectError::Unreachable(code as u32));
    // No folder yet.
    assert_eq!(connect_error(&target).await, unreachable(libc::ENOENT));
    // A folder without a socket.
    drop(place.bind().unwrap());
    assert_eq!(connect_error(&target).await, unreachable(libc::ENOENT));
    // A leftover socket.
    drop(std::os::unix::net::UnixListener::bind(place.socket()).unwrap());
    assert_eq!(
        connect_error(&target).await,
        unreachable(libc::ECONNREFUSED)
    );
    // Not a socket.
    fs::remove_file(place.socket()).unwrap();
    fs::write(place.socket(), b"").unwrap();
    assert_eq!(connect_error(&target).await, unreachable(libc::ENOTSOCK));
    // A deadline that has passed.
    let late = connect(&target, Lane::Session, Instant::now()).await.err();
    assert_eq!(late, Some(ConnectError::DeadlinePassed));
}

#[test]
fn every_spelling_of_a_data_folder_has_one_name() {
    let place = Place::new("nm");
    let link = place.root.join("data-link");
    symlink(&place.data, &link).unwrap();
    let dotted = place.root.join("run").join("..").join("data");
    let name = socket_name(&place.data).unwrap();
    assert_eq!(socket_name(&link).unwrap(), name);
    assert_eq!(socket_name(&dotted).unwrap(), name);
    assert_ne!(socket_name(&place.base).unwrap(), name);
    let text = name.to_str().unwrap();
    assert!(
        text.starts_with("admin-") && text.ends_with(".sock"),
        "{text}"
    );

    let missing = socket_name(&place.root.join("missing")).err();
    assert_eq!(missing, Some(TargetError::Directory(libc::ENOENT as u32)));
    let file = place.root.join("file");
    fs::write(&file, b"").unwrap();
    assert_eq!(socket_name(&file).err(), Some(TargetError::Directory(0)));

    // The path must fit a socket address, with its NUL.
    let room = SUN_PATH - 1 - socket_path(Path::new("/"), &name).as_os_str().len();
    let fits = PathBuf::from(format!("/{}", "a".repeat(room - 1)));
    assert_eq!(socket_path(&fits, &name).as_os_str().len(), SUN_PATH - 1);
    assert!(AdminTarget::in_base(&place.data, &process(), fits).is_ok());
    let too_long = PathBuf::from(format!("/{}", "a".repeat(room)));
    let result = AdminTarget::in_base(&place.data, &process(), too_long).err();
    assert_eq!(result, Some(TargetError::PathTooLong));
}

#[test]
fn random_bytes_come_from_the_system() {
    let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
    os_random(&mut a).unwrap();
    os_random(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0; 16]);
}

#[test]
fn the_test_root_must_be_private() {
    let not_set = test_dir::check_root(None).unwrap_err();
    assert!(not_set.contains("is not set"), "{not_set}");
    let place = Place::new("tr");
    assert!(test_dir::check_root(Some(place.base.as_os_str())).is_ok());
    set_mode(&place.base, 0o755);
    let loose = test_dir::check_root(Some(place.base.as_os_str())).unwrap_err();
    assert!(loose.contains("not private"), "{loose}");
    let link = place.root.join("link");
    symlink(&place.data, &link).unwrap();
    assert!(test_dir::check_root(Some(link.as_os_str())).is_err());
    assert!(test_dir::check_root(Some(OsStr::new("relative"))).is_err());
}

// ---------------------------------------------------------------------------
// Another account (scripts/linux-check.sh cross-account)
// ---------------------------------------------------------------------------

pub(crate) fn cross_dir(test: &str) -> Option<PathBuf> {
    let dir = std::env::var_os(CROSS_DIR).map(PathBuf::from);
    if dir.is_none() {
        skipped(
            test,
            "needs a second account: scripts/linux-check.sh cross-account",
        );
    }
    dir
}

/// Waits until `path` exists.
pub(crate) async fn wait_for(path: &Path) {
    let end = Instant::now() + LIMIT;
    while fs::symlink_metadata(path).is_err() {
        assert!(Instant::now() < end, "{} didn't appear", path.display());
        tokio::time::sleep(ms(20)).await;
    }
}

/// A server at `path` that anyone can reach (0666), on a thread of its own: it accepts every
/// client and counts the bytes they send, until `done` exists (or a time limit), then returns
/// the count. The other account's squatter in the cross-account tests.
pub(crate) fn squatter(path: &Path, done: PathBuf) -> std::thread::JoinHandle<usize> {
    let squatter = std::os::unix::net::UnixListener::bind(path).unwrap();
    set_mode(path, 0o666);
    squatter.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut received = 0usize;
        let mut streams = Vec::new();
        let end = std::time::Instant::now() + LIMIT * 2;
        while !done.exists() && std::time::Instant::now() < end {
            if let Ok((stream, _)) = squatter.accept() {
                stream.set_nonblocking(true).unwrap();
                streams.push(stream);
            }
            for stream in &mut streams {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf) {
                    received += n;
                }
            }
            std::thread::sleep(ms(10));
        }
        // Whatever arrived last.
        std::thread::sleep(ms(100));
        for stream in &mut streams {
            let mut buf = [0u8; 256];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                received += n;
            }
        }
        received
    })
}

/// This account (uid 1000) in `cross_account_*`. The other account runs
/// [`cross_account_other_side`] at the same time.
#[tokio::test]
async fn cross_account_owner_side() {
    let Some(shared) = cross_dir("cross_account_owner_side") else {
        return;
    };
    // 1. A private daemon of this account: the other account can't even reach its socket.
    let place = Place::new("xo");
    let private = place.bind().unwrap();
    fs::write(
        shared.join("owner-private-path"),
        format!("{}\n{}", place.socket().display(), place.base.display()),
    )
    .unwrap();

    // 2. A socket the other account can reach (only in this test: 0666 in a shared folder). Its
    //    client is refused before anything is read.
    let folder = Dir::open_checked(&shared, me()).unwrap();
    let mut open = AdminListener::listen_in(folder, "owner.sock".into(), me(), 0o666).unwrap();
    let pending = timeout(LIMIT, open.accept()).await.unwrap().unwrap();
    let e = pending.verify_after_first_read().await.unwrap_err();
    assert!(
        matches!(e, PeerError::Refused(PeerRefusal::WrongUser)),
        "{e:?}"
    );

    // 3. The other account's server, in the shared folder. This client refuses it before
    //    writing: by the socket's owner, and by the server's uid on its own.
    let other = shared.join("other.sock");
    wait_for(&other).await;
    let folder = Dir::open_checked(&shared, me()).unwrap();
    let end = Instant::now() + LIMIT;
    let result = connect_in(&folder, OsStr::new("other.sock"), me(), end)
        .await
        .err();
    let wrong_owner = Some(ConnectError::UntrustedServer(UntrustedReason::WrongOwner));
    assert_eq!(result, wrong_owner);
    let stream = UnixStream::connect(&other).await.unwrap();
    assert_eq!(verify_server(&stream, me()).err(), wrong_owner);
    drop(stream);
    fs::write(shared.join("owner-done"), b"").unwrap();

    // The other side reports what its server received: nothing.
    let result = shared.join("other-result");
    wait_for(&result).await;
    tokio::time::sleep(ms(50)).await;
    assert_eq!(fs::read_to_string(result).unwrap().trim(), "received 0");
    drop((open, private));
}

/// The other account (uid 1001). See [`cross_account_owner_side`].
#[tokio::test]
async fn cross_account_other_side() {
    let Some(shared) = cross_dir("cross_account_other_side") else {
        return;
    };
    assert_ne!(me(), 1000, "run this one as the other account");
    // A squatting server that anyone can reach. It counts what it receives.
    let counting = squatter(&shared.join("other.sock"), shared.join("owner-done"));

    // The owner's open socket: this frame is refused unread, with no reply.
    let owner = shared.join("owner.sock");
    wait_for(&owner).await;
    let mut stream = UnixStream::connect(&owner).await.unwrap();
    stream.write_all(&frame_bytes(LOCK_NOW)).await.unwrap();
    let mut reply = Vec::new();
    let _ = timeout(LIMIT, stream.read_to_end(&mut reply)).await;
    assert_eq!(reply, Vec::<u8>::new());

    // The owner's private daemon can't be reached: not the socket, not its folder.
    let paths = shared.join("owner-private-path");
    wait_for(&paths).await;
    let paths = fs::read_to_string(paths).unwrap();
    let (socket, base) = paths.split_once('\n').unwrap();
    let e = std::os::unix::net::UnixStream::connect(socket).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    let target = AdminTarget {
        base: base.into(),
        name: Path::new(socket).file_name().unwrap().to_owned(),
        uid: me(),
    };
    // The walk stops at the owner's private test root, which isn't this account's.
    let result = connect_error(&target).await;
    let foreign = UntrustedReason::UnsafeFolder(FolderProblem::Owner(1000));
    assert_eq!(result, Some(ConnectError::UntrustedServer(foreign)));
    // Nor can this account bind or squat there.
    let foreign = Path::new(socket).with_file_name("squat.sock");
    let e = std::os::unix::net::UnixListener::bind(&foreign).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");

    let received = counting.join().unwrap();
    let mut file = fs::File::create(shared.join("other-result")).unwrap();
    write!(file, "received {received}").unwrap();
}
