//! The unlock socket in this account's `$XDG_RUNTIME_DIR` (the container of
//! scripts/linux-check.sh sets it). The account checks against a second uid are the same code as
//! the admin socket's (`transport::unix`), whose cross-account tests cover them; here the kernel
//! already keeps every other account out of the private folder.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::time::timeout;

use super::*;
use crate::process_token::check_current_process;
use crate::transport::UntrustedReason;
use crate::transport::unix::tests::{LIMIT, cross_dir, me, ms, squatter, wait_for};

/// A data directory path of its own for each test. It need not exist: the name then comes from
/// the path as written.
fn data_dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    PathBuf::from(format!(
        "/nonexistent/agettalk-unlock-test-{}-{}/data",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

fn process() -> AllowedProcess {
    check_current_process().unwrap()
}

#[test]
fn the_name_depends_on_the_data_directory_only() {
    let a = socket_name(Path::new("/x/agettalk"));
    assert_eq!(a, socket_name(Path::new("/x/agettalk/")));
    assert_ne!(a, socket_name(Path::new("/x/agettalk2")));
    let text = a.to_str().unwrap();
    assert!(
        text.starts_with("unlock-") && text.ends_with(".sock"),
        "{text}"
    );
    assert_eq!(text.len(), "unlock-".len() + 16 + ".sock".len());
    for r in [
        Reply::Unlocked,
        Reply::Rejected,
        Reply::BadRequest,
        Reply::Failed,
    ] {
        assert_eq!(Reply::from_byte(r.byte()), Some(r));
    }
    assert_eq!(Reply::from_byte(4), None);
}

/// A wrong passphrase, then the right one, each on its own connection; the socket is 0600, and
/// gone once the listener is dropped.
#[tokio::test]
async fn a_passphrase_goes_to_the_waiting_bridge_and_back() {
    let dir = data_dir();
    let p = process();
    assert_eq!(
        send_passphrase(&dir, &p, b"x", LIMIT).await,
        Err(SendError::NotWaiting)
    );
    assert!(!is_waiting(&dir, &p));
    let listener = UnlockListener::bind(&dir, &p).unwrap();
    let path = listener.path();
    let mode = std::fs::symlink_metadata(&path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(is_waiting(&dir, &p));
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        for reply in [Reply::Rejected, Reply::Unlocked] {
            let Accepted::Client(mut conn) = listener.accept().await.unwrap() else {
                panic!("refused a client of this account");
            };
            let pass = conn.read_passphrase().await.unwrap();
            seen.push(String::from_utf8(pass.to_vec()).unwrap());
            conn.reply(reply).await;
        }
        seen
    });
    let p2 = process();
    assert_eq!(
        send_passphrase(&dir, &p2, b"wrong one", LIMIT).await,
        Ok(Reply::Rejected)
    );
    assert_eq!(
        send_passphrase(&dir, &p2, "맞는 비밀번호".as_bytes(), LIMIT).await,
        Ok(Reply::Unlocked)
    );
    assert_eq!(server.await.unwrap(), ["wrong one", "맞는 비밀번호"]);
    assert!(
        !path.exists(),
        "the socket must be removed with the listener"
    );
    assert!(!is_waiting(&dir, &p));
}

/// `status`'s check: a socket that nothing listens on (a Bridge killed while it waited) is not
/// a waiting Bridge, though it is still this account's socket.
#[tokio::test]
async fn a_leftover_unlock_socket_is_not_a_waiting_bridge() {
    let dir = data_dir();
    let p = process();
    let listener = UnlockListener::bind(&dir, &p).unwrap();
    let path = listener.path();
    assert!(is_waiting(&dir, &p) && is_waiting_now(&dir, &p));
    drop(listener);
    assert!(!is_waiting_now(&dir, &p));
    let leftover = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(leftover);
    assert!(path.exists());
    assert!(is_waiting(&dir, &p));
    assert!(!is_waiting_now(&dir, &p));
    std::fs::remove_file(&path).unwrap();
}

/// S7 review: a second start for the same data directory never touches the first one's live
/// socket. It gets `AlreadyWaiting` while the first holds the lock (also over a leftover socket
/// that both could otherwise have judged), and binds normally once the first is gone. Another
/// data directory is not held up.
#[tokio::test]
async fn a_second_waiting_bridge_is_refused_and_the_first_stays_reachable() {
    let dir = data_dir();
    let p = process();
    let first = UnlockListener::bind(&dir, &p).unwrap();
    let path = first.path();
    assert!(matches!(
        UnlockListener::bind(&dir, &p),
        Err(UnlockError::AlreadyWaiting)
    ));
    assert!(path.exists(), "the first one's socket is still there");
    assert!(is_waiting_now(&dir, &p), "and still reachable");
    let lock = path.with_extension("lock");
    let mode = std::fs::symlink_metadata(&lock)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let other = UnlockListener::bind(&data_dir(), &p).unwrap();
    drop(other);
    // A leftover from a killed one: the next start removes it, under the lock.
    drop(first);
    let leftover = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(leftover);
    let again = UnlockListener::bind(&dir, &p).unwrap();
    assert!(matches!(
        UnlockListener::bind(&dir, &p),
        Err(UnlockError::AlreadyWaiting)
    ));
    drop(again);
    assert!(lock.exists(), "the lock file is never removed");
}

/// S7 review: `unlock-keys`'s check before the question tells "nobody waits" from "the folder
/// can't be trusted", which must be code 5 and not "no Bridge waiting".
#[tokio::test]
async fn the_check_before_the_question_names_an_untrusted_folder() {
    let dir = data_dir();
    let p = process();
    assert_eq!(check_waiting(&dir, &p), Err(SendError::NotWaiting));
    let listener = UnlockListener::bind(&dir, &p).unwrap();
    assert_eq!(check_waiting(&dir, &p), Ok(()));
    drop(listener);
    let uid = me();
    let not_set = check_waiting_in(Err(FolderProblem::NotSet), &dir, uid);
    assert!(
        matches!(not_set, Err(SendError::Untrusted(_))),
        "{not_set:?}"
    );
    // A runtime folder that others may read: refused before the socket is looked at.
    let root = PathBuf::from(std::env::var_os("AGETTALK_TEST_ROOT").unwrap())
        .join(format!("unlock-loose-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    let loose = check_waiting_in(Ok(root.clone()), &dir, uid);
    std::fs::remove_dir(&root).unwrap();
    assert!(
        matches!(
            loose,
            Err(SendError::Untrusted(ConnectError::UntrustedServer(
                UntrustedReason::UnsafeFolder(FolderProblem::NotPrivate(_))
            )))
        ),
        "{loose:?}"
    );
}

#[tokio::test]
async fn nothing_is_sent_that_breaks_the_length_rule() {
    let dir = data_dir();
    let p = process();
    let _listener = UnlockListener::bind(&dir, &p).unwrap();
    for bad in [Vec::new(), vec![b'a'; MAX_PASSPHRASE + 1]] {
        assert_eq!(
            send_passphrase(&dir, &p, &bad, LIMIT).await,
            Err(SendError::BadLength)
        );
    }
}

/// Wrong magic, a zero or too large length, and a client that sends nothing or too little: no
/// passphrase comes out of any of them.
#[tokio::test]
async fn malformed_and_slow_requests_give_no_passphrase() {
    let dir = data_dir();
    let p = process();
    let listener = UnlockListener::bind(&dir, &p).unwrap();
    let path = listener.path();
    let mut long = MAGIC.to_vec();
    long.extend_from_slice(&((MAX_PASSPHRASE + 1) as u16).to_le_bytes());
    let cases: [(Vec<u8>, RequestError); 4] = [
        (b"AGTUNL02\x01\x00x".to_vec(), RequestError::Malformed),
        ([&MAGIC[..], &[0, 0]].concat(), RequestError::Malformed),
        (long, RequestError::Malformed),
        ([&MAGIC[..], &[5, 0], b"abc"].concat(), RequestError::Closed),
    ];
    for (bytes, want) in cases {
        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(&bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let Accepted::Client(mut conn) = listener.accept().await.unwrap() else {
            panic!("refused");
        };
        assert_eq!(conn.read_passphrase().await.unwrap_err(), want, "{bytes:?}");
    }
}

// ---------------------------------------------------------------------------
// Another account (scripts/linux-check.sh cross-account)
// ---------------------------------------------------------------------------

/// The data directory both sides name, so that they agree on the socket's name.
const CROSS_DATA_DIR: &str = "/nonexistent/agettalk-cross-unlock/data";

/// This account (uid 1000). [`cross_account_unlock_other_side`] runs at the same time as uid
/// 1001. The passphrase never reaches the other account's server, the other account can't reach
/// this account's waiting Bridge, and a client of the other account on a socket it can reach is
/// refused before anything is read.
#[tokio::test]
async fn cross_account_unlock_owner_side() {
    let Some(shared) = cross_dir("cross_account_unlock_owner_side") else {
        return;
    };
    let p = process();
    // 1. A waiting Bridge of this account, in its private runtime folder.
    let private = UnlockListener::bind(Path::new(CROSS_DATA_DIR), &p).unwrap();
    std::fs::write(
        shared.join("unlock-owner-private-path"),
        private.path().as_os_str().as_bytes(),
    )
    .unwrap();

    // 2. One the other account can reach (only here: 0666 in the shared folder). Its client is
    //    refused, with its uid, before anything is read.
    let folder = Dir::open_checked(&shared, me()).unwrap();
    let open = UnlockListener::listen_in(folder, "owner-unlock.sock".into(), me(), 0o666).unwrap();
    match timeout(LIMIT, open.accept()).await.unwrap().unwrap() {
        Accepted::Refused(Some(uid)) => assert_ne!(uid, me()),
        Accepted::Refused(None) => panic!("the other account's uid was not read"),
        Accepted::Client(_) => panic!("a client of another account was let in"),
    }

    // 3. The other account's server: the passphrase is not sent, by the socket's owner, and by
    //    the server's uid on its own.
    let other = shared.join("other-unlock.sock");
    wait_for(&other).await;
    let folder = Dir::open_checked(&shared, me()).unwrap();
    let end = Instant::now() + LIMIT;
    let wrong_owner = ConnectError::UntrustedServer(UntrustedReason::WrongOwner);
    let sent = send_in(
        &folder,
        OsStr::new("other-unlock.sock"),
        me(),
        b"owner secret",
        end,
    )
    .await;
    assert_eq!(sent, Err(SendError::Untrusted(wrong_owner)));
    let stream = UnixStream::connect(&other).await.unwrap();
    assert_eq!(verify_server(&stream, me()).err(), Some(wrong_owner));
    drop(stream);

    // 4. Nobody reached the private one.
    assert!(timeout(ms(300), private.accept()).await.is_err());
    std::fs::write(shared.join("unlock-owner-done"), b"").unwrap();
    let result = shared.join("unlock-other-result");
    wait_for(&result).await;
    tokio::time::sleep(ms(50)).await;
    assert_eq!(
        std::fs::read_to_string(result).unwrap().trim(),
        "received 0"
    );
    drop((open, private));
}

/// The other account (uid 1001). See [`cross_account_unlock_owner_side`].
#[tokio::test]
async fn cross_account_unlock_other_side() {
    let Some(shared) = cross_dir("cross_account_unlock_other_side") else {
        return;
    };
    assert_ne!(me(), 1000, "run this one as the other account");
    let counting = squatter(
        &shared.join("other-unlock.sock"),
        shared.join("unlock-owner-done"),
    );

    // The owner's open socket: the request is refused unread, with no answer.
    let owner = shared.join("owner-unlock.sock");
    wait_for(&owner).await;
    let mut stream = UnixStream::connect(&owner).await.unwrap();
    let mut request = MAGIC.to_vec();
    request.extend_from_slice(&3u16.to_le_bytes());
    request.extend_from_slice(b"abc");
    // A refusal can come before this write (broken pipe) or after it.
    let _ = stream.write_all(&request).await;
    let mut reply = Vec::new();
    let _ = timeout(LIMIT, stream.read_to_end(&mut reply)).await;
    assert_eq!(reply, Vec::<u8>::new());

    // The owner's waiting Bridge: not the socket, and not through this account's own client,
    // which may not even open the owner's runtime folder ($XDG_RUNTIME_DIR is the owner's here,
    // and it is the folder the walk ends at).
    let path = shared.join("unlock-owner-private-path");
    wait_for(&path).await;
    let socket = std::fs::read_to_string(path).unwrap();
    let e = std::os::unix::net::UnixStream::connect(&socket).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    let sent = send_passphrase(Path::new(CROSS_DATA_DIR), &process(), b"other", LIMIT).await;
    let refused = ConnectError::UntrustedServer(UntrustedReason::AccessDenied);
    assert_eq!(sent, Err(SendError::Untrusted(refused)));
    assert!(!is_waiting(Path::new(CROSS_DATA_DIR), &process()));

    let received = counting.join().unwrap();
    std::fs::write(
        shared.join("unlock-other-result"),
        format!("received {received}"),
    )
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_nothing_times_out() {
    let dir = data_dir();
    let p = process();
    let listener = UnlockListener::bind(&dir, &p).unwrap();
    let _client = UnixStream::connect(listener.path()).await.unwrap();
    let Accepted::Client(mut conn) = listener.accept().await.unwrap() else {
        panic!("refused");
    };
    assert_eq!(
        conn.read_passphrase().await.unwrap_err(),
        RequestError::TimedOut
    );
}
