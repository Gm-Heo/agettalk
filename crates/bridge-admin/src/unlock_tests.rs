//! The unlock socket in this account's `$XDG_RUNTIME_DIR` (the container of
//! scripts/linux-check.sh sets it). The account checks against a second uid are the same code as
//! the admin socket's (`transport::unix`), whose cross-account tests cover them; here the kernel
//! already keeps every other account out of the private folder.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::process_token::check_current_process;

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

const LIMIT: Duration = Duration::from_secs(5);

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
