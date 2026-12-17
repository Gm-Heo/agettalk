//! Opt-in: starts the real system Edge headless. Run once by hand:
//! `cargo test -j 1 -p bridge-browser --test edge_live -- --ignored`
//!
//! The profile folder is made under Cargo's per-target temporary folder (on the drive of the
//! target folder) and removed at the end.

use std::time::Duration;

use bridge_browser::cdp::Session;
use bridge_browser::launch::{self, LaunchOptions, UaOverride};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge; run by hand with --ignored"]
async fn system_edge_headless_screenshot() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("edge-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let edge = launch::find_system_edge().expect("system Edge");
    eprintln!("edge: {}", edge.path().display());
    let mut browser = launch::launch(edge, &LaunchOptions::new(dir.clone()))
        .await
        .expect("launch");
    let mut events = browser.take_events().unwrap();
    let v = browser.version().clone();
    eprintln!("product {} protocol {}", v.product, v.protocol_version);
    assert!(launch::parse_major(&v.product).unwrap() >= launch::MIN_MAJOR);

    let conn = browser.connection().clone();
    let ctx = conn.create_browser_context().await.unwrap();
    let target = conn.create_target(&ctx, "about:blank").await.unwrap();
    let session = Session::new(conn.clone(), conn.attach_to_target(&target).await.unwrap());
    session.enable_page_and_runtime().await.unwrap();
    session
        .set_user_agent(&UaOverride::from_version(&v).unwrap())
        .await
        .unwrap();

    session
        .navigate("data:text/html,<title>t</title><h1 style='font:40px sans-serif'>agettalk</h1>")
        .await
        .unwrap();
    // Wait for the load event of this session.
    let sid = session.id().to_owned();
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(e) = events.recv().await {
            if e.method == "Page.loadEventFired" && e.session_id.as_deref() == Some(&sid) {
                return;
            }
        }
        panic!("event stream ended");
    })
    .await
    .expect("load event");

    let ua = session.evaluate("navigator.userAgent").await.unwrap();
    let ua = ua.as_str().unwrap().to_owned();
    eprintln!("page UA: {ua}");
    assert!(!ua.contains("Headless"), "{ua}");
    let title = session.evaluate("document.title").await.unwrap();
    assert_eq!(title, "t");

    let jpeg = session.screenshot(Some(70)).await.unwrap();
    assert!(jpeg.len() > 1000, "{}", jpeg.len());
    assert_eq!(&jpeg[..2], &[0xff, 0xd8], "JPEG magic");
    let png = session.screenshot(None).await.unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");

    conn.dispose_browser_context(&ctx).await.unwrap();
    let pid = browser.pid();
    browser.shutdown(Duration::from_secs(5)).await;
    eprintln!("edge {pid} shut down");

    // Edge may hold files a moment after exit.
    for _ in 0..50 {
        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Dropping the handle without a clean shutdown kills the whole tree (Job Object on Windows,
/// process group on Unix).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge; run by hand with --ignored"]
async fn dropping_the_browser_kills_it() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("edge-drop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let edge = launch::find_system_edge().expect("system Edge");
    let browser = launch::launch(edge, &LaunchOptions::new(dir.clone()))
        .await
        .expect("launch");
    let pid = browser.pid();
    drop(browser);
    #[cfg(windows)]
    {
        // The pid must be gone within a few seconds.
        let mut gone = false;
        for _ in 0..50 {
            let out = std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output()
                .unwrap();
            if !String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()) {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "edge {pid} still running");
    }
    for _ in 0..50 {
        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A visible (headed) start: no window until a context opens one, and the browser keeps
/// running when that window is closed (what happens when the owner closes it by hand), so the
/// manager's other contexts and their logins stay. Only `about:blank`, no site is loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge with a visible window; run by hand with --ignored"]
async fn system_edge_headed_survives_its_last_window() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("edge-headed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let edge = launch::find_system_edge().expect("system Edge");
    let mut opts = LaunchOptions::new(dir.clone());
    opts.headed = true;
    let browser = launch::launch(edge, &opts).await.expect("headed launch");
    let conn = browser.connection().clone();
    let ua = browser.version().user_agent.clone();
    assert!(!ua.contains("Headless"), "{ua}");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!browser.has_exited(), "alive with no window");

    let ctx = conn.create_browser_context().await.unwrap();
    let first = conn.create_target(&ctx, "about:blank").await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    // The window goes, as when the owner closes it.
    conn.close_target(&first).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!browser.has_exited(), "the browser outlives its last window");
    conn.browser_version(Duration::from_secs(5))
        .await
        .expect("still answers");
    // The same context opens a new window (its cookies would still be there).
    let again = conn.create_target(&ctx, "about:blank").await.unwrap();
    assert!(!again.is_empty());

    conn.dispose_browser_context(&ctx).await.unwrap();
    browser.shutdown(Duration::from_secs(5)).await;
    for _ in 0..50 {
        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
