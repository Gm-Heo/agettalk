//! The daemon's log filter keeps WebSocket frames out of the log at every level.
//!
//! Its own test binary: it installs the global subscriber (and the `log` bridge) exactly as
//! `main` does, but at TRACE and writing into memory, then sends a `secret.submit` frame through
//! a real tungstenite connection, which logs every frame and message at trace.

use std::io;
use std::sync::{Arc, Mutex};

use bridge_daemon::logging;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tracing::metadata::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

const SECRET: &str = "pw-7f3a9c-never-in-logs";

#[tokio::test]
async fn trace_level_never_logs_a_secret_submit_frame() {
    let capture = Capture::default();
    logging::subscriber(LevelFilter::TRACE, capture.clone())
        .try_init()
        .expect("first subscriber of this test binary");

    let (a, b) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut ws = tokio_tungstenite::accept_async(b).await.unwrap();
        let got = ws.next().await.unwrap().unwrap();
        ws.close(None).await.ok();
        got
    });
    let (mut ws, _) = tokio_tungstenite::client_async("ws://127.0.0.1/v1/ws", a)
        .await
        .unwrap();
    let frame = format!(
        r#"{{"type":"secret.submit","roomId":"r1","field":"dbPassword","value":"{SECRET}"}}"#
    );
    ws.send(Message::text(frame.clone())).await.unwrap();
    let got = server.await.unwrap();
    assert_eq!(got.into_text().unwrap().as_str(), frame);
    ws.close(None).await.ok();

    // The same through `tracing` directly, under the targets tungstenite uses.
    tracing::trace!(target: "tungstenite::protocol", "Received message {frame}");
    tracing::debug!(target: "tokio_tungstenite", "frame {frame}");
    // Trace from the daemon's own code does reach the capture.
    tracing::trace!(target: "bridge_daemon::service", "canary-trace");

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("canary-trace"), "trace is not captured: {log}");
    assert!(!log.contains(SECRET), "a frame reached the log:\n{log}");
    assert!(
        !log.contains("secret.submit"),
        "a frame reached the log:\n{log}"
    );
    assert!(logging::allowed("russh::client", &tracing::Level::WARN));
    assert!(!logging::allowed("rustls::conn", &tracing::Level::DEBUG));
    assert!(!logging::allowed("tungstenite", &tracing::Level::ERROR));
    assert!(logging::allowed("tungstenitex", &tracing::Level::TRACE));
}

/// The production binary installs exactly this capped subscriber, once, at the daemon's level:
/// no other subscriber (an uncapped `fmt().init()`, `set_global_default`, an env filter) is
/// installed anywhere in `main`, so the cap above is what runs in production (S5-2 review #8).
/// With `--log-dir` (B3), the same subscriber writes to the log file instead.
#[test]
fn the_production_binary_installs_the_capped_filter() {
    let main = include_str!("../src/main.rs");
    assert_eq!(main.matches("bridge_daemon::logging::init(").count(), 1);
    assert_eq!(
        main.matches("bridge_daemon::logging::init(log_dir.as_deref());")
            .count(),
        1
    );
    for other in [
        "tracing_subscriber",
        "set_global_default",
        "try_init",
        "EnvFilter",
        "RUST_LOG",
    ] {
        assert!(
            !main.contains(other),
            "main installs or configures logging: {other}"
        );
    }
    let src = include_str!("../src/logging.rs");
    let init = &src[src.find("pub fn init(").expect("logging::init")..];
    let body = &init[..init.find("\n}").expect("end of init")];
    // Standard output, the log file, and standard output again if the file can't be used: each
    // through `subscriber`, and nothing else is installed.
    assert_eq!(
        body.matches("subscriber(LEVEL, std::io::stdout).init();")
            .count(),
        2,
        "init must use the capped subscriber: {body}"
    );
    assert_eq!(body.matches("subscriber(LEVEL, file).init();").count(), 1);
    assert_eq!(body.matches(".init()").count(), 3, "{body}");
    assert!(logging::LEVEL <= LevelFilter::INFO);
    assert_eq!(
        logging::CAPPED[..2],
        [
            ("tungstenite", LevelFilter::OFF),
            ("tokio_tungstenite", LevelFilter::OFF)
        ]
    );
}
