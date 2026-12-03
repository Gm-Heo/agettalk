//! The daemon's log setup.
//!
//! Some dependencies log whole frames, packets or bodies at debug or trace level: tungstenite
//! writes every WebSocket frame and message (a `secret.submit` carries a password) at trace, and
//! the TLS, HTTP/2, SSH and DB client crates log handshake and packet detail. Those targets are
//! cut off here by a filter of their own, applied after the level filter, so no log level, no
//! `RUST_LOG` and no future env-based filter can bring them back: whatever the first filter
//! allows, this one still refuses them.

use tracing::Subscriber;
use tracing::metadata::LevelFilter;
use tracing_subscriber::filter::{FilterExt, filter_fn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Layer, SubscriberExt};

/// The level the daemon logs at.
pub const LEVEL: LevelFilter = LevelFilter::INFO;

/// Targets (and everything below them) that may log frames, packets or bodies, with the most
/// they may ever log. Matched as `name` or `name::…`.
pub const CAPPED: [(&str, LevelFilter); 15] = [
    // WebSocket frames and messages, including `secret.submit`.
    ("tungstenite", LevelFilter::OFF),
    ("tokio_tungstenite", LevelFilter::OFF),
    ("rustls", LevelFilter::WARN),
    ("tokio_rustls", LevelFilter::WARN),
    ("h2", LevelFilter::WARN),
    ("hyper", LevelFilter::WARN),
    ("hyper_util", LevelFilter::WARN),
    ("axum", LevelFilter::WARN),
    ("tower", LevelFilter::WARN),
    // SSH packets (passwords and key passphrases go through them) and DB protocol detail.
    ("russh", LevelFilter::WARN),
    ("russh_sftp", LevelFilter::WARN),
    ("russh_cryptovec", LevelFilter::WARN),
    ("mysql_async", LevelFilter::WARN),
    ("tokio_postgres", LevelFilter::WARN),
    ("postgres_protocol", LevelFilter::WARN),
];

/// Whether an event of `target` at `level` may be logged at all, whatever the level filter says.
pub fn allowed(target: &str, level: &tracing::Level) -> bool {
    for (name, cap) in CAPPED {
        let under = target
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"));
        if under {
            return cap >= *level;
        }
    }
    true
}

/// The subscriber: `max` as the level filter, then the hard cap on [`CAPPED`] targets.
pub fn subscriber<W>(max: LevelFilter, writer: W) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let cap = filter_fn(|m| allowed(m.target(), m.level())).with_max_level_hint(max);
    tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_target(false)
            .with_writer(writer)
            .with_filter(max.and(cap)),
    )
}

/// Installs the daemon's subscriber (and the `log` bridge, so `log` records pass the same
/// filters). Called once, first thing in `main`.
pub fn init() {
    use tracing_subscriber::util::SubscriberInitExt;
    subscriber(LEVEL, std::io::stdout).init();
}
