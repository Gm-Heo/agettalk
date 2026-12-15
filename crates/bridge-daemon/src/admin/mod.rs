//! The admin server: the daemon's side of the local admin pipe (design `admin-ipc-and-gui.md`,
//! appendix A30.4; slice 4 of A30.9).
//!
//! - [`start`] / [`start_with_server`]: checks the process token, opens the store, binds the
//!   pipe (on a blocking thread), and only then starts the network and the server. If binding
//!   fails, the store is released and **nothing listens**. Binding is never retried.
//! - `accept`: the accept loop and the first frames (Hello, LockNow, StopGracefully).
//! - `session`: control connections after Hello, and the mapping of every command.
//! - `table`: the operation table, `ended()` on every path, and the wipe timer.
//! - `map`: daemon values and results as wire values, with no wildcard.
//! - `health`: the admin channel's health, reported and logged only (A21).
//! - `limit`: the rate limit of one control connection.
//!
//! # What this never does
//! It never ends the process. A shutdown started over the pipe (`stopGracefully`, `shutdown`)
//! only starts the daemon's graceful shutdown; a forced one only commits through the daemon's
//! gate, and the exit thread (`exit.rs`) ends the process for it. A graceful shutdown, from
//! wherever it came, is ended by `run_to_end` in `main.rs` (A30.5): once the phase is over, it
//! calls [`AdminServer::close_admission`], reads the final state and ends the process with its
//! code. It never ends a forced shutdown.
//!
//! The listener and the sessions stay until the process ends, so the name stays taken. Nothing
//! here locks, unlocks or restarts anything because of the channel's health (A21).

mod accept;
mod ai;
mod browser_sites;
mod config;
mod health;
mod limit;
mod map;
// P3g2: CLI MCP registration; `pub(crate)` so `bridge.rs` can build its `McpRegEnv`.
pub(crate) mod mcp_reg;
// P4e: the AI talk group's schedules on the PC (PROTOCOL §13.6 "admin side").
mod schedule;
mod session;
mod table;

#[cfg(all(test, windows))]
mod tests;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use bridge_admin::process_token::{ProcessRefused, check_current_process};
use bridge_admin::proto::{InstanceId, SafeU64};
use bridge_admin::transport::{AdminListener, BindError, MAX_CONTROL_CONNECTIONS};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub use health::{ChannelProblem, ChannelReport};

use crate::bridge::{Bridge, BridgeHandle, StartError};
use crate::config::{BridgeConfig, ConfigError};

/// Why the admin channel couldn't be opened. Nothing listens then, and the store was released.
#[derive(Debug, thiserror::Error)]
pub enum AdminStartError {
    #[error("this process may not run the bridge: {0}")]
    Process(#[from] ProcessRefused),
    /// Never retried (see `BindError`).
    #[error("the admin channel can't be opened: {0}")]
    Bind(#[from] BindError),
    #[error("the admin channel can't be opened: the thread that creates it failed")]
    BindThread,
    #[error("the admin channel can't be opened: the OS random number generator failed")]
    Random,
}

/// A closure that a test puts in, for the next time its place is reached.
#[cfg(test)]
type TestHook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// Everything the server's tasks share.
pub(crate) struct Shared {
    /// A copy that stops nothing when it is dropped ([`BridgeHandle::shared`]).
    bridge: BridgeHandle,
    /// This daemon run's own ID, from the OS RNG.
    instance: InstanceId,
    table: table::SharedTable,
    /// Places for control connections after Hello.
    sessions: Arc<Semaphore>,
    /// One audit read at a time, held until the read really ends.
    audit: Arc<Semaphore>,
    /// `true` once [`AdminServer::close_admission`] has run.
    closed: RwLock<bool>,
    channel: Mutex<ChannelReport>,
    heartbeat: Mutex<Instant>,
    accept_failed: AtomicBool,
    poison_logged: AtomicBool,
    /// Tests only: runs once right before the next forced commit, after the reply was prepared.
    #[cfg(test)]
    before_commit: TestHook,
    /// Tests only: runs once in `emergencyLock` or `deviceRevoke`, before the table is taken.
    #[cfg(test)]
    before_table: TestHook,
    /// Only tests stop the server.
    stop: CancellationToken,
}

impl Shared {
    /// Held only during a synchronous daemon call. `None` once admission is closed: then
    /// nothing is applied, and the reply is `internal`.
    fn admitted(&self) -> Option<RwLockReadGuard<'_, bool>> {
        let g = self.closed.read().unwrap_or_else(PoisonError::into_inner);
        (!*g).then_some(g)
    }

    /// For a reply that carries no state. `None` once there is none left.
    fn next_seq(&self) -> Option<SafeU64> {
        self.bridge.next_seq().and_then(|s| SafeU64::new(s).ok())
    }

    fn beat(&self) {
        *self
            .heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    fn heartbeat_age(&self, now: Instant) -> Duration {
        let at = *self
            .heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        now.saturating_duration_since(at)
    }

    /// Runs a test's hook once, outside its own mutex.
    #[cfg(test)]
    fn run_test_hook(&self, hook: &TestHook) {
        let hook = hook.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The health check's report, as every state reply carries it (A32).
    fn admin_channel(&self) -> bridge_admin::proto::AdminChannel {
        map::admin_channel(*health::lock(&self.channel))
    }

    fn accept_failed(&self) -> bool {
        self.accept_failed.load(Ordering::Acquire)
    }

    /// Logs a poisoned state once. Locks and revocations go on; states are `internal`.
    fn poisoned(&self) {
        if !self.poison_logged.swap(true, Ordering::Relaxed) {
            tracing::error!(
                "the bridge's state mutex is poisoned: state replies are `internal` from now on. \
                 Locks and revocations still apply"
            );
        }
    }
}

/// The running admin server. Dropping this stops nothing: its tasks keep the listener and the
/// sessions until the process ends.
pub struct AdminServer {
    shared: Arc<Shared>,
}

impl AdminServer {
    /// Starts the accept loop, the wipe timer and the health check, on the current runtime.
    pub(crate) fn start(
        listener: AdminListener,
        bridge: BridgeHandle,
        instance: InstanceId,
    ) -> Self {
        let shared = Arc::new(Shared {
            bridge,
            instance,
            table: Arc::new(Mutex::new(table::Table::new())),
            sessions: Arc::new(Semaphore::new(MAX_CONTROL_CONNECTIONS)),
            audit: Arc::new(Semaphore::new(1)),
            closed: RwLock::new(false),
            channel: Mutex::new(ChannelReport::UNKNOWN),
            heartbeat: Mutex::new(Instant::now()),
            accept_failed: AtomicBool::new(false),
            poison_logged: AtomicBool::new(false),
            #[cfg(test)]
            before_commit: Mutex::new(None),
            #[cfg(test)]
            before_table: Mutex::new(None),
            stop: CancellationToken::new(),
        });
        let monitor = listener.monitor();
        tokio::spawn(accept::run(listener, shared.clone()));
        let pairing = shared.clone();
        tokio::spawn(table::wipe_timer(
            shared.table.clone(),
            table::WIPE_EVERY,
            Instant::now,
            // Reading the pairing notices an expired session and wipes its code (slice 3). The
            // QR of a session that has ended is dropped by the daemon's own listener stop.
            move || drop(pairing.bridge.pairing_view()),
            shared.stop.clone(),
        ));
        tokio::spawn(health::run(monitor, shared.clone(), shared.stop.clone()));
        AdminServer { shared }
    }

    /// This daemon run's ID, as every reply names it.
    pub fn instance_id(&self) -> InstanceId {
        self.shared.instance
    }

    /// From now on, nothing that comes over the pipe is applied: first frames get `refused`
    /// with `internal`, and requests get `internal`. Waits until every synchronous daemon call
    /// that had been admitted has returned. For slice 5, before it reads the final state.
    pub fn close_admission(&self) {
        *self
            .shared
            .closed
            .write()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }

    /// What is known about the admin channel. `problem: None` is "not confirmed", and no problem
    /// is never "healthy".
    pub fn channel(&self) -> ChannelReport {
        *health::lock(&self.shared.channel)
    }

    /// Tests only: ends the accept loop (which drops the listener), the timer and the health
    /// check. Sessions end with their clients.
    #[cfg(all(test, windows))]
    pub(crate) fn stop(&self) {
        self.shared.stop.cancel();
    }

    #[cfg(all(test, windows))]
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

/// A new ID for this daemon run, from the OS RNG.
fn new_instance_id() -> Result<InstanceId, AdminStartError> {
    let bytes = bridge_security::rng::random_bytes::<16>().map_err(|_| AdminStartError::Random)?;
    let uuid = uuid::Builder::from_random_bytes(bytes).into_uuid();
    Ok(InstanceId::from_uuid(uuid))
}

/// The bridge with its admin server, in the order of A30.4: the process token, the store, the
/// pipe (named after the data directory), the network, and then the server. The returned handle
/// is the owner's.
pub async fn start_with_server(
    config: BridgeConfig,
) -> Result<(BridgeHandle, AdminServer), StartError> {
    let dir = config.data_dir.clone().ok_or(ConfigError::NoDataDir)?;
    start_in(config, &dir).await
}

/// [`start_with_server`] without keeping the server. Its tasks keep running and own the listener
/// until the process ends, but nothing can close its admission. The program uses
/// [`start_with_server`], so that it can (A30.5).
pub async fn start(config: BridgeConfig) -> Result<BridgeHandle, StartError> {
    let (handle, _server) = start_with_server(config).await?;
    Ok(handle)
}

/// [`start_with_server`] with a chance to change the store options (fault injection), for the
/// tests of real processes.
#[cfg(feature = "test-hooks")]
pub async fn start_with_store(
    config: BridgeConfig,
    adjust: impl FnOnce(&mut bridge_storage::StoreOptions),
) -> Result<(BridgeHandle, AdminServer), StartError> {
    let dir = config.data_dir.clone().ok_or(ConfigError::NoDataDir)?;
    start_opened(&dir, Bridge::open_with_store(config, adjust)).await
}

/// Like [`start_with_server`], with the pipe named after `pipe_dir` (tests use a folder of their
/// own there).
pub(crate) async fn start_in(
    config: BridgeConfig,
    pipe_dir: &Path,
) -> Result<(BridgeHandle, AdminServer), StartError> {
    start_opened(pipe_dir, Bridge::open(config)).await
}

/// The order of A30.4, with `open` as the store's opening. It runs only after the process token
/// was checked and the instance ID was made.
async fn start_opened(
    pipe_dir: &Path,
    open: impl Future<Output = Result<crate::bridge::PreparedBridge, StartError>>,
) -> Result<(BridgeHandle, AdminServer), StartError> {
    let process = check_current_process().map_err(AdminStartError::from)?;
    let instance = new_instance_id()?;
    let prepared = open.await?;
    let dir = pipe_dir.to_path_buf();
    let bound = tokio::task::spawn_blocking(move || AdminListener::bind(&dir, &process)).await;
    let listener = match bound {
        Ok(Ok(listener)) => listener,
        Ok(Err(e)) => return Err(release(prepared, AdminStartError::Bind(e)).await),
        Err(_) => return Err(release(prepared, AdminStartError::BindThread).await),
    };
    // Clients that connect from here on wait until the server accepts them.
    let handle = prepared.start_network().await?;
    let server = AdminServer::start(listener, handle.shared(), instance);
    tracing::info!("admin channel open");
    Ok((handle, server))
}

/// Releases the data directory after the admin channel failed. Nothing listens.
async fn release(prepared: crate::bridge::PreparedBridge, e: AdminStartError) -> StartError {
    if let Err(cause) = prepared.close().await {
        tracing::error!(error = %cause, "the storage worker died while the start failed");
    }
    StartError::Admin(e)
}
