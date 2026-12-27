use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bridge_admin::proto::{AppliedPersistence, QrPayloadSecret, Sas};
use bridge_protocol::pairing::QrPayload;
use bridge_security::identity::BridgeIdentity;
use bridge_security::pairing::{
    AdminPairing, AdminRequest, NotShown, PairingError, PairingManager, PendingView,
    PreparedApproval, Reserved, SessionPhase, ShownApproval,
};
use bridge_security::registry::{DeviceRecord, DeviceRegistry};
use bridge_security::rng::{RngError, random_bytes};
use bridge_security::tls::{pairing_server_config, service_server_config};
use bridge_security::update::{UpdateState, Version};
use bridge_storage::protect::{ProtectError, platform_protector};
use bridge_storage::{
    AuditEntry, OpenError, RevokeResult, StoreCause, StoreError, StoreHandle, StoreOptions,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{BridgeConfig, ConfigError};
#[cfg(feature = "test-hooks")]
use crate::conns::{ConnGuard, RegisterError};
use crate::conns::{LockEpoch, LockNumber, StartValues};
use crate::hooks::{HookPoint, Hooks};
#[cfg(feature = "test-hooks")]
use crate::saves::ForceError;
#[cfg(all(test, windows))]
use crate::saves::MissedRejections;
use crate::saves::{
    AdminView, AppliedRevocation, LockSave, LockSaved, LockView, NotAdmitted, NotChecked, OnDisk,
    Outcome, Permit, RevocationSave, Revoked, Saves, SavesGate, ShutdownView, Step, Work,
};
use crate::server::{ListenerKind, ListenerLimits, ListenerStop, serve};
use crate::state::BridgeState;

/// Device certificate renewal (PROTOCOL.md §1.3) on these operations.
pub(crate) mod ai_admin;
pub(crate) mod key_ops;
pub(crate) mod pc_admin;

/// The MCP registration commands' store and static tokens (P3e2).
mod mcp_reg_env;
mod renew_ops;
mod vendor_update;

/// How long pairing requests in progress get to finish after a session ends normally.
const PAIRING_DRAIN: Duration = Duration::from_secs(2);
/// How long a new pairing start waits for the previous listener to free its port. Longer than
/// [`PAIRING_DRAIN`].
const PAIRING_RELEASE: Duration = Duration::from_secs(5);
/// Pairing starts that may run or wait at once. Only one of them can succeed anyway.
const MAX_PAIRING_STARTS: usize = 4;
/// How long a shutdown waits for the AI rooms' processes to be gone before the store closes:
/// a little more than an actor waits after a kill (5 s), far below the 20 s of a signal.
const AI_SHUTDOWN_WAIT: Duration = Duration::from_secs(6);

/// How often the AI rooms' history checkpoint is saved in the store when it is due (S7).
const HISTORY_CHECKPOINT_EVERY: Duration = Duration::from_secs(60);

/// SEC-PROF-11 after a start's identity mismatch: how many more times, and how long apart, a
/// file that can't be read now (an updater still writing it) is looked at before the profile
/// is marked (`Ops::exec_room_mismatch`).
const VENDOR_UNREADABLE_TRIES: u32 = 3;
const VENDOR_UNREADABLE_AGAIN: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    KeyProtection(#[from] ProtectError),
    #[error(transparent)]
    Store(#[from] OpenError),
    #[error("bind/io error: {0}")]
    Io(#[from] std::io::Error),
    /// Only inside [`StartFailure::Setup`].
    #[error("the pairing session could not be created")]
    Pairing,
    /// Nothing was opened or started.
    #[error(transparent)]
    Random(#[from] RngError),
    #[error("the build version is not a valid release version")]
    Version,
    #[error("tls configuration failed")]
    Tls,
    /// The admin channel couldn't be opened ([`crate::admin::start`]). The store has been
    /// released again, and the network never started.
    #[error(transparent)]
    Admin(#[from] crate::admin::AdminStartError),
}

/// A pairing start refused **before it was accepted** ([`BridgeHandle::begin_pairing_start`]).
/// Nothing was opened, closed, withdrawn or saved, and no session changed. Each one is decided
/// before anything is started; a start that passes these checks can still fail with
/// [`StartFailure`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartRefusal {
    #[error("not started: too many pairing starts are still waiting. Try again later")]
    TooManyStarts,
    #[error("not started: the emergency lock is active")]
    EmergencyLocked,
    #[error("not started: the bridge is shutting down")]
    ShuttingDown,
    /// After a permanent storage error, no approval could be saved. Trying again cannot help in
    /// this run.
    #[error("not started: pairing cannot start, because nothing can be saved any more: {0}")]
    SavingStopped(StoreCause),
    #[error("not started: another pairing session is still active; finish or cancel it first")]
    PairingActive,
    /// Something panicked while it held the state's mutex, so the state cannot be trusted, and
    /// nothing that lets a device in is started on it (A31). Only locks and revocations still
    /// work.
    #[error("not started: internal error, the bridge's state cannot be trusted any more")]
    Poisoned,
}

/// How an **accepted** pairing start failed ([`StartTicket::outcome`]). No new session is open.
/// The start may have closed the previous session that only repeated its result, and withdrawn
/// a device that it never delivered.
#[derive(Debug, thiserror::Error)]
pub enum StartFailure {
    /// Also if the lock was set, or set and lifted again, while pairing was being started.
    #[error("pairing not started: the emergency lock was set during the start")]
    EmergencyLocked,
    #[error("pairing not started: the bridge started shutting down")]
    ShuttingDown,
    /// After a permanent storage error, no approval could be saved.
    #[error("pairing not started, because nothing can be saved any more: {0}")]
    SavingStopped(StoreCause),
    #[error("pairing not started: another pairing session is active")]
    PairingActive,
    /// The previous session has been closed.
    #[error("pairing not started: the previous pairing listener has not closed yet; try again")]
    PortBusy,
    /// The listener or the session could not be created.
    #[error("pairing not started: {0}")]
    Setup(StartError),
}

/// [`BridgeHandle::start_pairing`], for the console: which side of the acceptance it failed on.
#[derive(Debug, thiserror::Error)]
pub enum PairingStartError {
    #[error(transparent)]
    Refused(#[from] StartRefusal),
    #[error(transparent)]
    Failed(#[from] StartFailure),
}

/// What to add to a message about a failed save: `advice`, unless trying again can never help.
/// The error itself says so then.
fn unless_permanent(error: &StoreError, advice: &'static str) -> &'static str {
    if error.is_permanent() { "" } else { advice }
}

/// A failed read of the store. It changes nothing that is saved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("not started: earlier reads have not ended yet. Try again later")]
    Busy,
    #[error("not started: the bridge is shutting down")]
    ShuttingDown,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Exactly what the PC owner was shown when they decided to approve. Every field is compared
/// with the live pairing before the approval is accepted ([`BridgeHandle::begin_approve`]).
/// Take it from [`BridgeHandle::pairing_shown`], never from a fresh read right before the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalShown {
    pub session_id: Uuid,
    pub pairing_id: String,
    /// Wiped on drop, compared in constant time.
    pub sas: Sas,
    pub device_spki_fingerprint: String,
    pub device_name: String,
    pub platform: String,
}

/// The pairing as the PC owner can be shown it, read so that all of it belongs to one moment
/// of one session ([`BridgeHandle::pairing_shown`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingShown {
    pub session_id: Uuid,
    /// `None` until the phone has sent its request, and again once that is no longer pending.
    pub request: Option<PairingRequestShown>,
}

/// See [`PairingShown`]. `sas` is `None` until the phone's reveal has been checked; the request
/// cannot be approved before that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRequestShown {
    pub pairing_id: String,
    pub device_name: String,
    pub platform: String,
    pub device_spki_fingerprint: String,
    pub sas: Option<Sas>,
}

impl PairingRequestShown {
    /// What the owner approves when they confirm this request, if it can be approved.
    pub fn to_approve(&self, session_id: Uuid) -> Option<ApprovalShown> {
        Some(ApprovalShown {
            session_id,
            pairing_id: self.pairing_id.clone(),
            sas: self.sas.clone()?,
            device_spki_fingerprint: self.device_spki_fingerprint.clone(),
            device_name: self.device_name.clone(),
            platform: self.platform.clone(),
        })
    }
}

/// An approval refused **before it was accepted** ([`BridgeHandle::begin_approve`]). Nothing was
/// started: no certificate, no write, no change of the pairing or of the shutdown state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApproveRefusal {
    #[error("not started: the bridge is shutting down")]
    ShuttingDown,
    /// The pairing can still be approved.
    #[error("not started: too many operations are still being saved. Try again later")]
    Busy,
    #[error("not started: the emergency lock is active")]
    EmergencyLocked,
    /// The pairing is not the one that was shown, any more or at all: another session, another
    /// request, another code, or not pending. Look at the current pairing again.
    #[error("not started: the pairing has changed since it was shown. Look at it again")]
    Changed,
    /// See [`StartRefusal::Poisoned`].
    #[error("not started: internal error, the bridge's state cannot be trusted any more")]
    Poisoned,
}

/// Why an accepted approval ended **before its registration write was started**. Nothing was
/// written and no certificate is deliverable.
#[derive(Debug, thiserror::Error)]
pub enum BeforeWrite {
    #[error("the emergency lock was set")]
    EmergencyLocked,
    /// The pairing ended, expired, or could no longer be approved. With `Internal`, the
    /// certificate could not be issued; the pairing is then pending again if its session is
    /// still open.
    #[error(transparent)]
    Pairing(PairingError),
}

/// Why an approval was withdrawn after its registration write had started. The withdrawal is
/// stored ([`ApproveFailure::Withdrawn`]).
#[derive(Debug, thiserror::Error)]
pub enum WithdrawCause {
    /// The registration write failed and may have left a trace.
    #[error("{0}")]
    Storage(StoreError),
    #[error("the emergency lock was set")]
    EmergencyLocked,
    /// The pairing ended, expired, or the certificate could not be made deliverable.
    #[error(transparent)]
    Pairing(PairingError),
    #[error("internal error")]
    Internal,
}

/// How an **accepted** approval failed ([`ApproveTicket::outcome`]). No variant ever means that
/// a certificate was delivered.
#[derive(Debug, thiserror::Error)]
pub enum ApproveFailure {
    #[error("not approved: {0}. Nothing was written")]
    StoppedBeforeWrite(BeforeWrite),
    /// The write failed and left no trace. If the error is not permanent, the pairing is
    /// pending again and can be approved again, unless its session has ended. Otherwise the
    /// pairing was ended.
    #[error("the device was not registered: {0}")]
    NotRegistered(StoreError),
    /// Something may have been written, so any trace of the registration was revoked, and
    /// that is stored. The pairing has ended.
    #[error("the device was not registered ({0}); its registration was withdrawn")]
    Withdrawn(WithdrawCause),
    /// The approval failed and its registration might still be on disk. It is revoked in memory
    /// and listed as such; nobody holds its certificate. Revoke `device_id` again to retry.
    #[error(
        "approval failed, and the unused registration {device_id} could not be revoked on disk \
         ({source}){advice}",
        advice = unless_permanent(source, ". Revoke it again")
    )]
    NotWithdrawn {
        device_id: String,
        source: StoreError,
    },
}

/// [`BridgeHandle::approve_pairing`], for the console: which side of the acceptance it failed
/// on.
#[derive(Debug, thiserror::Error)]
pub enum ApproveError {
    #[error(transparent)]
    Refused(#[from] ApproveRefusal),
    #[error(transparent)]
    Failed(#[from] ApproveFailure),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RevokeError {
    #[error(
        "access was cut off now, but the revocation is not safely stored ({0}). THE DEVICE MAY \
         REGAIN ACCESS AFTER A RESTART{advice}", advice = unless_permanent(.0, ". Revoke it again")
    )]
    NotPersisted(StoreError),
    #[error(
        "access was cut off and the revocation is stored, but the rollback protection is behind \
         ({0}): putting back the previous copy would go unnoticed{advice}",
        advice = unless_permanent(.0, ". Revoke it again to retry")
    )]
    RollbackProtectionBehind(StoreError),
}

/// In every case, the lock took effect in memory at once.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    #[error(
        "locked now ({connections_cut} connection(s) cut), but the lock is not safely stored \
         ({source}). A RESTART MAY CLEAR IT{advice}",
        advice = unless_permanent(source, ". Lock again")
    )]
    NotPersisted {
        connections_cut: usize,
        source: StoreError,
    },
    #[error(
        "locked now ({connections_cut} connection(s) cut) and stored, but the rollback \
         protection is behind ({source}): putting back the previous copy would go \
         unnoticed{advice}",
        advice = unless_permanent(source, ". Lock again to retry")
    )]
    RollbackProtectionBehind {
        connections_cut: usize,
        source: StoreError,
    },
    #[error(
        "this lock took effect ({connections_cut} connection(s) cut), but an unlock has already \
         lifted it. Check the current state"
    )]
    Superseded { connections_cut: usize },
}

/// An unlock refused **before it was accepted** ([`BridgeHandle::begin_unlock`]). Decided in the
/// same critical section that would have accepted it. Nothing was started and nothing changed:
/// not the lock, not its save, not the shutdown state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnlockRefusal {
    #[error("not started: the bridge is shutting down")]
    ShuttingDown,
    /// The epoch is not the current one: a newer lock, an epoch from an earlier process, or the
    /// largest epoch, which could stand for more than one lock.
    #[error(
        "not started: this is not the newest lock any more. Check the current state before you \
         try again"
    )]
    EpochMismatch,
    /// The lock with this epoch has already been lifted.
    #[error("not started: the bridge is not locked")]
    NotLocked,
    #[error("not started: the lock is still being saved. Try again when that has finished")]
    LockSavePending,
    /// This request does not join the other one, which reports its own result. Says nothing
    /// about how that one will end.
    #[error("not started: another unlock is still in progress. Wait for its result")]
    InProgress,
    /// See [`StartRefusal::Poisoned`]. The lock stays.
    #[error("not started: internal error, the bridge's state cannot be trusted any more")]
    Poisoned,
}

/// How an **accepted** unlock ended ([`UnlockTicket::outcome`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnlockOutcome {
    /// This lock is lifted, in memory and on disk.
    #[error("unlocked")]
    Unlocked,
    #[error("still locked, now and after a restart: the unlock could not be stored ({0})")]
    StillLocked(StoreError),
    /// The error is the last failed write. Also used if a newer lock won but the lock could
    /// not be put back on disk; that lock's own save still runs and reports its own result.
    #[error(
        "still locked now, but the lock is not safely stored ({0}). A RESTART MAY CLEAR \
         IT{advice}",
        advice = unless_permanent(.0, ". Lock again")
    )]
    LockMayBeLost(StoreError),
    /// Accepted, and then a newer lock took this one's place, so this lifted nothing. Says
    /// nothing about the current state.
    #[error(
        "not unlocked: a newer lock arrived while this was being saved. Check the current state"
    )]
    Superseded,
    /// Cannot happen: the accepted lock was found lifted, and only this unlock may lift it.
    #[error("internal error: the state of the lock is not known. Check the current state")]
    Internal,
}

/// An accepted unlock. It runs to its end whether or not anybody waits for it.
#[must_use = "`outcome` says whether the lock was lifted"]
pub struct UnlockTicket(Pin<Box<dyn Future<Output = UnlockOutcome> + Send>>);

impl UnlockTicket {
    pub fn outcome(self) -> impl Future<Output = UnlockOutcome> + Send {
        self.0
    }
}

/// An accepted pairing start. **It only runs while this future is polled**, and dropping it
/// before then starts nothing. Once polled it may close the previous session; see
/// [`StartFailure`]. Holds its start slot until it ends or is dropped.
#[must_use = "the start only runs when `outcome` is polled"]
pub struct StartTicket {
    ops: Arc<Ops>,
    slot: tokio::sync::OwnedSemaphorePermit,
}

impl StartTicket {
    pub fn outcome(self) -> impl Future<Output = Result<PairingSession, StartFailure>> + Send {
        let Self { ops, slot } = self;
        async move {
            let _slot = slot;
            ops.start_pairing().await
        }
    }
}

/// An accepted approval. It runs to its end whether or not anybody waits for it.
#[must_use = "`outcome` says whether the device was registered"]
pub struct ApproveTicket(
    Pin<Box<dyn Future<Output = Result<DeviceRecord, ApproveFailure>> + Send>>,
);

impl ApproveTicket {
    /// `Ok` means that the registration is on disk and that the phone can now fetch its
    /// certificate. It does not mean that the phone has it.
    pub fn outcome(self) -> impl Future<Output = Result<DeviceRecord, ApproveFailure>> + Send {
        self.0
    }
}

/// A pairing rejection refused ([`BridgeHandle::reject_shown`]). Nothing was rejected **by this
/// request**. A repeat of a request whose answer was lost can get these after the first one
/// rejected the pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RejectRefusal {
    #[error("nothing rejected: that pairing session is not the current one, or it has ended")]
    StaleSession,
    #[error("nothing rejected: the pairing has changed or is not waiting any more")]
    Changed,
}

/// A rejection that took effect. Only its audit entry may still be written.
#[must_use = "`recorded` waits for the audit entry; dropping it does not stop that"]
pub struct RejectAudit(Option<Pin<Box<dyn Future<Output = ()> + Send>>>);

impl RejectAudit {
    /// Waits for the audit entry. Its result does not depend on it: see
    /// [`BridgeHandle::reject_pairing`].
    pub async fn recorded(self) {
        if let Some(audit) = self.0 {
            audit.await;
        }
    }
}

/// [`BridgeHandle::pairing_qr`] has no QR to give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QrRefusal {
    /// Not the current session.
    #[error("that pairing session is not the current one")]
    Stale,
    /// The current session, but the phone has used the token, or it has ended.
    #[error("that pairing session is not waiting for a phone any more")]
    NotOpen,
    /// The current session, but its QR could not be kept.
    #[error("the QR code of that session is not available")]
    Unavailable,
}

/// Returned as soon as the lock is in effect, whatever the disk is doing.
#[must_use = "`saved` says whether the lock survives a restart"]
pub struct LockApplied {
    /// Pass this to [`BridgeHandle::emergency_unlock`] to lift exactly this lock.
    pub epoch: LockEpoch,
    /// For display only; see [`LockView::number`].
    pub number: LockNumber,
    pub connections_cut: usize,
    /// The `seq` of the admin reply about this lock, taken in the step that set it, so every
    /// state with a higher `seq` shows it. `None` once there is none left: see
    /// [`AdminView::seq`].
    pub seq: Option<u64>,
    /// Decided in the same step: a save is waiting or running (`Pending`), or none will be
    /// made (`NotSaved`, once the shutdown is over).
    pub persistence: AppliedPersistence,
    outcome: Outcome<LockSaved>,
}

impl LockApplied {
    /// Wait until the lock is saved or that has failed. Dropping this does not stop the save.
    /// Returns the number of connections cut. Says nothing about later unlocks.
    pub async fn saved(mut self) -> Result<usize, LockError> {
        let connections_cut = self.connections_cut;
        let saved = wait(&mut self.outcome).await.unwrap_or(LockSaved {
            on_disk: OnDisk::Unknown,
            error: None,
            lifted: None,
        });
        if saved.lifted.is_some_and(|lifted| self.epoch <= lifted) {
            return Err(LockError::Superseded { connections_cut });
        }
        let source = saved.error.unwrap_or_else(interrupted);
        match saved.on_disk {
            OnDisk::Yes => Ok(connections_cut),
            OnDisk::YesAnchorBehind => Err(LockError::RollbackProtectionBehind {
                connections_cut,
                source,
            }),
            OnDisk::No | OnDisk::Unknown => Err(LockError::NotPersisted {
                connections_cut,
                source,
            }),
        }
    }
}

/// Returned as soon as the device is cut off, whatever the disk is doing.
#[must_use = "`saved` says whether the revocation survives a restart"]
pub struct RevokeApplied {
    pub device_id: String,
    newly_cut: bool,
    outcome: Outcome<Revoked>,
}

impl RevokeApplied {
    /// Whether this request cut the device off. `false`: it was revoked before.
    pub fn newly_cut(&self) -> bool {
        self.newly_cut
    }

    /// Wait until the revocation is saved or that has failed. Dropping this does not stop it.
    pub async fn saved(mut self) -> Result<RevokeResult, RevokeError> {
        let saved = wait(&mut self.outcome).await.unwrap_or(Revoked {
            on_disk: OnDisk::Unknown,
            result: Err(interrupted()),
        });
        match (saved.on_disk, saved.result) {
            // `NotFound` on disk means it cannot come back either.
            (OnDisk::Yes, Ok(RevokeResult::AlreadyRevoked | RevokeResult::NotFound))
                if self.newly_cut =>
            {
                Ok(RevokeResult::Revoked)
            }
            (OnDisk::Yes, Ok(r)) => Ok(r),
            // This write failed, but an earlier one had already stored it.
            (OnDisk::Yes, Err(_)) => Ok(RevokeResult::AlreadyRevoked),
            (OnDisk::YesAnchorBehind, r) => Err(RevokeError::RollbackProtectionBehind(
                r.err().unwrap_or_else(interrupted),
            )),
            (OnDisk::No | OnDisk::Unknown, r) => Err(RevokeError::NotPersisted(
                r.err().unwrap_or_else(interrupted),
            )),
        }
    }
}

fn interrupted() -> StoreError {
    StoreError::Unknown(StoreCause::temporary("the save was interrupted"))
}

/// `None` if the save was interrupted.
async fn wait<T: Clone>(outcome: &mut Outcome<T>) -> Option<T> {
    let value = outcome.wait_for(Option::is_some).await.ok()?;
    value.clone()
}

pub struct Bridge;

/// The saved network settings, and what the running Bridge made of them at its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    /// As on disk now (updated once a change is saved).
    pub saved: bridge_storage::network::NetworkSettings,
    /// As read at the start of this run: what `running` was made from.
    pub started: bridge_storage::network::NetworkSettings,
    pub running: crate::config::NetworkStatus,
}

#[cfg(test)]
type InstallHook = Box<dyn FnOnce(&Arc<Ops>) + Send>;

/// An open store with no network. Nothing listens until [`Self::start_network`] is called.
/// Dropping this releases the data directory shortly afterwards; [`Self::close`] waits for it.
pub struct PreparedBridge {
    config: BridgeConfig,
    store: StoreHandle,
    /// For `history.db` (S7): the key the store gave out and the checkpoint it holds.
    history_key: bridge_storage::history::HistoryKey,
    history_checkpoint: Option<bridge_storage::history::HistoryCheckpoint>,
    /// When each device was last seen (J1), as the store holds it.
    last_seen: bridge_storage::retention::LastSeen,
    /// The announced next server key (SEC-KEY-04), as the store holds it.
    pending_server_key: Option<bridge_storage::PendingServerKey>,
    /// The retention periods (H4), as the store holds them.
    retention: bridge_storage::retention::Retention,
    /// The desktop VM idle time, as the store holds it.
    desktop_vm: bridge_storage::desktop_vm::DesktopVmSettings,
    state: Arc<BridgeState>,
    saves: Arc<Saves>,
    first_run: bool,
    rooms: Arc<crate::rooms::Rooms>,
    /// The saved network settings and what this run made of them (`config::apply_saved`).
    network: NetworkInfo,
    /// What to listen on instead if the service listener can't be opened with `config`
    /// (`config::bind_fallback`). `None`: such a failure ends the start.
    fallback: Option<BridgeConfig>,
}

/// PC-side control surface for the console, and later for admin IPC and the GUI. It exposes no
/// in-memory mutators: every change of devices or the emergency lock also goes to disk, and
/// approval is only possible through the lock-checked [`BridgeHandle::approve_pairing`].
///
/// Methods that return a future without being `async fn` accept the request, and do whatever
/// takes effect at once, when they are called. Accepted operations finish even if the future is
/// dropped.
///
/// Dropping the handle stops the network but is not a clean shutdown: it neither waits for saves
/// nor withdraws an approved device whose certificate was never sent. Call [`Self::shutdown`].
pub struct BridgeHandle {
    ops: Arc<Ops>,
    /// Only the handle that `start_network` returned stops the network when it is dropped. The
    /// admin server's copy ([`Self::shared`]) never does: dropping the server must not look like
    /// the end of the bridge.
    owner: bool,
}

/// Result of opening the pairing listener. `qr` contains the secret one-time token: show it on
/// the PC screen only; never log it.
pub struct PairingSession {
    /// Not secret. Pass it to [`BridgeHandle::cancel_pairing`].
    pub session_id: Uuid,
    pub qr: QrPayload,
    pub addr: SocketAddr,
}

/// The newest pairing listener, until the next one replaces it.
#[derive(Clone)]
struct PairingListener {
    session_id: Uuid,
    stop: ListenerStop,
    /// Cancelled once its port is free and its connections have ended.
    released: CancellationToken,
}

/// State plus storage. Each multi-step operation runs in its own task and holds a [`Permit`], so
/// neither a caller that goes away (for example a closed IPC connection) nor a shutdown can stop
/// it between memory and disk. The mutex order is documented in `saves.rs`.
struct Ops {
    state: Arc<BridgeState>,
    pairing: Arc<PairingManager>,
    store: StoreHandle,
    /// The AI rooms' conversation history (S7), once the network started; `None` if it could not
    /// be opened (the AI rooms then keep nothing and lock their input, fail closed).
    history: std::sync::OnceLock<bridge_storage::history::History>,
    saves: Arc<Saves>,
    /// Orders the *disk* writes of the emergency state. An async mutex, held across the write.
    /// The in-memory lock never waits for it.
    emergency_writes: tokio::sync::Mutex<()>,
    /// One pairing start at a time. Held while waiting for the previous listener, with a limit.
    /// Locking and cancelling never wait for it.
    pairing_starts: tokio::sync::Mutex<()>,
    /// Limits how many starts wait for `pairing_starts`.
    pairing_start_slots: Arc<Semaphore>,
    /// How many execution-profile measurements run at once (`rooms::exec::MEASURE_SLOTS`). A
    /// slot is held until the blocking thread is done, whatever the timeout did.
    exec_measure_slots: Arc<Semaphore>,
    /// The execution profiles whose vendor-update check (SEC-PROF-11, `vendor_update.rs`) runs
    /// now: one check per profile at a time.
    vendor_checks: Mutex<std::collections::BTreeSet<String>>,
    /// The vendor-update checks' own measurement slot (one): they never take the owner's
    /// `exec_measure_slots`.
    vendor_measure_slots: Arc<Semaphore>,
    /// Per profile, what its last vendor-update check that changed nothing looked at
    /// (`vendor_update::Seen`): the same again is not measured again.
    vendor_seen: Mutex<std::collections::BTreeMap<String, vendor_update::Seen>>,
    /// **Tests only**: the owner's home folder for the vendor-update checks instead of
    /// `USERPROFILE`/`HOME` (a test's files stay below its own test root).
    #[cfg(test)]
    vendor_home: Mutex<Option<std::path::PathBuf>>,
    pairing_listener: Mutex<Option<PairingListener>>,
    /// The QR of the newest session, for `BridgeHandle::pairing_qr`, until the session leaves
    /// `open` or its listener is stopped. `None` inside if it could not be kept. Wiped on drop.
    /// Never taken together with another mutex.
    pairing_qr: Mutex<Option<(Uuid, Option<QrPayloadSecret>)>>,
    service_addr: SocketAddr,
    first_run: bool,
    /// Stops the whole network, immediately.
    network: CancellationToken,
    /// Lets every operation start its task no matter which thread calls it.
    runtime: Handle,
    hooks: Hooks,
    /// The SSH/DB room state (S5-1). A leaf mutex: see `rooms/mod.rs`.
    rooms: Arc<crate::rooms::Rooms>,
    /// The saved network settings (updated once a change is on disk) and what this run made of
    /// them at its start. A leaf mutex, never held across an `await`.
    network_info: Mutex<NetworkInfo>,
    /// The port the pairing listener asks for (0: any).
    pairing_port: u16,
    /// Orders the writes of network settings and device permissions. Held across the write.
    settings_writes: tokio::sync::Mutex<()>,
    /// What the PC's admin screens read besides devices and rooms (J1): see `pc_admin.rs`.
    pc: pc_admin::PcAdmin,
    /// The server key and the Device CA (SEC-KEY-*): see `key_ops.rs`.
    keys: key_ops::KeyBook,
    /// The AI talk group's root folder and icons (G5): see `ai_admin.rs`.
    ai: ai_admin::AiAdmin,
    /// Ends once every service connection, WebSockets included, has given back its slot.
    #[cfg(feature = "test-hooks")]
    service_task: tokio::task::JoinHandle<()>,
    /// Test hook run in `start_pairing` right after the listener is installed, to place something
    /// deterministically inside the bind/install window.
    #[cfg(test)]
    after_install_hook: Mutex<Option<InstallHook>>,
    /// Test hook run in `cut_off` once the device is revoked in memory, before its save starts.
    #[cfg(test)]
    after_cut_hook: Mutex<Option<InstallHook>>,
    /// Test hook run in `begin_approve` right before its admission, with no mutex held.
    #[cfg(test)]
    admit_hook: Mutex<Option<InstallHook>>,
    /// Test hook run in `approve` right after the registration write has succeeded.
    #[cfg(test)]
    after_register_hook: Mutex<Option<InstallHook>>,
}

/// A registration whose write has started, and which nobody owns yet: the approval has neither
/// made it deliverable nor withdrawn it. If the approval stops while this is armed (a panic, or
/// its task dropped), the drop withdraws it through the same path as [`Ops::withdraw`], without
/// waiting for the save, which is listed as unsaved if it fails. It also ends the approval in
/// the pairing, so the session does not stay `approving` until it expires (A31). Never waits
/// and takes only short mutexes, none of which panics when it is poisoned.
struct Unowned<'a> {
    ops: &'a Arc<Ops>,
    permit: &'a Permit,
    record: DeviceRecord,
    /// `None` once it has been handed to the pairing manager.
    prepared: Option<PreparedApproval>,
    armed: bool,
}

impl Unowned<'_> {
    /// The approval decides about the registration itself from now on.
    fn disarm(mut self) -> (DeviceRecord, Option<PreparedApproval>) {
        self.armed = false;
        (self.record.clone(), self.prepared.take())
    }
}

impl Drop for Unowned<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let device_id = self.record.device_id.clone();
        tracing::error!(device = %device_id, "the approval stopped after its registration write; withdrawing the device");
        if let Some(prepared) = self.prepared.take() {
            self.ops.pairing.abort_approval(prepared, false);
        }
        let now = OffsetDateTime::now_utc();
        let record = Some(self.record.clone());
        // Its save runs in a task of its own; nobody waits for its result here.
        drop(self.ops.cut_off(&device_id, now, Some(self.permit), record));
    }
}

impl Ops {
    /// Run one store call that writes. **Every such call must go through this**, because the end
    /// of a shutdown depends on the result of each of them (see `saves.rs`). `call` must not
    /// have been polled yet. `Ok` proves that the rollback anchor and record are up to date, and
    /// so clears older warnings: the store repairs both before each of these calls, and a commit
    /// updates both, and flushes the record, before it reports success. Other results prove
    /// nothing. Reads must not use this: `StoreHandle::update_state` checks neither of them, and
    /// `audit_log`, which may repair them, is not tracked as a write. After a permanent error, the
    /// call is dropped without being polled, so it never reaches the store.
    async fn write<T>(
        &self,
        call: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        let write = self.saves.begin_write()?;
        let result = call.await;
        write.finish(&result);
        result
    }

    /// Run one store call that reads. If the caller goes away, the permit stays until the call
    /// really ends, because the store still runs it.
    fn read<T, F>(
        self: &Arc<Self>,
        call: F,
    ) -> impl Future<Output = Result<T, ReadError>> + Send + use<T, F>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, StoreError>> + Send + 'static,
    {
        let task = self.saves.admit(Work::Read).map(|permit| {
            let (hooks, saves) = (self.hooks.clone(), self.saves.clone());
            detached(&self.runtime, async move {
                let _permit = permit;
                hooks.at(HookPoint::Read).await;
                let result = call.await;
                // Here and not in the caller, which may have gone away.
                saves.read_ended(&result);
                result
            })
        });
        async move {
            match task {
                Ok(task) => Ok(task.await?),
                Err(NotAdmitted::Busy) => Err(ReadError::Busy),
                Err(NotAdmitted::ShuttingDown) => Err(ReadError::ShuttingDown),
            }
        }
    }

    // ------------------------------------------------------------- approval

    /// Order: issue (undeliverable) -> disk -> memory -> deliverable. A crash before the last
    /// step, or after it but before the certificate was sent, leaves a registration whose
    /// certificate nobody has, never the reverse.
    ///
    /// Runs only after [`BridgeHandle::begin_approve`] accepted it. Everything before the
    /// registration write is [`ApproveFailure::StoppedBeforeWrite`]; nothing after it is.
    /// `reserved` is the request that was compared with what the owner was shown; nothing else
    /// can be approved here. Returning before it is signed drops it, which puts the request back
    /// to pending if its session is still open.
    async fn approve(
        self: &Arc<Self>,
        reserved: Reserved,
        now: OffsetDateTime,
        permit: &Permit,
    ) -> Result<DeviceRecord, ApproveFailure> {
        use ApproveFailure::{NotRegistered, StoppedBeforeWrite, Withdrawn};
        self.hooks.at(HookPoint::Approve).await;
        if self.state.is_emergency_locked() {
            return Err(StoppedBeforeWrite(BeforeWrite::EmergencyLocked));
        }
        let prepared = match reserved.sign(now) {
            Ok(prepared) => prepared,
            // Nothing was registered or written. A lock during the signing also ends the session.
            Err(_) if self.state.is_emergency_locked() => {
                return Err(StoppedBeforeWrite(BeforeWrite::EmergencyLocked));
            }
            Err(e) => return Err(StoppedBeforeWrite(BeforeWrite::Pairing(e))),
        };
        // From here on, nothing is `StoppedBeforeWrite`. Until the end is decided, `unowned`
        // withdraws the registration if this stops without a result (a panic, a dropped task).
        let mut unowned = Unowned {
            ops: self,
            permit,
            record: prepared.record().clone(),
            prepared: Some(prepared),
            armed: true,
        };
        let stored = self
            .write(self.store.register_device(unowned.record.clone()))
            .await;
        #[cfg(test)]
        if stored.is_ok() {
            let hook = self.after_register_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook(self);
            }
        }
        if let Err(e) = stored {
            let (record, prepared) = unowned.disarm();
            tracing::error!(device = %record.device_id, error = %e, "registration not stored");
            let nothing_written = e.nothing_written();
            // After a permanent error, approving again could only fail again.
            let again = nothing_written && !e.is_permanent();
            if let Some(prepared) = prepared {
                self.pairing.abort_approval(prepared, again);
            }
            if !nothing_written {
                self.withdraw(record, permit).await?;
                return Err(Withdrawn(WithdrawCause::Storage(e)));
            }
            return Err(NotRegistered(e));
        }
        if self
            .saves
            .add_registered(unowned.record.clone(), permit)
            .is_err()
        {
            // Ids are random, so this is not expected; never deliver in that case.
            let (record, prepared) = unowned.disarm();
            if let Some(prepared) = prepared {
                self.pairing.abort_approval(prepared, false);
            }
            self.withdraw(record, permit).await?;
            return Err(Withdrawn(WithdrawCause::Internal));
        }
        // Things may have changed during the write: the lock, or the session (closed, expired).
        if self.state.is_emergency_locked() {
            let (record, prepared) = unowned.disarm();
            if let Some(prepared) = prepared {
                self.pairing.abort_approval(prepared, false);
            }
            self.withdraw(record, permit).await?;
            return Err(Withdrawn(WithdrawCause::EmergencyLocked));
        }
        // Checks the lock again, and the device, in the same step that makes the certificate
        // deliverable. If that succeeds, only the pairing manager decides about a withdrawal.
        let Some(prepared) = unowned.prepared.take() else {
            // Not reached: only the steps above take it, and each of them returns.
            let (record, _) = unowned.disarm();
            self.withdraw(record, permit).await?;
            return Err(Withdrawn(WithdrawCause::Internal));
        };
        match self
            .pairing
            .complete_approval(prepared, OffsetDateTime::now_utc())
        {
            Ok(rec) => {
                unowned.disarm();
                Ok(rec)
            }
            Err(e) => {
                let (record, _) = unowned.disarm();
                self.withdraw(record, permit).await?;
                if self.state.is_emergency_locked() {
                    return Err(Withdrawn(WithdrawCause::EmergencyLocked));
                }
                Err(Withdrawn(WithdrawCause::Pairing(e)))
            }
        }
    }

    /// Undo a registration that never became deliverable. Uses the same save as a revocation, so
    /// a failure is listed as unsaved and holds up a shutdown.
    async fn withdraw(
        self: &Arc<Self>,
        record: DeviceRecord,
        permit: &Permit,
    ) -> Result<(), ApproveFailure> {
        let now = OffsetDateTime::now_utc();
        let device_id = record.device_id.clone();
        // Keep it listed as revoked, so the owner can see it and retry the disk part.
        let applied = self.cut_off(&device_id, now, Some(permit), Some(record));
        match applied.saved().await {
            // Stored. The warning stays visible in `ShutdownView::warnings`.
            Ok(_) | Err(RevokeError::RollbackProtectionBehind(_)) => Ok(()),
            Err(RevokeError::NotPersisted(source)) => {
                Err(ApproveFailure::NotWithdrawn { device_id, source })
            }
        }
    }

    /// The pairing as it can be shown: the session's id, and its request if one is waiting,
    /// from one read under the pairing manager's mutex. `None` unless the session is active,
    /// that is, until it has ended or only repeats its result.
    fn pairing_shown(&self, now: OffsetDateTime) -> Option<PairingShown> {
        let view = self.pairing.admin_view(now)?;
        if matches!(
            view.phase,
            SessionPhase::ResultReturned | SessionPhase::Ended
        ) {
            return None;
        }
        Some(PairingShown {
            session_id: view.session_id,
            request: view.request.map(shown_request),
        })
    }

    // ------------------------------------------------------------- pairing QR

    /// Keep the QR of a new session for [`BridgeHandle::pairing_qr`], replacing any other one.
    fn keep_qr(&self, session_id: Uuid, qr: &QrPayload) {
        let kept = QrPayloadSecret::new(qr.clone());
        if kept.is_err() {
            tracing::warn!(session = %session_id, "the QR of this pairing session cannot be shown again");
        }
        let old = self
            .pairing_qr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace((session_id, kept.ok()));
        // Wiped here, outside the mutex.
        drop(old);
    }

    /// Forget the QR of this session, or of any session if `None`.
    fn forget_qr(&self, session_id: Option<Uuid>) {
        let old = {
            let mut kept = self.pairing_qr.lock().unwrap_or_else(|p| p.into_inner());
            match &*kept {
                Some((id, _)) if session_id.is_none_or(|s| s == *id) => kept.take(),
                _ => None,
            }
        };
        drop(old);
    }

    // ------------------------------------------------------------- revocation

    /// `None` if the device is unknown. Everything on disk is also in memory, so it cannot be
    /// there either.
    fn revoke(self: &Arc<Self>, device_id: &str) -> Option<RevokeApplied> {
        self.state.registry.get(device_id)?;
        let now = OffsetDateTime::now_utc();
        // A shutdown either waits for the save or is already over, which is then reported as
        // not saved: `cut_off` decides that in the step that revokes the device.
        let applied = self.cut_off(device_id, now, None, None);
        // From the line above on, the delivery check refuses. This also ends the session.
        if let Some(session) = self.pairing.device_revoked(device_id) {
            self.stop_listener(Some(session), true);
        }
        Some(applied)
    }

    /// The only way to revoke a device: in the registry first, so nothing can reconnect, then
    /// its live connections, then on disk, in a task of its own. Never waits. See
    /// [`Saves::apply_revocation`] for `parent` and `missing`.
    fn cut_off(
        self: &Arc<Self>,
        device_id: &str,
        at: OffsetDateTime,
        parent: Option<&Permit>,
        missing: Option<DeviceRecord>,
    ) -> RevokeApplied {
        let AppliedRevocation {
            newly_cut,
            cut,
            outcome,
            save,
        } = self.saves.apply_revocation(device_id, at, parent, missing);
        cut.cut();
        // Its approval keys and challenges are void now, and its remote sessions end (S5-2 adds
        // the sessions to `RoomsState::stop_sessions`). The registry already refuses it, so a
        // change that lands later can't bring its keys back.
        self.rooms.device_cut(device_id);
        // Its AI leases and starts in progress end; the processes keep running (design §4.4).
        if let Some(ai) = self.ai() {
            ai.rooms.on_device_revoked(device_id);
        }
        #[cfg(test)]
        {
            // Released before the hook runs, because the hook may come back here.
            let hook = self
                .after_cut_hook
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(hook) = hook {
                hook(self);
            }
        }
        if let Some(save) = save {
            let ops = self.clone();
            self.runtime.spawn(ops.run_revocation_save(save));
        }
        RevokeApplied {
            device_id: device_id.to_string(),
            newly_cut,
            outcome,
        }
    }

    async fn run_revocation_save(self: Arc<Self>, save: RevocationSave) {
        self.hooks.at(HookPoint::RevocationSave).await;
        let call = self.store.revoke_device(&save.device_id, save.at);
        let result = self.write(call).await;
        if let Err(e) = &result {
            tracing::error!(device = %save.device_id, error = %e, "REVOCATION SAVE FAILED: unless it was stored before, the device may regain access after a restart");
        }
        save.finish(result);
    }

    /// Withdraw approved devices whose session ended before any response contained their
    /// certificate. The pairing manager hands out each one exactly once. The permit comes first:
    /// a shutdown then either waits for this, or has already done it itself.
    fn withdraw_undelivered(self: &Arc<Self>) -> Vec<RevokeApplied> {
        let Ok(permit) = self.saves.admit(Work::Withdrawal) else {
            return Vec::new();
        };
        let now = OffsetDateTime::now_utc();
        let devices = self.pairing.take_undelivered();
        devices
            .iter()
            .map(|id| {
                tracing::warn!(device = %id, "pairing ended before the certificate was sent; withdrawing the device");
                self.cut_off(id, now, Some(&permit), None)
            })
            .collect()
    }

    // ------------------------------------------------------------- SSH/DB configuration (S5-1)

    /// Whether a device is registered and not revoked, as the registry says now.
    fn device_active(&self, device_id: &str) -> bool {
        self.state
            .registry
            .get(device_id)
            .is_some_and(|d| d.revoked_at.is_none())
    }

    /// One configuration change, run only after it was admitted (`Work::Config`), with the file
    /// that its request names already read. See `rooms/mod.rs` for the order: plan, store,
    /// memory. The plan is made again here, under [`crate::rooms::Rooms::changes`]: the state
    /// may have changed since the check before admission.
    async fn run_config(
        self: Arc<Self>,
        request: crate::rooms::ChangeRequest,
        file: crate::rooms::FileInput,
    ) -> Result<crate::rooms::ChangeDone, crate::rooms::ChangeError> {
        use crate::rooms::{ChangeDone, ChangeError};
        let _order = self.rooms.changes.lock().await;
        let active = |id: &str| self.device_active(id);
        // The audit entry goes in the same commit as the change (S5-2).
        let (event, device_id, detail) = request.audit();
        let note = bridge_storage::AuditNote {
            at: OffsetDateTime::now_utc(),
            event,
            device_id,
            detail: Some(detail),
        };
        let plan = self.rooms.plan(request, &file, &active)?;
        drop(file);
        // Checked again here, right before the write: a lock that came after admission refuses
        // it too. A lock that comes during the write follows the change, like any later lock.
        self.lock_allows(&plan)?;
        let outcome = plan.outcome.clone();
        let result = self
            .write(self.store.save_rooms_audited(plan.ops.clone(), note))
            .await;
        match result {
            Ok(()) => {
                self.rooms.apply(plan, &active);
                Ok(ChangeDone {
                    outcome,
                    protection_behind: false,
                })
            }
            // Saved; only the rollback protection is behind.
            Err(StoreError::AnchorBehind(_)) => {
                self.rooms.apply(plan, &active);
                Ok(ChangeDone {
                    outcome,
                    protection_behind: true,
                })
            }
            Err(e) if e.nothing_written() => Err(ChangeError::NotSaved(e.to_string())),
            Err(e) => {
                // A disable, removal, forget or revoke may be on disk: keep it in effect. Anything
                // that loosens stays out until a restart shows what was saved.
                if plan.tightening {
                    self.rooms.apply(plan, &active);
                }
                tracing::error!(error = %e, "it is unknown whether an SSH/DB configuration change was saved");
                Err(ChangeError::SaveUnknown(e.to_string()))
            }
        }
    }

    /// **Fail closed during the emergency lock:** only a tightening change (disable, remove,
    /// forget, revoke, an update that only narrows) may run while it is on. Everything else
    /// (a new profile, a loosening update, a trusted host key, an approved or enrolled approval
    /// key, an imported key, a new room) is refused before anything is written.
    fn lock_allows(&self, plan: &crate::rooms::Plan) -> Result<(), crate::rooms::ChangeError> {
        if !plan.tightening && self.state.is_emergency_locked() {
            return Err(crate::rooms::ChangeError::Locked);
        }
        Ok(())
    }

    /// Check, admit in `work`, then run [`Self::run_config`] to its end even if the caller goes
    /// away. The PC uses `Work::Config`; phone-side changes (a new room, an approval-key
    /// enrollment) use `Work::Remote`, so phones can never take the PC's or the pairing's slots.
    /// Wrong approval-key codes are counted here ([`crate::rooms::MAX_CODE_FAILURES`]).
    pub(crate) async fn admitted_change(
        self: Arc<Self>,
        request: crate::rooms::ChangeRequest,
        file: crate::rooms::FileInput,
        work: Work,
    ) -> Result<crate::rooms::ChangeDone, crate::rooms::ChangeError> {
        use crate::rooms::{ChangeError, ChangeOutcome, ChangeRequest};
        let approving = match &request {
            ChangeRequest::ApprovalKeyApprove {
                device_id,
                key_fingerprint,
                ..
            } => {
                if self.rooms.code_blocked(device_id, key_fingerprint) {
                    return Err(ChangeError::TooMany);
                }
                Some((device_id.clone(), key_fingerprint.clone()))
            }
            _ => None,
        };
        let enrolling = match &request {
            ChangeRequest::ApprovalKeyEnroll { device_id, .. } => Some(device_id.clone()),
            _ => None,
        };
        let checked = {
            let ops = self.clone();
            let active = |id: &str| ops.device_active(id);
            self.rooms
                .plan(request.clone(), &file, &active)
                .and_then(|plan| self.lock_allows(&plan))
        };
        if let (Err(ChangeError::CodeMismatch), Some((d, f))) = (&checked, &approving) {
            self.rooms.code_failed(d, f);
        }
        checked?;
        let permit = match self.saves.admit(work) {
            Ok(permit) => permit,
            Err(NotAdmitted::ShuttingDown) => return Err(ChangeError::ShuttingDown),
            Err(NotAdmitted::Busy) => return Err(ChangeError::Busy),
        };
        let ops = self.clone();
        let task = detached(&self.runtime, async move {
            let _permit = permit;
            ops.run_config(request, file).await
        });
        let done = task.await;
        match (&done, &approving) {
            (Ok(d), _) => {
                if let ChangeOutcome::ApprovalKeyApproved { device_id, .. } = &d.outcome {
                    self.rooms.code_reset(device_id);
                }
                // The phone learns at once what the PC did with its own key (PROTOCOL §10.3).
                self.push_approval_key_status(&d.outcome);
                // A new enrollment has a new nonce and code: earlier wrong codes no longer count.
                if let Some(device_id) = &enrolling {
                    self.rooms.code_reset(device_id);
                }
            }
            (Err(ChangeError::CodeMismatch), Some((d, f))) => self.rooms.code_failed(d, f),
            _ => {}
        }
        done
    }

    /// `approvalKey.status` to the device whose key the PC owner approved or removed.
    fn push_approval_key_status(&self, outcome: &crate::rooms::ChangeOutcome) {
        use crate::rooms::ChangeOutcome;
        use bridge_rooms::wire::ApprovalKeyStatusKind as S;
        let (device_id, key_fingerprint, status) = match outcome {
            ChangeOutcome::ApprovalKeyApproved {
                device_id,
                key_fingerprint,
            } => (device_id, key_fingerprint, S::Approved),
            ChangeOutcome::ApprovalKeyRevoked {
                device_id,
                key_fingerprint,
            } => (device_id, key_fingerprint, S::Revoked),
            _ => return,
        };
        if let Some(live) = self.state.live.get() {
            live.approval_key_changed(device_id, key_fingerprint, status);
        }
    }

    // ------------------------------------------------------------- execution profiles (S5a)

    /// Plan, check the lock and admit an execution-profile change that is already measured
    /// (`rooms/exec.rs`), then run it to its end even if the caller goes away. A review answers
    /// at once and admits nothing.
    fn exec_change(
        self: &Arc<Self>,
        change: crate::rooms::exec::ExecChange,
    ) -> impl Future<Output = Result<crate::rooms::exec::ExecDone, crate::rooms::ChangeError>>
    + Send
    + use<> {
        use crate::rooms::ChangeError;
        use crate::rooms::exec::{ExecDone, ExecPlan};
        let admitted = (|| {
            let write = match self.rooms.exec_plan(&change)? {
                // A change that needs the owner's word never only tightens: during the lock it
                // is refused at once, not reviewed first.
                ExecPlan::Review(r) => {
                    self.exec_lock_allows(false)?;
                    return Ok(Err(ExecDone::Review(r)));
                }
                ExecPlan::Write(w) => w,
            };
            self.exec_lock_allows(write.tightening)?;
            match self.saves.admit(Work::Config) {
                Ok(permit) => Ok(Ok(permit)),
                Err(NotAdmitted::ShuttingDown) => Err(ChangeError::ShuttingDown),
                Err(NotAdmitted::Busy) => Err(ChangeError::Busy),
            }
        })();
        let ops = self.clone();
        async move {
            let permit = match admitted? {
                Ok(permit) => permit,
                Err(review) => return Ok(review),
            };
            let runtime = ops.runtime.clone();
            detached(&runtime, async move {
                let _permit = permit;
                ops.run_exec(change).await
            })
            .await
        }
    }

    /// The AI rooms, once the network (and the phone-facing rooms) started.
    fn ai(&self) -> Option<&Arc<crate::rooms::live::ai_rooms::AiLive>> {
        self.state.live.get()?.ai.get()
    }

    /// Open `history.db` for the AI rooms (S7) and keep its checkpoint in the store: right away
    /// if the open asks for it, then every so often (a task that ends with the Bridge), and at a
    /// normal stop. If it can't be opened, the AI rooms run without a history: nothing they do
    /// is sent or written to a child (fail closed, `history.unavailable`).
    async fn open_history(
        self: &Arc<Self>,
        data_dir: Option<std::path::PathBuf>,
        key: bridge_storage::history::HistoryKey,
        checkpoint: Option<bridge_storage::history::HistoryCheckpoint>,
    ) -> Arc<dyn crate::rooms::live::ai_log::EventLog> {
        use bridge_storage::history::History;
        let unavailable = || -> Arc<dyn crate::rooms::live::ai_log::EventLog> {
            Arc::new(crate::rooms::live::ai_log::Unavailable)
        };
        let Some(dir) = data_dir else {
            return unavailable();
        };
        let (history, report) = match History::open(dir, key, checkpoint).await {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(error = %e, "the AI rooms' conversation history could not be opened; their input stays locked");
                return unavailable();
            }
        };
        if report.rolled_back {
            tracing::warn!(reason = ?report.reason.as_ref().map(|r| r.code()), "the AI rooms' conversation history was older than expected; it starts a new epoch and phones resynchronize");
        }
        let _ = self.history.set(history.clone());
        if report.needs_checkpoint {
            self.save_history_checkpoint().await;
        }
        let weak = Arc::downgrade(self);
        // A shutdown cancels the network first: from then on the shutdown saves the last
        // checkpoint itself (`finish_shutdown`), and this one does not race the store's close.
        let stop = self.network.clone();
        self.runtime.spawn(async move {
            let mut every = tokio::time::interval(HISTORY_CHECKPOINT_EVERY);
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = every.tick() => {}
                }
                let Some(ops) = weak.upgrade() else {
                    return;
                };
                if ops.network.is_cancelled() {
                    return;
                }
                ops.save_history_checkpoint().await;
            }
        });
        Arc::new(history)
    }

    /// Save the history's checkpoint in the store if it is due. "Must not go backwards" means
    /// the store already holds a newer one: counted as saved.
    async fn save_history_checkpoint(&self) {
        let Some(h) = self.history.get() else {
            return;
        };
        let Some(c) = h.checkpoint_due() else {
            return;
        };
        match self.store.save_history_checkpoint(c).await {
            Ok(()) | Err(StoreError::Refused(_)) => h.checkpoint_saved(c),
            Err(e) => tracing::warn!(error = %e, "the history checkpoint was not saved"),
        }
    }

    /// An execution-profile change in memory, then (S6 required (a)) every AI session of that
    /// profile ends: a disable, an update, a reapproval or a mark. After the rooms mutex is
    /// released: the AI rooms read the profiles under it. A change of the folder labels only
    /// ends nothing (display only, outside the digest), nor does an approval after the vendor's
    /// own update (`vendor`, SEC-PROF-11, owner decision 2026-12-27): the sessions running were
    /// started from the old file while it was approved, and go on.
    fn exec_apply(&self, write: crate::rooms::exec::ExecWrite, vendor: bool) {
        let id = write.profile_id().to_owned();
        let content = write.changes_content();
        self.rooms.exec_apply(write);
        if content && !vendor {
            self.exec_changed(&id);
        }
    }

    fn exec_changed(&self, id: &str) {
        if let Some(ai) = self.ai() {
            ai.rooms.on_profile_changed(id);
        }
    }

    /// The internal `AiRootChanged` notification (G5: the PC owner saved another root folder,
    /// `AiSettingsChange::root_changed`). Every running lane of the AI talk group ends with
    /// `ai.root_changed`; nothing starts again by itself (G7).
    /// Returns how many lanes were running and ended.
    pub(crate) fn ai_root_changed(&self) -> usize {
        self.state
            .live
            .get()
            .map_or(0, |live| live.ai_root_changed())
    }

    /// How many AI talk group lanes run now (the root review's `runningLanes`).
    pub(crate) fn ai_running_lanes(&self) -> usize {
        self.state
            .live
            .get()
            .map_or(0, |live| live.ai_running_lanes())
    }

    /// An AI room's identity check found `reasons` (S6b): the profile needs the PC again, in
    /// memory at once, then saved with an `execIdentityMismatch` entry; its sessions end.
    async fn exec_room_mismatch(
        self: Arc<Self>,
        id: String,
        room: String,
        reasons: Vec<bridge_rooms::exec_profile::ReapprovalReason>,
    ) {
        use bridge_rooms::exec_profile::VENDOR_UPDATE_REASONS;
        use bridge_storage::exec_profiles::ExecStateRecord;
        // SEC-PROF-11 first, before anything is marked: a difference its vendor's own updater
        // explains is approved again here, and no session of the profile ends (the start that
        // found it failed; the next one runs the new file). Files that measure as approved now
        // (another check approved them meanwhile): what this start compared against is gone,
        // nothing to mark. A file that can't be read now (its updater still writing it) is
        // looked at again a few times before it is marked. Anything else is marked as before.
        // Until then the profile stays approved in memory; a start meanwhile still compares the
        // files right before its spawn and fails closed.
        use vendor_update::Vendor;
        let checked = self.rooms.exec_digest(&id);
        if reasons.iter().all(|r| VENDOR_UPDATE_REASONS.contains(r)) {
            let mut tries = 0;
            loop {
                match self
                    .vendor_update_settled(&id, vendor_update::Look::Full)
                    .await
                {
                    Vendor::Approved => return,
                    Vendor::Current => {
                        tracing::warn!(profile = %id, room = %room, "an AI room's identity check found a difference, but the files measure as approved now; nothing is marked");
                        return;
                    }
                    Vendor::Unreadable if tries < VENDOR_UNREADABLE_TRIES => {
                        tries += 1;
                        tokio::time::sleep(VENDOR_UNREADABLE_AGAIN).await;
                    }
                    Vendor::Unreadable | Vendor::Busy | Vendor::No => break,
                }
            }
        }
        let _order = self.rooms.changes.lock().await;
        // Changed meanwhile (the owner's change, another approval, disabled): what the start
        // compared against is not the profile any more; its next start checks the files again.
        if self.rooms.exec_digest(&id) != checked {
            tracing::info!(profile = %id, room = %room, "an execution profile changed while an identity difference was looked at; nothing is marked");
            return;
        }
        let marked = self.rooms.exec_mark(&id, &reasons);
        self.exec_changed(&id);
        let Some((expected, state, saved)) = marked else {
            // Gone or disabled meanwhile: nothing to mark.
            return;
        };
        debug_assert_eq!(state, ExecStateRecord::NeedsReapproval);
        let mut detail = format!("profile={id} room={room}");
        for r in &reasons {
            detail.push_str(" reason=");
            detail.push_str(r.as_str());
        }
        let note = bridge_storage::AuditNote {
            at: OffsetDateTime::now_utc(),
            event: bridge_storage::AuditEvent::ExecIdentityMismatch,
            device_id: None,
            detail: Some(detail),
        };
        let Ok(_permit) = self.saves.admit(Work::Remote) else {
            tracing::error!(profile = %id, "an execution profile that needs the PC again was not saved (not admitted); it needs the PC until the next start, which checks again");
            return;
        };
        let call = self
            .store
            .set_exec_profile_state(&id, expected, state, saved, note);
        match self.write(call).await {
            Ok(()) | Err(StoreError::AnchorBehind(_)) => {
                // SEC-PROF-11: if only the vendor's updater changed it, it is approved again
                // (after `changes` is released; its own change takes it again).
                self.vendor_update_later(id, vendor_update::Look::Full);
            }
            Err(e) => {
                tracing::error!(profile = %id, error = %e, "an execution profile that needs the PC again was not saved");
            }
        }
    }

    /// **Fail closed during the emergency lock:** only a disable or an update that only narrows.
    fn exec_lock_allows(&self, tightening: bool) -> Result<(), crate::rooms::ChangeError> {
        if !tightening && self.state.is_emergency_locked() {
            return Err(crate::rooms::ChangeError::Locked);
        }
        Ok(())
    }

    /// The admitted change, under [`crate::rooms::Rooms::changes`]: plan again, check the lock
    /// again, write with its audit entry in one commit, then memory.
    async fn run_exec(
        &self,
        change: crate::rooms::exec::ExecChange,
    ) -> Result<crate::rooms::exec::ExecDone, crate::rooms::ChangeError> {
        use crate::rooms::ChangeError;
        use crate::rooms::exec::{ExecDone, ExecPlan, StoreOp};
        use bridge_storage::exec_profiles::ExecStateRecord;
        let _order = self.rooms.changes.lock().await;
        // The state may have changed since the check before admission; then the owner sees the
        // new review, and nothing is written.
        let write = match self.rooms.exec_plan(&change)? {
            ExecPlan::Review(r) => {
                self.exec_lock_allows(false)?;
                return Ok(ExecDone::Review(r));
            }
            ExecPlan::Write(w) => *w,
        };
        self.exec_lock_allows(write.tightening)?;
        // SEC-PROF-11: an approval after the vendor's own update leaves the sessions running.
        let vendor = change.vendor_update_of().is_some();
        let note = write.note.clone();
        let result = match write.op.clone() {
            StoreOp::Create(record) => {
                self.write(self.store.create_exec_profile(record, note))
                    .await
            }
            StoreOp::Update { expected, record } => {
                self.write(self.store.update_exec_profile(expected, record, note))
                    .await
            }
            StoreOp::Disable { id, expected } => {
                let call = self.store.set_exec_profile_state(
                    &id,
                    expected,
                    ExecStateRecord::Disabled,
                    vec![],
                    note,
                );
                self.write(call).await
            }
            // AI group agent metadata (G5): digest and state stay.
            StoreOp::Agent {
                id,
                expected,
                agent,
            } => {
                let call = self
                    .store
                    .set_exec_profile_agent(&id, expected, agent, note);
                self.write(call).await
            }
        };
        // The store's cross-record checks (G5): another profile has the handle, or a `custom:`
        // icon is not stored. Nothing was written; said as what it is.
        match &result {
            Err(StoreError::Refused("the agent handle is already in use")) => {
                return Err(ChangeError::AlreadyExists);
            }
            Err(StoreError::Refused("no such agent icon")) => return Err(ChangeError::NotFound),
            Err(StoreError::Refused("the agent metadata is malformed")) => {
                return Err(ChangeError::InvalidProfile);
            }
            _ => {}
        }
        let outcome = write.outcome.clone();
        let done = |protection_behind| {
            Ok(ExecDone::Changed {
                outcome: outcome.clone(),
                protection_behind,
            })
        };
        // The lock may have come on while the write ran. What is on disk can't be taken back,
        // but a change that loosens (create, reapprove, widening) must not reach memory then:
        // it shows at the next start, and the owner is told that it is unknown. A disable or a
        // narrowing stays in effect.
        let locked_out = !write.tightening && self.state.is_emergency_locked();
        let unknown_after_lock = || {
            tracing::error!(
                "an execution profile change was saved while the emergency lock came on; it is not in effect until a restart"
            );
            ChangeError::SaveUnknown("the emergency lock came on during the write".to_owned())
        };
        match result {
            Ok(()) if locked_out => Err(unknown_after_lock()),
            Err(StoreError::AnchorBehind(_)) if locked_out => Err(unknown_after_lock()),
            Ok(()) => {
                self.exec_apply(write, vendor);
                done(false)
            }
            Err(StoreError::AnchorBehind(_)) => {
                self.exec_apply(write, vendor);
                done(true)
            }
            Err(e) if e.nothing_written() => Err(ChangeError::NotSaved(e.to_string())),
            Err(e) => {
                // A disable or a narrowing may be on disk: keep it in effect. A new or loosened
                // profile stays out until a restart shows what was saved.
                if write.tightening {
                    self.exec_apply(write, vendor);
                }
                tracing::error!(error = %e, "it is unknown whether an execution profile change was saved");
                Err(ChangeError::SaveUnknown(e.to_string()))
            }
        }
    }

    /// The identity check of one profile against its files now (design §3.3). A difference
    /// makes it need the PC again: in memory at once, whatever the write does, then saved with an
    /// `execIdentityMismatch` entry in the same commit. Returns the reasons found (empty: as
    /// approved). `Err(FileUnreadable)`: a file can't be opened now, nothing changes. `Err(Busy)`: the
    /// profile changed while the files were read; that result is dropped and nothing changes
    /// (check again).
    async fn exec_identity_check(
        self: Arc<Self>,
        id: String,
    ) -> Result<Vec<bridge_rooms::exec_profile::ReapprovalReason>, crate::rooms::ChangeError> {
        use crate::rooms::ChangeError;
        use bridge_storage::exec_profiles::ExecStateRecord;
        let spec = self.rooms.exec_spec(&id).ok_or(ChangeError::NotFound)?;
        // The profile this check looks at. If an update, a reapproval or another check changed
        // it while the files were read, the result is about something else: it is dropped.
        let checked = self.rooms.exec_digest(&id).ok_or(ChangeError::NotFound)?;
        let reasons =
            tokio::task::spawn_blocking(move || crate::rooms::exec::identity_reasons(&spec))
                .await
                .map_err(|_| ChangeError::Internal)??;
        if reasons.is_empty() {
            return match self.rooms.exec_digest(&id) {
                Some(now) if now == checked => Ok(reasons),
                _ => Err(ChangeError::Busy),
            };
        }
        let _order = self.rooms.changes.lock().await;
        if self.rooms.exec_digest(&id) != Some(checked) {
            return Err(ChangeError::Busy);
        }
        let marked = self.rooms.exec_mark(&id, &reasons);
        // S6 required (a): its AI sessions end.
        self.exec_changed(&id);
        let Some((expected, state, saved)) = marked else {
            return Err(ChangeError::NotFound);
        };
        debug_assert_eq!(state, ExecStateRecord::NeedsReapproval);
        let mut detail = format!("profile={id}");
        for r in &reasons {
            detail.push_str(" reason=");
            detail.push_str(r.as_str());
        }
        let note = bridge_storage::AuditNote {
            at: OffsetDateTime::now_utc(),
            event: bridge_storage::AuditEvent::ExecIdentityMismatch,
            device_id: None,
            detail: Some(detail),
        };
        let call = self
            .store
            .set_exec_profile_state(&id, expected, state, saved, note);
        match self.write(call).await {
            Ok(()) | Err(StoreError::AnchorBehind(_)) => {
                // SEC-PROF-11: approved again on its own task if only the vendor's updater
                // changed it (it takes `changes` once this check released it).
                self.vendor_update_later(id, vendor_update::Look::Full);
                Ok(reasons)
            }
            Err(e) => {
                // It needs the PC until the next start anyway; the start checks again.
                tracing::error!(profile = %id, error = %e, "an execution profile that needs the PC again was not saved");
                Err(ChangeError::SaveUnknown(e.to_string()))
            }
        }
    }

    // ------------------------------------------------------------- network settings, permissions

    /// Save the network settings (they take effect at the next start). Checked, admitted
    /// (`Work::Config`) and started now; the returned future only waits for the result, and the
    /// write finishes even if it is dropped. `Ok(true)`: saved, but the rollback protection is
    /// behind. **Fail closed during the emergency lock:** settings with same-network access on
    /// are refused before anything is written; switching it off is always allowed.
    fn network_set(
        self: &Arc<Self>,
        settings: bridge_storage::network::NetworkSettings,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        use crate::rooms::ChangeError;
        let admitted = (|| {
            if !crate::config::saved_ok(&settings) {
                return Err(ChangeError::InvalidSetting);
            }
            // Turned on only for an address that this PC has now (as `networkGet` offers it).
            // A saved address that vanished later is handled at the start (`apply_saved`).
            if settings.lan_access {
                let here = crate::netif::lan_addresses();
                let chosen = settings
                    .lan_address
                    .as_deref()
                    .and_then(|a| a.parse::<std::net::IpAddr>().ok());
                if !chosen.is_some_and(|ip| here.contains(&ip)) {
                    return Err(ChangeError::InvalidSetting);
                }
            }
            if (settings.lan_access || settings.external_access) && self.state.is_emergency_locked()
            {
                return Err(ChangeError::Locked);
            }
            match self.saves.admit(Work::Config) {
                Ok(permit) => Ok(permit),
                Err(NotAdmitted::ShuttingDown) => Err(ChangeError::ShuttingDown),
                Err(NotAdmitted::Busy) => Err(ChangeError::Busy),
            }
        })();
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.settings_writes.lock().await;
                // Again, right before the write: a lock that came after admission refuses it too.
                if (settings.lan_access || settings.external_access)
                    && ops.state.is_emergency_locked()
                {
                    return Err(ChangeError::Locked);
                }
                let detail = format!(
                    "network lanAccess={} lanAddress={} servicePort={} pairingPort={} serverName={} externalAccess={} externalHost={}",
                    if settings.lan_access { "on" } else { "off" },
                    settings.lan_address.as_deref().unwrap_or("-"),
                    settings.service_port,
                    settings.pairing_port,
                    if settings.server_name.is_some() { "custom" } else { "default" },
                    if settings.external_access { "on" } else { "off" },
                    settings.external_host.as_deref().unwrap_or("-"),
                );
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::ConfigChanged,
                    device_id: None,
                    detail: Some(detail),
                };
                let result = ops
                    .write(ops.store.save_network(settings.clone(), note))
                    .await;
                let behind = match result {
                    Ok(()) => false,
                    Err(StoreError::AnchorBehind(_)) => true,
                    Err(e) if e.nothing_written() => return Err(ChangeError::NotSaved(e.to_string())),
                    Err(e) => {
                        // Nothing runs on these settings before a restart, and the restart reads
                        // what is on disk.
                        tracing::error!(error = %e, "it is unknown whether the network settings were saved");
                        return Err(ChangeError::SaveUnknown(e.to_string()));
                    }
                };
                tracing::warn!(
                    lan_access = settings.lan_access,
                    external_access = settings.external_access,
                    "network settings saved: they take effect when the Bridge starts the next time"
                );
                ops.network_info
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .saved = settings;
                Ok(behind)
            })
            .await
        }
    }

    /// Give or take a grantable permission (`room.create`, `browser.credential`) of a paired
    /// device. Like [`Self::network_set`]: checked,
    /// admitted and started now. A removal takes effect in memory first, for every later request
    /// of the device (live connections included), whatever the write does; a grant only once it
    /// is on disk. Giving it is refused during the emergency lock.
    fn permission_set(
        self: &Arc<Self>,
        device_id: String,
        permission: &'static str,
        granted: bool,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        use crate::rooms::ChangeError;
        let admitted = (|| {
            if !self.device_active(&device_id) {
                return Err(ChangeError::NotFound);
            }
            if granted && self.state.is_emergency_locked() {
                return Err(ChangeError::Locked);
            }
            match self.saves.admit(Work::Config) {
                Ok(permit) => Ok(permit),
                Err(NotAdmitted::ShuttingDown) => Err(ChangeError::ShuttingDown),
                Err(NotAdmitted::Busy) => Err(ChangeError::Busy),
            }
        })();
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.settings_writes.lock().await;
                if granted && ops.state.is_emergency_locked() {
                    return Err(ChangeError::Locked);
                }
                if !granted && !ops.saves.set_permission(&device_id, permission, false) {
                    return Err(ChangeError::NotFound);
                }
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::ConfigChanged,
                    device_id: Some(device_id.clone()),
                    detail: Some(format!(
                        "permission {permission}={}",
                        if granted { "granted" } else { "removed" }
                    )),
                };
                let call = ops
                    .store
                    .set_device_permission(&device_id, permission, granted, note);
                let behind = match ops.write(call).await {
                    Ok(()) => false,
                    Err(StoreError::AnchorBehind(_)) => true,
                    // Revoked or unknown on disk: nothing was written.
                    Err(StoreError::Refused(_)) => return Err(ChangeError::NotFound),
                    // A removal is already in effect in memory: "not run" would be wrong. It
                    // is said as unclear (a restart gives the permission back).
                    Err(e) if e.nothing_written() && !granted => {
                        tracing::error!(device = %device_id, error = %e, "a permission was removed until the next start, but not saved");
                        return Err(ChangeError::SaveUnknown(e.to_string()));
                    }
                    Err(e) if e.nothing_written() => return Err(ChangeError::NotSaved(e.to_string())),
                    Err(e) => {
                        tracing::error!(device = %device_id, error = %e, "it is unknown whether a permission change was saved");
                        return Err(ChangeError::SaveUnknown(e.to_string()));
                    }
                };
                if granted && !ops.saves.set_permission(&device_id, permission, true) {
                    // Revoked (or the state can't be trusted) while this was written: the device
                    // can't use it, and nothing is given in memory.
                    tracing::warn!(device = %device_id, "a permission was saved for a device that is no longer active");
                }
                tracing::info!(device = %device_id, permission, granted, "permission changed");
                Ok(behind)
            })
            .await
        }
    }

    // ------------------------------------------------------------- emergency lock

    fn lock(self: &Arc<Self>) -> LockApplied {
        // Lock first: a concurrent `start_pairing` checks again after installing its listener, so
        // the order lock -> stop guarantees that no pairing listener survives the lock.
        let (epoch, cut, outcome, save, stamp) = self.saves.apply_lock_stamped();
        let connections_cut = cut.cut();
        // Every approval challenge is void, and every remote session ends (S5-2).
        self.rooms.emergency_locked();
        // AI rooms: input refused, queues and leases gone; the CLIs keep running (T54).
        // Read again under the rooms' own mutex: an unlock that overtook this must not leave the
        // rooms locked (and the same the other way round in `unlock`).
        if let Some(ai) = self.ai() {
            ai.rooms.sync_emergency(|| self.state.is_emergency_locked());
            // Every run token is gone: the agents' pending confirm cards are cancelled now
            // (`confirm.card.update`), not when someone next touches them.
            ai.confirm_sweep();
        }
        if let Some(save) = save {
            self.spawn_lock_save(save);
        }
        self.stop_pairing_now();
        LockApplied {
            epoch,
            number: self.state.conns.lock_number(epoch),
            connections_cut,
            seq: stamp.seq,
            persistence: stamp.persistence,
            outcome,
        }
    }

    fn spawn_lock_save(self: &Arc<Self>, mut save: LockSave) {
        let ops = self.clone();
        self.runtime.spawn(async move {
            ops.hooks.at(HookPoint::LockSave).await;
            let _order = ops.emergency_writes.lock().await;
            if !save.start() {
                return;
            }
            let (on_disk, result) = ops.write_emergency(true).await;
            if let Err(e) = &result {
                tracing::error!(error = %e, ?on_disk, "EMERGENCY LOCK SAVE FAILED: unless it is on disk, a restart may clear it");
            }
            save.finish(on_disk, result);
        });
    }

    /// Only with `emergency_writes` held. Returns what is now known to be on disk.
    async fn write_emergency(&self, locked: bool) -> (OnDisk, Result<(), StoreError>) {
        let before = self.saves.writing_emergency();
        self.hooks.at(HookPoint::EmergencyWrite).await;
        let now = OffsetDateTime::now_utc();
        let result = self.write(self.store.set_emergency(locked, now)).await;
        let on_disk = self.saves.emergency_written(before, locked, &result);
        (on_disk, result)
    }

    /// Lift the lock named by `expected`, and no other. `expected` was fixed when the request
    /// arrived; this function must never read a newer one to use instead.
    ///
    /// Disk first, so a failed write leaves the bridge locked. If the write may have cleared the
    /// lock on disk but the bridge stays locked, the lock is put back before anyone else can
    /// write, whether or not a newer lock's own save succeeds later.
    ///
    /// Runs only after [`Saves::admit_unlock`] accepted it, so every result is an outcome of an
    /// accepted unlock: a lock that is newer than `expected` now is `Superseded`.
    async fn unlock(&self, expected: LockEpoch) -> UnlockOutcome {
        let _order = self.emergency_writes.lock().await;
        // A newer lock may have arrived while this waited.
        let (locked, epoch) = self.state.conns.lock_state();
        if epoch != expected {
            return UnlockOutcome::Superseded;
        }
        if !locked {
            // It was locked when this was accepted, and only an unlock lifts it. Only one is
            // accepted at a time, and it holds this permit.
            tracing::error!("the lock that this unlock was accepted for has been lifted already");
            return UnlockOutcome::Internal;
        }
        let (mut on_disk, result) = self.write_emergency(false).await;
        // Compares and clears in one step: a newer lock may have arrived during the write.
        if result.is_ok() && self.saves.lift_lock(expected) {
            if let Some(ai) = self.ai() {
                ai.rooms.sync_emergency(|| self.state.is_emergency_locked());
            }
            return UnlockOutcome::Unlocked;
        }
        let mut error = result.clone().err();
        if result
            .as_ref()
            .err()
            .is_none_or(|e: &StoreError| !e.nothing_written())
        {
            let (now_on_disk, restored) = self.write_emergency(true).await;
            on_disk = now_on_disk;
            if let Err(e) = restored {
                tracing::error!(error = %e, ?on_disk, "still locked, but the lock could not be put back on disk");
                if !on_disk.is_saved() {
                    error = Some(e);
                }
            }
        }
        match error {
            _ if !on_disk.is_saved() => {
                UnlockOutcome::LockMayBeLost(error.unwrap_or_else(interrupted))
            }
            Some(e) => UnlockOutcome::StillLocked(e),
            // `lift_lock` refused because the state is poisoned (A31): the lock stays, and it
            // was put back on disk. Nothing newer superseded it, so say that nothing is known.
            None if self.saves.is_poisoned() => {
                tracing::error!("an accepted unlock was not applied: the state is poisoned");
                UnlockOutcome::Internal
            }
            None => UnlockOutcome::Superseded,
        }
    }

    // ------------------------------------------------------------- pairing

    /// See [`BridgeHandle::start_pairing`]. There is no await after the listener is installed, so
    /// dropping this future never leaves a half-started session.
    async fn start_pairing(self: Arc<Self>) -> Result<PairingSession, StartFailure> {
        use StartFailure::Setup;
        let _one_at_a_time = self.pairing_starts.lock().await;
        let state = &self.state;
        let (locked, epoch) = state.conns.lock_state();
        if locked {
            return Err(StartFailure::EmergencyLocked);
        }
        if self.network.is_cancelled() {
            return Err(StartFailure::ShuttingDown);
        }
        if let Some(cause) = self.saves.stopped() {
            return Err(StartFailure::SavingStopped(cause));
        }
        if self
            .pairing
            .active_session(OffsetDateTime::now_utc())
            .is_some()
        {
            return Err(StartFailure::PairingActive);
        }
        self.close_previous_pairing().await?;

        let cfg = &state.config;
        let tls = pairing_server_config(&state.identity).map_err(|_| Setup(StartError::Tls))?;
        let listener = TcpListener::bind(cfg.pairing_addr)
            .await
            .map_err(|e| Setup(e.into()))?;
        let addr = listener.local_addr().map_err(|e| Setup(e.into()))?;
        let endpoint = cfg
            .service_endpoint(self.service_addr.port())
            .map_err(|e| Setup(e.into()))?;
        let pairing_endpoint = cfg
            .pairing_endpoint(addr.port())
            .map_err(|e| Setup(e.into()))?;
        let ticket = self
            .pairing
            .start(OffsetDateTime::now_utc())
            .map_err(|e| match e {
                PairingError::Active => StartFailure::PairingActive,
                _ => Setup(StartError::Pairing),
            })?;
        let session_id = ticket.session_id;
        let qr = QrPayload {
            v: 1,
            bridge_id: state.identity.bridge_id.clone(),
            server_name: cfg.server_name.clone(),
            endpoint,
            pairing_endpoint,
            server_key_fingerprint: state.identity.server_fingerprint(),
            pairing_token: ticket.token.to_string(),
            expires_at: ticket.expires_at.format(&Rfc3339).unwrap_or_default(),
        };
        let stop = ListenerStop::new(self.network.child_token());
        let released = CancellationToken::new();
        *self
            .pairing_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(PairingListener {
            session_id,
            stop: stop.clone(),
            released: released.clone(),
        });
        // Before the check below: whatever stops this listener also forgets this QR.
        self.keep_qr(session_id, &qr);
        // If anything below returns early, the port counts as free: nothing listens any more.
        let released = released.drop_guard();
        #[cfg(test)]
        if let Some(hook) = self
            .after_install_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            hook(&self);
        }
        // Check again now that the listener can be found by `stop_listener`. A lock sets its flag
        // and raises the epoch *before* it stops pairing, and a shutdown cancels `network` first.
        // So either they stop this listener or this check sees them. Comparing the epoch also
        // catches a lock that has been lifted again: it closed this session.
        let refused = if state.conns.lock_state() != (false, epoch) {
            Some(StartFailure::EmergencyLocked)
        } else if self.network.is_cancelled() {
            Some(StartFailure::ShuttingDown)
        } else {
            None
        };
        if let Some(e) = refused {
            self.stop_listener(Some(session_id), true);
            let _ = self
                .pairing
                .close_session(session_id, OffsetDateTime::now_utc());
            return Err(e);
        }
        tracing::info!(addr = %addr, session = %session_id, token_hint = %ticket.token_hint, "pairing listener opened");

        let conns = state.conns.clone();
        let serving = serve(
            listener,
            tls,
            crate::pairing_http::router(
                self.pairing.clone(),
                Arc::new(move || conns.is_emergency_locked()),
                self.hooks.clone(),
                cfg.pairing_sources.exempt_loopback,
            ),
            ListenerKind::Pairing,
            ListenerLimits {
                drain_timeout: PAIRING_DRAIN,
                max_connections: cfg.max_pairing_connections,
                handshake_timeout: cfg.handshake_timeout,
                request_timeout: Some(cfg.pairing_request_timeout),
                sources: cfg.pairing_sources,
                accept: cfg.accepted_sources(),
            },
            stop.clone(),
        );
        self.runtime.spawn(async move {
            let _released = released;
            serving.await;
        });
        let watched = Arc::downgrade(&self);
        self.runtime
            .spawn(Self::watch_session(watched, session_id, stop));

        Ok(PairingSession {
            session_id,
            qr,
            addr,
        })
    }

    /// Only with `pairing_starts` held and no active session. Ends a session that only repeats
    /// its result, and waits with a limit until the old listener has freed its port (F7).
    async fn close_previous_pairing(self: &Arc<Self>) -> Result<(), StartFailure> {
        let previous = self
            .pairing_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(previous) = previous else {
            return Ok(());
        };
        let _ = self
            .pairing
            .close_session(previous.session_id, OffsetDateTime::now_utc());
        previous.stop.drain.cancel();
        self.forget_qr(Some(previous.session_id));
        self.withdraw_undelivered();
        tokio::select! {
            _ = self.network.cancelled() => Err(StartFailure::ShuttingDown),
            r = tokio::time::timeout(PAIRING_RELEASE, previous.released.cancelled()) => {
                r.map_err(|_| StartFailure::PortBusy)
            }
        }
    }

    /// Closes the listener when its session has ended by itself: expiry, lockout, a conflicting
    /// reveal, or a finished result. Whoever ends a session in another way stops the listener
    /// and withdraws the device themselves. Holds no strong reference: that would keep the store
    /// open after the handle is dropped.
    ///
    /// It also forgets the session's QR at its first tick after the session has left `open`
    /// (A31): from then on, nothing can show it again.
    async fn watch_session(ops: Weak<Self>, session_id: Uuid, stop: ListenerStop) {
        let mut qr_kept = true;
        loop {
            tokio::select! {
                _ = stop.drain.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
            let Some(ops) = ops.upgrade() else { return };
            let now = OffsetDateTime::now_utc();
            if qr_kept && !ops.pairing.is_open(session_id, now) {
                qr_kept = false;
                ops.forget_qr(Some(session_id));
            }
            if !ops.pairing.is_listening(session_id, now) {
                stop.drain.cancel();
                ops.forget_qr(Some(session_id));
                ops.withdraw_undelivered();
                tracing::info!(session = %session_id, "pairing listener closed");
                return;
            }
        }
    }

    /// Stop the listener of this session, or any listener if `None`. Never waits. `cut` also
    /// drops responses in progress; otherwise they get up to [`PAIRING_DRAIN`].
    fn stop_listener(&self, session_id: Option<Uuid>, cut: bool) {
        let listener = self
            .pairing_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(l) = listener.filter(|l| session_id.is_none_or(|id| id == l.session_id)) {
            if cut {
                l.stop.cut.cancel();
            } else {
                l.stop.drain.cancel();
            }
        }
        // After the cut, so that a lock is not delayed by it.
        self.forget_qr(session_id);
    }

    /// Emergency lock and shutdown: end any session and drop all its connections at once.
    fn stop_pairing_now(self: &Arc<Self>) {
        self.stop_listener(None, true);
        self.pairing.close();
        self.withdraw_undelivered();
    }

    fn cancel_pairing(
        self: &Arc<Self>,
        session_id: Uuid,
    ) -> Result<Vec<RevokeApplied>, PairingError> {
        self.pairing
            .close_session(session_id, OffsetDateTime::now_utc())?;
        self.stop_listener(Some(session_id), false);
        Ok(self.withdraw_undelivered())
    }

    // ------------------------------------------------------------- shutdown

    /// Once `begin_drain` has run, a panic in any later step must never leave a shutdown that
    /// looks as if it were going on (A30 (e)). Each step runs on its own in `catch_unwind`, so a
    /// panic in one does not keep the others from cutting the network, the connections and the
    /// pairing. If any of them panicked, nothing is known about what was stopped, so the shutdown
    /// task is not started, and the view says `ShutdownFailed`, on every call. Nothing ends the
    /// process because of it, and the panic does not reach the caller (an IPC session).
    ///
    /// `begin_drain` itself runs in `catch_unwind` too. If it panics, the drain may or may not
    /// have begun, so no shutdown task is started, the other steps still run, and the view says
    /// `ShutdownFailed`. A panic under the `Saves` mutex also poisons it, and the view says
    /// `poisoned` (the ending is then unsaved, code 5).
    fn begin_shutdown(self: &Arc<Self>) {
        let drain = || {
            self.saves
                .begin_drain_with(|| self.hooks.sync(HookPoint::InDrain))
        };
        let (first, mut failed) =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(drain)) {
                Ok(first) => (first, false),
                Err(panic) => {
                    // Dropping it could panic again.
                    std::mem::forget(panic);
                    (false, true)
                }
            };
        let steps: [&dyn Fn(); 7] = [
            &|| self.hooks.sync(HookPoint::AfterDrain),
            // The scheduler fires nothing more (P4b); before the AI rooms end below.
            &|| {
                if let Some(live) = self.state.live.get() {
                    live.stop_scheduler();
                }
            },
            &|| self.network.cancel(),
            &|| self.saves.stop_connections(),
            &|| self.stop_pairing_now(),
            // Remote SSH/DB sessions end with the bridge (`session.ended` `shutdown`).
            &|| self.rooms.shutdown_sessions(),
            // So do the AI rooms' processes (`session.ended` `bridge_restart`); nothing starts.
            &|| {
                if let Some(ai) = self.ai() {
                    ai.rooms.on_bridge_shutdown();
                }
            },
        ];
        for step in steps {
            if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(step)) {
                // Dropping it could panic again.
                std::mem::forget(panic);
                failed = true;
            }
        }
        if failed {
            tracing::error!("stopping for the shutdown failed with an internal error");
            self.saves.shutdown_task_failed();
            return;
        }
        // Only now, so that the shutdown task cannot miss a withdrawal from the line above.
        if first {
            self.spawn_shutdown_task();
        }
    }

    /// Starts the task that runs the shutdown, and its supervisor. A panic here is treated like
    /// one in the task.
    fn spawn_shutdown_task(self: &Arc<Self>) {
        let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let task = self.runtime.spawn(self.clone().finish_shutdown());
            // A panic in it would otherwise leave the view claiming that the close is being
            // waited for. Holds no `Ops`, so it keeps nothing open. A cancelled task means that
            // the runtime is shutting down; that is reported the same way.
            let saves = self.saves.clone();
            self.runtime.spawn(async move {
                if let Err(e) = task.await {
                    tracing::error!(
                        panic = e.is_panic(),
                        "the shutdown task stopped early; it cannot finish any more"
                    );
                    saves.shutdown_task_failed();
                }
            });
        }));
        if let Err(panic) = spawned {
            std::mem::forget(panic);
            tracing::error!("the shutdown task could not be started");
            self.saves.shutdown_task_failed();
        }
    }

    /// Has no time limit for anything, not even for closing the store: however long something is
    /// stuck, giving up is the owner's decision (a forced shutdown). Even then, the store stays open until
    /// the operations have ended. See "A store that does not close" in `saves.rs`.
    async fn finish_shutdown(self: Arc<Self>) {
        let mut changed = self.saves.subscribe();
        loop {
            changed.borrow_and_update();
            match self.saves.next_step() {
                Step::Close => break,
                Step::Wait => {
                    // `self.saves` owns the sender, so this cannot fail.
                    let _ = changed.changed().await;
                }
                Step::Retry {
                    lock,
                    devices,
                    permit,
                } => {
                    tracing::warn!(lock, devices = devices.len(), "retrying unsaved state");
                    if lock && let Some(save) = self.saves.retry_lock() {
                        self.spawn_lock_save(save);
                    }
                    for (id, at) in devices {
                        // Already revoked in memory.
                        drop(self.cut_off(&id, at, Some(&permit), None));
                    }
                }
            }
        }
        // The AI rooms' processes were ended by `begin_shutdown`. Before the store closes, wait a
        // bounded time (`AI_SHUTDOWN_WAIT`, well inside the 20 s of a signal or console close)
        // for them to be gone: last events emitted, processes reaped, slots given back.
        if let Some(ai) = self.ai().cloned() {
            let rooms = ai.clone();
            let waited = tokio::task::spawn_blocking(move || {
                rooms.rooms.shutdown_and_wait(AI_SHUTDOWN_WAIT)
            })
            .await;
            if !matches!(waited, Ok(true)) {
                tracing::warn!("AI rooms were still ending when the store closed");
            }
            // Their last events (`session.ended`) recorded, then the history closed with its
            // checkpoint in the store (S7).
            ai.flush().await;
        }
        if let Some(h) = self.history.get() {
            if let Ok(c) = h.checkpoint().await {
                match self.store.save_history_checkpoint(c).await {
                    Ok(()) | Err(StoreError::Refused(_)) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "the last history checkpoint was not saved")
                    }
                }
            }
            if h.close().await.is_err() {
                tracing::error!("the history worker died before it closed");
            }
        }
        // Last-seen times and refusal audits still waiting (review B6).
        self.flush_pc_admin().await;
        // The only way to an end that was not forced. Do not add a time limit here: this must
        // wait for the worker's thread, because whoever exits before that could still interrupt
        // SQLCipher, or a write by a read.
        self.hooks.at(HookPoint::StoreClose).await;
        let worker = self.store.close().await;
        self.hooks.at(HookPoint::StoreClosed).await;
        if let Err(e) = &worker {
            tracing::error!(error = %e, "the storage worker died, so it may not have closed the store");
        }
        self.saves.store_closed(worker);
    }

    /// Write the audit entry of a rejection that has already taken effect, in a task of its
    /// own. See [`BridgeHandle::reject_pairing`].
    fn record_rejection(self: &Arc<Self>) -> RejectAudit {
        let Some(record) = self.saves.record_rejection() else {
            tracing::error!(
                "pairing rejected, but not recorded in the audit log: too many entries are still being written, or the bridge is shutting down"
            );
            return RejectAudit(None);
        };
        let ops = self.clone();
        let task = detached(&self.runtime, async move {
            ops.hooks.at(HookPoint::RejectionRecord).await;
            let now = OffsetDateTime::now_utc();
            let result = ops.write(ops.store.record_pairing_rejected(now)).await;
            if let Err(e) = &result {
                tracing::error!(error = %e, "pairing rejected, but it may be missing from the audit log");
            }
            record.finish(&result);
        });
        RejectAudit(Some(Box::pin(task)))
    }
}

/// The request of an [`AdminRequest`] as it can be shown. Its copy of the code is wiped when
/// dropped here.
fn shown_request(view: AdminRequest) -> PairingRequestShown {
    let AdminRequest {
        pairing_id,
        device_name,
        platform,
        sas,
        device_spki_fingerprint,
    } = view;
    PairingRequestShown {
        pairing_id,
        device_name,
        platform,
        device_spki_fingerprint,
        sas: sas.and_then(|plain| Sas::new(&plain).ok()),
    }
}

/// A second copy of a kept QR. `QrPayloadSecret` has no `Clone`; each string is copied once
/// and moved into a wiping wrapper.
fn copy_qr(qr: &QrPayloadSecret) -> Option<QrPayloadSecret> {
    QrPayloadSecret::new(QrPayload {
        v: 1,
        bridge_id: qr.bridge_id().to_string(),
        server_name: qr.server_name().to_owned(),
        endpoint: qr.endpoint().to_owned(),
        pairing_endpoint: qr.pairing_endpoint().to_owned(),
        server_key_fingerprint: qr.server_key_fingerprint().to_owned(),
        pairing_token: qr.pairing_token().to_owned(),
        expires_at: qr.expires_at().to_owned(),
    })
    // It was checked when it was kept, so the same values pass again.
    .ok()
}

/// Saves the pending host keys that the SSH adapter records (S5-1). A pending key is never trust:
/// if it isn't saved, it is only missing from the owner's list after a restart, and the next
/// connection records it again.
struct PendingHostKeySaver {
    ops: Weak<Ops>,
    /// A save task of this saver is running; it saves everything that is waiting.
    running: Arc<std::sync::atomic::AtomicBool>,
}

impl PendingHostKeySaver {
    fn new(ops: Weak<Ops>) -> Self {
        Self {
            ops,
            running: Arc::default(),
        }
    }
}

/// Coalesced, latest-wins: one task saves every pending key that is not on disk yet, in one
/// write, and loops while more arrive. It holds the single `Work::HostKeySave` slot and no
/// other, so a server that rotates its key can never take a pairing approval's or a PC
/// change's slot. Nothing queues: a key that arrives while the slot is taken is saved by the
/// running task (it reads the state again), or by the next one.
impl crate::rooms::PendingSaver for PendingHostKeySaver {
    fn save_pending(&self, _record: bridge_storage::rooms::HostKeyRecord) {
        use std::sync::atomic::Ordering;
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(ops) = self.ops.upgrade() else {
            self.running.store(false, Ordering::Release);
            return;
        };
        let Ok(permit) = ops.saves.admit(Work::HostKeySave) else {
            self.running.store(false, Ordering::Release);
            tracing::warn!(
                "a pending SSH host key is kept in memory only for now: another save is running or the bridge is shutting down"
            );
            return;
        };
        let running = self.running.clone();
        let runtime = ops.runtime.clone();
        runtime.spawn(async move {
            let _permit = permit;
            loop {
                let batch = {
                    let _order = ops.rooms.changes.lock().await;
                    // The owner may have approved or forgotten some meanwhile.
                    let batch = ops.rooms.pending_to_save();
                    if batch.is_empty() {
                        break;
                    }
                    let put = batch
                        .iter()
                        .map(|r| {
                            bridge_storage::rooms::RoomsOp::Put(
                                bridge_storage::rooms::RoomsRecord::HostKey(r.clone()),
                            )
                        })
                        .collect();
                    match ops.write(ops.store.save_rooms(put)).await {
                        Ok(()) | Err(StoreError::AnchorBehind(_)) => {
                            ops.rooms.pending_saved(&batch);
                            batch
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "pending SSH host keys were not saved; they are kept in memory only");
                            break;
                        }
                    }
                };
                drop(batch);
            }
            running.store(false, Ordering::Release);
        });
    }
}

/// What the phone-facing rooms (`rooms/live.rs`) may ask of the operations (S5-2).
struct LiveBackend(Weak<Ops>);

impl crate::rooms::live::Backend for LiveBackend {
    fn change(
        &self,
        request: crate::rooms::ChangeRequest,
    ) -> crate::rooms::live::BoxFut<Result<crate::rooms::ChangeDone, crate::rooms::ChangeError>>
    {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::ChangeError::ShuttingDown)?;
            ops.admitted_change(request, crate::rooms::FileInput::None, Work::Remote)
                .await
        })
    }

    fn audit(&self, note: bridge_storage::AuditNote) -> crate::rooms::live::BoxFut<Result<(), ()>> {
        let ops = self.0.upgrade();
        // A command's entry (on disk before it runs) and a connection's have their own class:
        // phones' room creation, enrollment and refusal entries can't take their slots.
        let work = match note.event {
            bridge_storage::AuditEvent::RemoteCommand
            | bridge_storage::AuditEvent::RemoteConnect => Work::RemoteAudit,
            _ => Work::Remote,
        };
        Box::pin(async move {
            let ops = ops.ok_or(())?;
            let _permit = ops.saves.admit(work).map_err(|_| ())?;
            ops.write(ops.store.record_audit(note))
                .await
                .or_else(|e| match e {
                    // On disk; only the rollback protection is behind.
                    StoreError::AnchorBehind(_) => Ok(()),
                    _ => Err(()),
                })
        })
    }

    fn device_active(&self, device_id: &str) -> bool {
        self.0
            .upgrade()
            .is_some_and(|ops| ops.device_active(device_id))
    }

    fn emergency_locked(&self) -> bool {
        self.0
            .upgrade()
            .is_none_or(|ops| ops.state.is_emergency_locked())
    }

    fn emergency_lock_seen_on(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|ops| ops.state.is_emergency_locked())
    }

    fn device_name(&self, device_id: &str) -> Option<String> {
        let ops = self.0.upgrade()?;
        ops.state.registry.get(device_id).map(|d| d.name)
    }

    fn device_has(&self, device_id: &str, permission: &str) -> bool {
        self.0.upgrade().is_some_and(|ops| {
            ops.state
                .registry
                .get(device_id)
                .is_some_and(|d| d.revoked_at.is_none() && d.has(permission))
        })
    }

    fn exec_mismatch(
        &self,
        profile_id: String,
        room_id: String,
        reasons: Vec<bridge_rooms::exec_profile::ReapprovalReason>,
    ) -> crate::rooms::live::BoxFut<()> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            if let Some(ops) = ops {
                ops.exec_room_mismatch(profile_id, room_id, reasons).await;
            }
        })
    }

    fn exec_vendor_update(&self, profile_id: String) -> crate::rooms::live::BoxFut<()> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            if let Some(ops) = ops {
                ops.vendor_update_settled(&profile_id, vendor_update::Look::Cheap)
                    .await;
            }
        })
    }

    /// The AI talk group is wired over the store (`ai.group.v1`).
    fn talk_store(&self) -> Option<Arc<dyn crate::rooms::talk::TalkStore>> {
        Some(Arc::new(TalkBackend(self.0.clone())))
    }
}

/// The AI talk group's store and root folder (G7, `rooms::talk::TalkStore`).
struct TalkBackend(Weak<Ops>);

impl TalkBackend {
    fn fail(e: &StoreError) -> crate::rooms::talk::StoreFail {
        match e {
            StoreError::Refused(_) => crate::rooms::talk::StoreFail::Limit,
            _ => crate::rooms::talk::StoreFail::Internal,
        }
    }
}

impl crate::rooms::talk::TalkStore for TalkBackend {
    fn participants(
        &self,
    ) -> crate::rooms::live::BoxFut<
        Result<Vec<bridge_storage::ai_group::ParticipantRecord>, crate::rooms::talk::StoreFail>,
    > {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            ops.store
                .ai_participants()
                .await
                .map(|m| m.into_values().collect())
                .map_err(|e| Self::fail(&e))
        })
    }

    fn put_participant(
        &self,
        record: bridge_storage::ai_group::ParticipantRecord,
        note: bridge_storage::AuditNote,
    ) -> crate::rooms::live::BoxFut<Result<(), crate::rooms::talk::StoreFail>> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            let _permit = ops
                .saves
                .admit(Work::Remote)
                .map_err(|_| crate::rooms::talk::StoreFail::Internal)?;
            match ops.write(ops.store.put_ai_participant(record, note)).await {
                Ok(()) | Err(StoreError::AnchorBehind(_)) => Ok(()),
                Err(e) => Err(Self::fail(&e)),
            }
        })
    }

    fn remove_participant(
        &self,
        row_id: String,
        note: bridge_storage::AuditNote,
    ) -> crate::rooms::live::BoxFut<Result<(), crate::rooms::talk::StoreFail>> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            let _permit = ops
                .saves
                .admit(Work::Remote)
                .map_err(|_| crate::rooms::talk::StoreFail::Internal)?;
            match ops
                .write(ops.store.remove_ai_participant(&row_id, note))
                .await
            {
                Ok(()) | Err(StoreError::AnchorBehind(_)) => Ok(()),
                Err(StoreError::Refused(_)) => Err(crate::rooms::talk::StoreFail::NotFound),
                Err(e) => Err(Self::fail(&e)),
            }
        })
    }

    fn settings(
        &self,
    ) -> crate::rooms::live::BoxFut<
        Result<Option<bridge_storage::ai_group::AiSettings>, crate::rooms::talk::StoreFail>,
    > {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            ops.store.ai_settings().await.map_err(|e| Self::fail(&e))
        })
    }

    fn icon(
        &self,
        id: String,
    ) -> crate::rooms::live::BoxFut<Result<Option<Vec<u8>>, crate::rooms::talk::StoreFail>> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            ops.store.agent_icon(&id).await.map_err(|e| Self::fail(&e))
        })
    }

    fn create_folder(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
    ) -> Result<bridge_storage::rooms::ChatFolderRecord, String> {
        let ctx = self.root_context()?;
        crate::rooms::talk::chat_folder_create(root, &ctx)
    }

    fn remove_empty_folder(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
    ) -> bool {
        crate::rooms::talk::chat_folder_remove(root, folder)
    }

    fn resolve_folder(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
    ) -> Result<crate::rooms::talk::ResolvedCwd, String> {
        let ctx = self.root_context()?;
        crate::rooms::talk::chat_folder_resolve(root, &ctx, folder)
    }

    fn lane_sessions(
        &self,
    ) -> crate::rooms::live::BoxFut<
        Result<bridge_storage::ai_group::LaneSessions, crate::rooms::talk::StoreFail>,
    > {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            ops.store
                .ai_lane_sessions()
                .await
                .map_err(|e| Self::fail(&e))
        })
    }

    fn set_lane_session(
        &self,
        room_id: String,
        record: Option<bridge_storage::ai_group::LaneSessionRecord>,
    ) -> crate::rooms::live::BoxFut<Result<(), crate::rooms::talk::StoreFail>> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            let _permit = ops
                .saves
                .admit(Work::Remote)
                .map_err(|_| crate::rooms::talk::StoreFail::Internal)?;
            match ops
                .write(ops.store.set_ai_lane_session(&room_id, record))
                .await
            {
                Ok(()) | Err(StoreError::AnchorBehind(_)) => Ok(()),
                Err(e) => Err(Self::fail(&e)),
            }
        })
    }

    fn attach_staging(&self) -> Option<std::path::PathBuf> {
        let ops = self.0.upgrade()?;
        let data = ops.state.config.data_dir.clone()?;
        crate::rooms::talk::attach_staging_in(&data)
    }

    fn place_uploads(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        files: &[crate::rooms::talk::UploadFile],
    ) -> Result<Vec<crate::rooms::talk::PlacedUpload>, &'static str> {
        let ctx = self.root_context().map_err(|_| "attach.folder")?;
        crate::rooms::talk::chat_folder_place(root, &ctx, folder, files)
    }

    fn remove_uploads(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        placed: &[crate::rooms::talk::PlacedUpload],
    ) {
        if let Ok(ctx) = self.root_context() {
            crate::rooms::talk::chat_folder_unplace(root, &ctx, folder, placed);
        }
    }

    fn read_upload(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        rel: &str,
        offset: u64,
        len: usize,
        max_total: u64,
    ) -> Result<(Vec<u8>, u64, bridge_storage::exec_profiles::FileIdRecord), &'static str> {
        let ctx = self.root_context().map_err(|_| "attach.folder")?;
        crate::rooms::talk::chat_folder_read_upload(
            root, &ctx, folder, rel, offset, len, max_total,
        )
    }

    fn exchange_read(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        name: &str,
        offset: u64,
        len: usize,
        max_total: u64,
    ) -> Result<
        (Vec<u8>, u64, bridge_storage::exec_profiles::FileIdRecord),
        crate::desktop::ExchangeFault,
    > {
        let ctx = self
            .root_context()
            .map_err(|_| crate::desktop::ExchangeFault::NoFolder)?;
        crate::rooms::talk::chat_folder_exchange_read(
            root, &ctx, folder, name, offset, len, max_total,
        )
    }

    fn exchange_free(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        name: &str,
    ) -> Result<(), crate::desktop::ExchangeFault> {
        let ctx = self
            .root_context()
            .map_err(|_| crate::desktop::ExchangeFault::NoFolder)?;
        crate::rooms::talk::chat_folder_exchange_free(root, &ctx, folder, name)
    }

    fn exchange_place(
        &self,
        root: &bridge_storage::ai_group::AiSettings,
        folder: &bridge_storage::rooms::ChatFolderRecord,
        name: &str,
        bytes: &[u8],
    ) -> Result<u64, crate::desktop::ExchangeFault> {
        let ctx = self
            .root_context()
            .map_err(|_| crate::desktop::ExchangeFault::NoFolder)?;
        crate::rooms::talk::chat_folder_exchange_place(root, &ctx, folder, name, bytes)
    }

    fn record_audit(
        &self,
        note: bridge_storage::AuditNote,
    ) -> crate::rooms::live::BoxFut<Result<(), crate::rooms::talk::StoreFail>> {
        let ops = self.0.upgrade();
        Box::pin(async move {
            let ops = ops.ok_or(crate::rooms::talk::StoreFail::Internal)?;
            ops.write(ops.store.record_audit(note))
                .await
                .map_err(|e| Self::fail(&e))
        })
    }
}

impl TalkBackend {
    /// The same forbidden places the PC's root check uses (G5 `ai_admin::root_context`). Read
    /// for each call (blocking: called off the runtime's workers). Unknown: `root_forbidden`
    /// (fail closed).
    fn root_context(&self) -> Result<bridge_os::chat_root::RootContext, String> {
        let ops = self
            .0
            .upgrade()
            .ok_or_else(|| "root_forbidden".to_owned())?;
        ai_admin::root_context(ops.state.config.data_dir.clone())
            .map_err(|_| "root_forbidden".to_owned())
    }
}

/// Start `fut` now, and run it to completion even if the returned future is dropped. A panic
/// inside is propagated.
fn detached<T, F>(runtime: &Handle, fut: F) -> impl Future<Output = T> + Send + use<T, F>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let task = runtime.spawn(fut);
    async move {
        match task.await {
            Ok(v) => v,
            Err(e) => match e.try_into_panic() {
                Ok(p) => std::panic::resume_unwind(p),
                // Only cancelled when the whole runtime shuts down, which drops this future too.
                Err(_) => std::future::pending().await,
            },
        }
    }
}

impl Bridge {
    /// [`Bridge::open`] followed by [`PreparedBridge::start_network`].
    pub async fn start(config: BridgeConfig) -> Result<BridgeHandle, StartError> {
        Self::open(config).await?.start_network().await
    }

    /// Like [`Bridge::start`], with a chance to change the store options (fault injection).
    #[cfg(feature = "test-hooks")]
    pub async fn start_with_store(
        config: BridgeConfig,
        adjust: impl FnOnce(&mut StoreOptions),
    ) -> Result<BridgeHandle, StartError> {
        let mut options = Self::store_options(&config)?;
        adjust(&mut options);
        Self::open_inner(config, options, random_bytes)
            .await?
            .start_network()
            .await
    }

    /// Like [`Bridge::open`], with a chance to change the store options (fault injection).
    #[cfg(feature = "test-hooks")]
    pub async fn open_with_store(
        config: BridgeConfig,
        adjust: impl FnOnce(&mut StoreOptions),
    ) -> Result<PreparedBridge, StartError> {
        let mut options = Self::store_options(&config)?;
        adjust(&mut options);
        Self::open_inner(config, options, random_bytes).await
    }

    /// Validate the config and open the store (or create it in an empty data directory). Refuses
    /// if an existing store cannot be fully verified. Opens no socket.
    pub async fn open(config: BridgeConfig) -> Result<PreparedBridge, StartError> {
        let options = Self::store_options(&config)?;
        Self::open_inner(config, options, random_bytes).await
    }

    /// Everything that can be refused before the data directory is touched. `agettalk-bridge
    /// recover` uses exactly these options, so it inspects the store as a start would. Touches
    /// nothing and opens nothing.
    pub fn store_options(config: &BridgeConfig) -> Result<StoreOptions, StartError> {
        config.validate()?;
        let data_dir = config.data_dir.clone().ok_or(ConfigError::NoDataDir)?;
        let record_root = config
            .record_root
            .clone()
            .ok_or(ConfigError::NoRecordRoot)?;
        StoreOptions::check_record_root(&record_root)?;
        let version = Version::parse(env!("CARGO_PKG_VERSION")).ok_or(StartError::Version)?;
        // Linux: the key file that the program unlocked before the start. Nothing else.
        let protector = match &config.key_protector {
            Some(key) => key.0.clone(),
            None => platform_protector()?,
        };
        Ok(StoreOptions::new(
            data_dir,
            protector,
            vec![config.host()?],
            version,
            record_root,
        ))
    }

    /// `random` is always the OS RNG, except in tests of its failure. It is used before anything
    /// else happens. So if it fails, there is no store to close, and no listener exists.
    async fn open_inner(
        config: BridgeConfig,
        options: StoreOptions,
        random: impl FnMut() -> Result<[u8; 8], RngError>,
    ) -> Result<PreparedBridge, StartError> {
        let start = StartValues::new(random)?;
        let (store, loaded) = StoreHandle::open(options).await?;
        // The network of this run, from the saved settings (only for the program). Fails closed:
        // anything that is not accepted, or an address that is not this PC's now, stays on
        // loopback. The addresses are read only now, so a DHCP change shows up at each start.
        let local = if config.use_saved_network {
            crate::netif::lan_addresses()
        } else {
            Vec::new()
        };
        let base = config;
        let (config, running) = crate::config::apply_saved(&base, &loaded.network, &local);
        let fallback = crate::config::bind_fallback(&base, &config);
        match running {
            crate::config::NetworkStatus::Lan(ip) => tracing::warn!(
                %ip,
                "SAME-NETWORK ACCESS IS ON: phones on this PC's network can connect (internet access is off)"
            ),
            crate::config::NetworkStatus::External => tracing::warn!(
                host = %config.advertised_host,
                service = %config.service_addr,
                pairing = %config.pairing_addr,
                "INTERNET ACCESS IS ON (owner's switch): listening on every address of this PC and accepting public source addresses. Pairing still needs the owner's approval on this PC and every connection needs mTLS; port forwarding on the router is the owner's own action"
            ),
            crate::config::NetworkStatus::AddressMissing(ip) => tracing::warn!(
                %ip,
                "same-network access is on, but this address is not this PC's any more: listening on this PC only. Pick an address again on the network settings screen and restart"
            ),
            crate::config::NetworkStatus::Refused => tracing::error!(
                "the saved network settings are not accepted by this build: listening on this PC only, with the default name and ports"
            ),
            crate::config::NetworkStatus::NotUsed
            | crate::config::NetworkStatus::LoopbackOnly
            // Only `start_network` finds this out.
            | crate::config::NetworkStatus::BindFailed => {}
        }
        if let Err(e) = config.validate() {
            // Not expected: `apply_saved` only makes valid configurations. Nothing was written.
            if let Err(cause) = store.close().await {
                tracing::error!(error = %cause, "the storage worker died while the start failed");
            }
            return Err(e.into());
        }
        let network = NetworkInfo {
            saved: loaded.network.clone(),
            started: loaded.network.clone(),
            running,
        };
        let identity: Arc<BridgeIdentity> = Arc::new(loaded.identity);
        // The persisted lock is in place before any connection can be accepted. Device ids are
        // unique: they are the key of the verified store. Stored AI rooms are only loaded here;
        // `start_network` brings them back `interrupted` (nothing runs).
        let rooms =
            crate::rooms::RoomsState::load(loaded.rooms, &loaded.devices, &identity.bridge_id)
                .with_exec_profiles(loaded.exec_profiles);
        let rooms = Arc::new(crate::rooms::Rooms::new(rooms));
        let (saves, registry, conns) = Saves::new(loaded.devices, loaded.emergency_locked, start);
        saves.restore_cert_grace(loaded.cert_grace);
        let state = Arc::new(BridgeState::new(config.clone(), identity, registry, conns));
        Ok(PreparedBridge {
            config,
            store,
            history_key: loaded.history_key,
            history_checkpoint: loaded.history_checkpoint,
            last_seen: loaded.last_seen,
            retention: loaded.retention,
            desktop_vm: loaded.desktop_vm,
            pending_server_key: loaded.pending_server_key,
            state,
            saves,
            first_run: loaded.first_run,
            rooms,
            network,
            fallback,
        })
    }
}

impl PreparedBridge {
    pub fn bridge_id(&self) -> &str {
        &self.state.identity.bridge_id
    }

    pub fn is_emergency_locked(&self) -> bool {
        self.state.is_emergency_locked()
    }

    /// Release the data directory without ever starting the network. Nothing has been written
    /// since the store was opened, so an error only means that the worker died.
    pub async fn close(self) -> Result<(), StoreCause> {
        self.store.close().await
    }

    /// Start the service listener. On an error, the storage worker has ended when this returns.
    pub async fn start_network(self) -> Result<BridgeHandle, StartError> {
        let store = self.store.clone();
        let result = self.start_network_inner().await;
        if result.is_err()
            && let Err(e) = store.close().await
        {
            // Nothing had been written since the store was opened.
            tracing::error!(error = %e, "the storage worker died while the start failed");
        }
        result
    }

    async fn start_network_inner(self) -> Result<BridgeHandle, StartError> {
        let Self {
            config,
            store,
            history_key,
            history_checkpoint,
            last_seen,
            retention,
            desktop_vm,
            pending_server_key,
            mut state,
            saves,
            first_run,
            rooms,
            network: mut network_info,
            fallback,
        } = self;
        let tls = service_server_config(&state.identity, state.registry.clone())
            .map_err(|_| StartError::Tls)?;
        let (listener, config) = match TcpListener::bind(config.service_addr).await {
            Ok(listener) => (listener, config),
            Err(e) => {
                // Only for the saved settings: they change only through a running Bridge, so a
                // start that fails on them could never be repaired from the PC. Addresses named
                // on the command line fail as they are.
                let Some(fallback) = fallback else {
                    return Err(e.into());
                };
                // `state` is not shared before the network starts.
                let Some(only) = Arc::get_mut(&mut state) else {
                    return Err(e.into());
                };
                #[cfg(windows)]
                tracing::error!(
                    addr = %config.service_addr,
                    error = %e,
                    fallback = %fallback.service_addr,
                    "THE SAVED NETWORK SETTINGS CAN'T BE USED: the service port could not be opened (held by another program, kept by Windows, or the address is not ready). Listening on this PC only, with the default ports. Pick other settings on the network screen and restart"
                );
                #[cfg(not(windows))]
                tracing::error!(
                    addr = %config.service_addr,
                    error = %e,
                    fallback = %fallback.service_addr,
                    "THE SAVED NETWORK SETTINGS CAN'T BE USED: the service port could not be opened (held by another program, or the address is not ready). Listening on this computer only, with the default ports. Pick other settings with 'agettalk-admin' and restart"
                );
                let listener = TcpListener::bind(fallback.service_addr).await?;
                only.config = fallback.clone();
                network_info.running = crate::config::NetworkStatus::BindFailed;
                (listener, fallback)
            }
        };
        let service_addr = listener.local_addr()?;
        let service_endpoint = config.service_endpoint(service_addr.port())?;
        let checked = state.clone();
        let pairing = Arc::new(PairingManager::new(
            state.identity.clone(),
            service_endpoint,
            Box::new(move |device_id| checked.may_receive_certificate(device_id)),
        ));
        let network = CancellationToken::new();
        let runtime = Handle::current();
        // Notices a worker that dies while nothing uses the store, or that died before this. It
        // keeps neither the store nor the network open, and ends along with the worker.
        let (died, watching) = (store.died(), saves.clone());
        runtime.spawn(async move {
            if let Some(cause) = died.await {
                tracing::error!(error = %cause, "the storage worker died. Nothing can be saved any more, and locks and revocations only apply until the bridge stops");
                watching.worker_died(&cause);
            }
        });
        let router = crate::service::router(state.clone());
        let _service_task = runtime.spawn(serve(
            listener,
            tls,
            router,
            ListenerKind::Service(state.clone()),
            ListenerLimits {
                drain_timeout: Duration::ZERO,
                max_connections: config.max_service_connections,
                handshake_timeout: config.handshake_timeout,
                request_timeout: None,
                sources: config.service_sources,
                accept: config.accepted_sources(),
            },
            ListenerStop::new(network.clone()),
        ));
        tracing::info!(
            addr = %service_addr,
            fingerprint = %state.identity.server_fingerprint(),
            first_run,
            emergency_locked = state.is_emergency_locked(),
            "service listener started (mTLS)"
        );
        let ops = Arc::new(Ops {
            history: std::sync::OnceLock::new(),
            saves,
            rooms,
            hooks: state.hooks.clone(),
            state,
            pairing,
            store,
            emergency_writes: tokio::sync::Mutex::new(()),
            pairing_starts: tokio::sync::Mutex::new(()),
            pairing_start_slots: Arc::new(Semaphore::new(MAX_PAIRING_STARTS)),
            exec_measure_slots: Arc::new(Semaphore::new(crate::rooms::exec::MEASURE_SLOTS)),
            vendor_checks: Mutex::new(std::collections::BTreeSet::new()),
            vendor_measure_slots: Arc::new(Semaphore::new(1)),
            vendor_seen: Mutex::new(std::collections::BTreeMap::new()),
            #[cfg(test)]
            vendor_home: Mutex::new(None),
            pairing_listener: Mutex::new(None),
            pairing_qr: Mutex::new(None),
            network_info: Mutex::new(network_info),
            pairing_port: config.pairing_addr.port(),
            settings_writes: tokio::sync::Mutex::new(()),
            pc: pc_admin::PcAdmin::new(last_seen, retention).with_desktop_vm(desktop_vm),
            keys: key_ops::KeyBook::new(pending_server_key),
            ai: ai_admin::AiAdmin::new(),
            service_addr,
            first_run,
            network,
            runtime,
            #[cfg(feature = "test-hooks")]
            service_task: _service_task,
            #[cfg(test)]
            after_install_hook: Mutex::new(None),
            #[cfg(test)]
            after_cut_hook: Mutex::new(None),
            #[cfg(test)]
            admit_hook: Mutex::new(None),
            #[cfg(test)]
            after_register_hook: Mutex::new(None),
        });
        // The phone-facing rooms (S5-2): one host-key store and one pending saver for all of
        // their connections.
        let host_keys: Arc<dyn bridge_remote::hostkey::HostKeyStore> =
            Arc::new(crate::rooms::DaemonHostKeys::new(
                ops.rooms.clone(),
                Arc::new(PendingHostKeySaver::new(Arc::downgrade(&ops))),
            ));
        let live = crate::rooms::live::Live::start(
            ops.rooms.clone(),
            Arc::new(LiveBackend(Arc::downgrade(&ops))),
            host_keys,
        );
        let _ = ops.state.live.set(live.clone());
        let _ = ops.state.renew.set(renew_ops::OpsRenewer::new(&ops));
        let _ = ops.state.key_acks.set(key_ops::OpsKeyAcks::new(&ops));
        ops.publish_key_notice();
        ops.spawn_pc_admin();
        // AI rooms (S6b): stored ones come back `interrupted`, none starts by itself. After the
        // line above, so that a lock or revocation from now on reaches them through the hooks;
        // a lock from before is read by `enable_ai` itself.
        let log = ops
            .open_history(config.data_dir.clone(), history_key, history_checkpoint)
            .await;
        live.enable_ai(
            Arc::new(crate::rooms::ai::PtyLauncher),
            Arc::new(bridge_rooms::clock::SystemClock),
            crate::rooms::ai::bridge_environment(),
            log,
        )
        .await;
        let handle = BridgeHandle { ops, owner: true };
        // G5's root-change hook (G7): the AI talk group's lanes. After `enable_ai`, so that a
        // root change from now on ends them; before it nothing could run a lane.
        let hook = Arc::new(LaneRootHook(Arc::downgrade(&handle.ops)));
        if !handle.set_ai_root_hook(hook) {
            tracing::error!("the AI root hook was already registered");
        }
        // The orchestrator and MCP wiring (P3e2). Every build gate is on since 2026-12-10 (owner
        // decision); the owner's switches (default off) decide: no listener is bound, no token
        // is issued and the task store below is not used until the owner turns a switch on
        // (`start_orchestration` builds the orchestrator once `delegation_read` or `scheduler` is
        // in effect, at the start or after the switch).
        // The profiles' stored `mcp` permission (approved profiles only). Read only when a lane
        // starts with MCP in effect or by the orchestrator, so inert while the switches are off.
        let mut startup = crate::rooms::live::ai_rooms::OrchStartup {
            profiles: Some(Arc::new(
                crate::rooms::ai::mcp_profiles::ExecMcpProfiles::new(&handle.ops.rooms),
            )),
            // The agent browser's folder (temporary profiles only; made on its first start).
            browser_dir: config.data_dir.as_ref().map(|d| d.join(bridge_storage::BROWSER_DIR)),
            // Its saved logins (read only by a fill or a list, step 5).
            browser_store: Some(Arc::new(handle.ops.store.clone())),
            // The desktop VM's idle time: the setting changes it in place (`desktopVmSet`).
            desktop_idle: Some(handle.ops.pc.desktop_idle()),
            ..Default::default()
        };
        // The orchestrator's tasks in `history.db` plus the store's standing approvals and
        // schedules (P3b adapter). No history (it could not be opened): no task store, so no
        // orchestrator (fail closed). Building it reads nothing.
        if let Some(history) = handle.ops.history.get().cloned() {
            // The scheduler's records (store, rollback-protected cursor) and the occurrence
            // claim (history). Used only once `scheduler` is in effect.
            startup.sched_store = Some(Arc::new(crate::sched::ports::StorageSched {
                store: handle.ops.store.clone(),
                history: history.clone(),
            }));
            startup.task_store = Some(Arc::new(crate::orch::store_impl::StorageTaskStore::new(
                history,
                Arc::new(handle.ops.store.clone()),
                Arc::new(bridge_rooms::clock::SystemClock),
            )));
        }
        if crate::mcp::gate::any_build_gate_on() {
            if let Ok(Some(f)) = handle.ops.store.ai_features().await {
                startup.toggles = crate::mcp::gate::toggles_from(&f.owner_toggles);
            }
            // None saved: the default port (the listener opens only while `mcp_server` is in
            // effect, `McpRuntime::reconcile`).
            startup.mcp_port = Some(mcp_reg_env::stored_or_default_port(&handle.ops.store).await);
        }
        live.enable_orchestration(startup).await;
        // The owner's "phone attach" switch (design `attachments.md` §12 item 1: on unless the
        // owner turned it off; the store unreadable: off, fail closed).
        let attach_on =
            mcp_reg_env::phone_attach_at_start(handle.ops.store.ai_features().await);
        live.ai_set_phone_attach(attach_on);
        handle.ops.give_default_agents().await;
        // SEC-PROF-11: profiles whose CLI updated itself while the Bridge was off, on their own
        // task (an owner's change waits for nothing here; each goes through `exec_change`).
        handle.ops.vendor_sweep();
        Ok(handle)
    }
}

impl Ops {
    /// At start: the CLI profiles whose agent metadata nobody has set get the default handle
    /// and kind (`ExecBook::default_agent_changes`), so that the phone offers them as agents.
    /// Each goes through the owner's `execProfileAgentSet` path (digest check, store rules,
    /// emergency lock, audit `change=agent`). Best effort: a refusal is logged (profile ID and
    /// reason, never the handle) and tried again at the next start.
    async fn give_default_agents(self: &Arc<Self>) {
        for (id, change) in self.rooms.exec_default_agent_changes() {
            match self.exec_change(change).await {
                Ok(_) => {
                    tracing::info!(profile = %id, "an execution profile got its default agent handle and kind");
                }
                Err(e) => {
                    tracing::warn!(profile = %id, error = %e, "an execution profile did not get its default agent handle");
                }
            }
        }
    }
}

/// G5's [`ai_admin::AiRootHook`] over the AI talk group's lanes (G7): counts the running lanes
/// for the owner's review, ends them all when the root changed (`session.ended{root_changed}`).
struct LaneRootHook(Weak<Ops>);

impl ai_admin::AiRootHook for LaneRootHook {
    fn running_lanes(&self) -> usize {
        self.0.upgrade().map_or(0, |ops| ops.ai_running_lanes())
    }

    fn root_changed(&self, change: ai_admin::AiRootChanged) -> usize {
        let n = self.0.upgrade().map_or(0, |ops| ops.ai_root_changed());
        tracing::info!(
            revision = change.revision,
            lanes = n,
            "AI root changed; lanes ended"
        );
        n
    }
}

/// What [`BridgeHandle::schedule_env`] returns: the schedule store and the scheduler, if built.
type ScheduleEnv = (
    Arc<dyn crate::sched::ports::SchedStore>,
    Option<Arc<crate::sched::Scheduler>>,
);

impl BridgeHandle {
    /// Internal state, for tests only. Even this cannot change devices or the lock.
    #[cfg(feature = "test-hooks")]
    pub fn state(&self) -> &Arc<BridgeState> {
        &self.ops.state
    }

    /// Pause points for tests.
    #[cfg(feature = "test-hooks")]
    pub fn hooks(&self) -> &Hooks {
        &self.ops.hooks
    }

    /// Whether the service listener and all its connections have ended and given back their
    /// slots, for tests.
    #[cfg(feature = "test-hooks")]
    pub fn service_ended(&self) -> bool {
        self.ops.service_task.is_finished()
    }

    /// Register a device without pairing, for tests only. Durable and tracked, like a real
    /// registration.
    #[cfg(feature = "test-hooks")]
    pub async fn seed_device(&self, record: DeviceRecord) -> Result<(), StoreError> {
        let permit = self.ops.saves.admit(Work::Safety);
        let permit = permit.map_err(|_| StoreError::Closed)?;
        let call = self.ops.store.register_device(record.clone());
        self.ops.write(call).await?;
        self.ops
            .saves
            .add_registered(record, &permit)
            .map_err(|_| StoreError::Refused("duplicate device"))
    }

    /// For tests only: returns a call that locks in memory, but neither saves the lock nor ends
    /// any pairing. So only the other checks of the lock can notice it.
    #[cfg(feature = "test-hooks")]
    pub fn memory_only_lock(&self) -> impl Fn() + Send + Sync + use<> {
        let saves = self.ops.saves.clone();
        move || saves.lock_memory_only()
    }

    /// For tests only: the store without any tracking, to keep its worker busy in a way that the
    /// bridge knows nothing about.
    #[cfg(feature = "test-hooks")]
    pub fn untracked_store(&self) -> StoreHandle {
        self.ops.store.clone()
    }

    /// For tests only: register a connection like a listener would.
    #[cfg(feature = "test-hooks")]
    pub fn register_connection(&self, id: &str, ws: bool) -> Result<ConnGuard, RegisterError> {
        let conns = &self.ops.state.conns;
        if ws {
            conns.register_ws(id)
        } else {
            conns.register(id)
        }
    }

    /// A second handle to the same bridge for the admin server. Dropping it stops nothing: only
    /// the owner's handle does. It keeps the bridge's state alive while it exists, but not the
    /// store, which a shutdown closes on its own.
    pub(crate) fn shared(&self) -> BridgeHandle {
        BridgeHandle {
            ops: self.ops.clone(),
            owner: false,
        }
    }

    pub fn service_addr(&self) -> SocketAddr {
        self.ops.service_addr
    }

    /// The name shown to phones, from the configuration.
    pub fn server_name(&self) -> &str {
        &self.ops.state.config.server_name
    }

    /// How many different devices have a live connection now.
    pub fn connected_device_count(&self) -> usize {
        self.ops.state.conns.connected_devices()
    }

    /// Live connections of each device that has any.
    pub fn connections_by_device(&self) -> std::collections::HashMap<String, usize> {
        self.ops.state.conns.connections_by_device()
    }

    /// When `device` was last seen connected (J1), unix seconds: noted every 30 s while it has a
    /// connection, kept across restarts. `None`: not recorded.
    pub fn last_seen(&self, device: &str) -> Option<i64> {
        self.ops.pc.last_seen(device)
    }

    /// The newest refused connections, newest first, and the count per reason (J2).
    pub(crate) fn connection_refusals(&self) -> (Vec<crate::refusals::RefusedEntry>, [u64; 5]) {
        self.ops.state.refusals.recent()
    }

    /// Every AI room for the PC (J3, B5). `None`: this Bridge runs no AI rooms.
    pub(crate) fn ai_activity(&self) -> Option<Vec<crate::rooms::live::ai_rooms::AiActivity>> {
        let live = self.ops.state.live.get()?;
        Some(live.ai.get()?.activity(live))
    }

    /// End every AI CLI process (J4): see `Ops::cli_end_all`.
    pub(crate) fn cli_end_all(
        &self,
    ) -> impl Future<Output = Result<pc_admin::CliEnded, crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.cli_end_all()
    }

    /// The retention periods in effect (H4).
    pub fn retention(&self) -> bridge_storage::retention::Retention {
        self.ops.pc.retention()
    }

    /// Save the retention periods (H4): see `Ops::retention_set`.
    pub fn retention_set(
        &self,
        r: bridge_storage::retention::Retention,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        self.ops.retention_set(r)
    }

    /// The desktop VM setting in effect.
    pub fn desktop_vm(&self) -> bridge_storage::desktop_vm::DesktopVmSettings {
        self.ops.pc.desktop_vm()
    }

    /// Save the desktop VM setting: see `Ops::desktop_vm_set`.
    pub fn desktop_vm_set(
        &self,
        s: bridge_storage::desktop_vm::DesktopVmSettings,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        self.ops.desktop_vm_set(s)
    }

    /// Delete one AI room's history on the PC (H4): see `Ops::pc_history_clear`.
    pub(crate) fn pc_history_clear(
        &self,
        room_id: String,
    ) -> impl Future<Output = Result<bool, pc_admin::PcHistoryError>> + Send + use<> {
        self.ops.pc_history_clear(room_id)
    }

    /// The server key, its certificate and an announced next key (SEC-KEY-*), from memory.
    pub(crate) fn keys_info(&self) -> key_ops::KeysInfo {
        self.ops.keys_info()
    }

    /// A new server certificate for the same key (SEC-KEY-02): see `Ops::server_cert_renew`.
    pub(crate) fn server_cert_renew(
        &self,
    ) -> impl Future<Output = Result<(OffsetDateTime, bool), crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.server_cert_renew()
    }

    /// Announce a next server key (SEC-KEY-04): see `Ops::server_key_prepare`.
    pub(crate) fn server_key_prepare(
        &self,
    ) -> impl Future<Output = Result<(key_ops::NextInfo, bool), crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.server_key_prepare()
    }

    /// Drop the announced next server key: see `Ops::server_key_cancel`.
    pub(crate) fn server_key_cancel(
        &self,
    ) -> impl Future<Output = Result<(String, bool), crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.server_key_cancel()
    }

    /// Switch to the announced server key (SEC-KEY-05): see `Ops::server_key_activate`.
    pub(crate) fn server_key_activate(
        &self,
        fingerprint: String,
    ) -> impl Future<Output = Result<key_ops::KeysReplaced, crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.server_key_activate(fingerprint)
    }

    /// The CA-lost procedure (SEC-KEY-07): see `Ops::device_ca_reset`. Destructive: every device
    /// is revoked.
    pub(crate) fn device_ca_reset(
        &self,
    ) -> impl Future<Output = Result<key_ops::KeysReplaced, crate::rooms::ChangeError>> + Send + use<>
    {
        self.ops.device_ca_reset()
    }

    pub fn bridge_id(&self) -> &str {
        &self.ops.state.identity.bridge_id
    }

    /// The pin shown to mobiles. Stable across restarts.
    pub fn server_fingerprint(&self) -> String {
        self.ops.state.identity.server_fingerprint()
    }

    /// True if this start created a new identity in an empty data directory.
    pub fn is_first_run(&self) -> bool {
        self.ops.first_run
    }

    /// All registered devices, including revoked ones.
    pub fn devices(&self) -> Vec<DeviceRecord> {
        self.ops.state.registry.list()
    }

    pub fn is_emergency_locked(&self) -> bool {
        self.ops.state.is_emergency_locked()
    }

    /// A `Work::Config` admission for a change run on its own task outside this module (the
    /// admin pipe's CLI registration writes, `admin/mcp_reg.rs`): held until it ends.
    pub(crate) fn admit_config_change(&self) -> Result<Permit, crate::rooms::ChangeError> {
        pc_admin::admitted(&self.ops, Work::Config)
    }

    /// What to show the owner. `epoch` goes back into [`Self::emergency_unlock`].
    pub fn lock_view(&self) -> LockView {
        self.ops.saves.lock_view()
    }

    /// The newest `limit` audit entries, oldest first. Rejections that could not be recorded are
    /// not in it; see [`ShutdownView::missed_rejections`].
    ///
    /// All reads share a small limit (`Busy`), and are refused once shutdown has begun. A read
    /// counts until it really ends, even if the returned future is dropped.
    pub fn audit_log(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditEntry>, ReadError>> + Send + use<> {
        let store = self.ops.store.clone();
        self.ops.read(async move { store.audit_log(limit).await })
    }

    /// Anti-rollback input for `bridge_security::update::verify_manifest`. Limited like
    /// [`Self::audit_log`].
    pub fn update_state(
        &self,
    ) -> impl Future<Output = Result<UpdateState, ReadError>> + Send + use<> {
        let store = self.ops.store.clone();
        self.ops.read(async move { store.update_state().await })
    }

    /// Rejections since this process started that could not be recorded in the audit log, or
    /// possibly not. The count is **lost when the process ends**. The log itself does not show
    /// the gap either: it has no entry for that, and adding one would change the stored format.
    ///
    /// Test only: it would hide a poisoned state. Read [`ShutdownView::missed_rejections`] with
    /// [`ShutdownView::poisoned`] instead (A31).
    #[cfg(all(test, windows))]
    fn missed_rejections(&self) -> MissedRejections {
        self.ops.saves.missed_rejections()
    }

    /// Store the result of `state_after_install`. Refuses to lower any field. Answers `Closed`
    /// once shutdown has begun, and `NotSaved` if too many operations are still in progress.
    pub fn record_update_state(
        &self,
        new: UpdateState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send + use<> {
        let task = self.ops.saves.admit(Work::Update).map(|permit| {
            let ops = self.ops.clone();
            detached(&self.ops.runtime, async move {
                let _permit = permit;
                ops.write(ops.store.record_update_state(new)).await
            })
        });
        async move {
            match task {
                Ok(task) => task.await,
                Err(NotAdmitted::ShuttingDown) => Err(StoreError::Closed),
                Err(NotAdmitted::Busy) => Err(StoreError::NotSaved(StoreCause::temporary(
                    "too many operations are still in progress",
                ))),
            }
        }
    }

    /// PC-side action: accept a pairing start, or refuse it **before anything is started**.
    /// Every check here only reads: a refusal opens, closes, withdraws and saves nothing
    /// (A20). The checks, in order: the state's mutex is not poisoned (A31), a start slot is
    /// free, not locked, not shutting down, saving has not stopped, and no session is active.
    /// The accepted start checks all but the first again when it runs; see [`StartTicket`] and
    /// [`StartFailure`].
    ///
    /// Safe to call concurrently: starts run one at a time, and an active session is never
    /// replaced. A session that has returned its certificate and only repeats it does not count
    /// as active; the start ends it. Only a few starts can be in progress or waiting; any more
    /// are refused with `TooManyStarts`. Each one counts until its ticket's future ends or is
    /// dropped.
    pub fn begin_pairing_start(&self) -> Result<StartTicket, StartRefusal> {
        let ops = &self.ops;
        if ops.saves.is_poisoned() {
            return Err(StartRefusal::Poisoned);
        }
        let slot = ops
            .pairing_start_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StartRefusal::TooManyStarts)?;
        if ops.state.is_emergency_locked() {
            return Err(StartRefusal::EmergencyLocked);
        }
        if ops.network.is_cancelled() {
            return Err(StartRefusal::ShuttingDown);
        }
        if let Some(cause) = ops.saves.stopped() {
            return Err(StartRefusal::SavingStopped(cause));
        }
        if ops
            .pairing
            .active_session(OffsetDateTime::now_utc())
            .is_some()
        {
            return Err(StartRefusal::PairingActive);
        }
        Ok(StartTicket {
            ops: ops.clone(),
            slot,
        })
    }

    /// [`Self::begin_pairing_start`], then the start, for the console. Decides the acceptance
    /// when it is called.
    pub fn start_pairing(
        &self,
    ) -> impl Future<Output = Result<PairingSession, PairingStartError>> + Send + use<> {
        let ticket = self.begin_pairing_start();
        async move { Ok(ticket?.outcome().await?) }
    }

    /// The active session, for example if the answer to [`Self::start_pairing`] was lost.
    pub fn active_pairing(&self) -> Option<Uuid> {
        self.ops.pairing.active_session(OffsetDateTime::now_utc())
    }

    /// The QR of this session again, while it is the current session and the phone has not
    /// used its token. **Secret**: show it on the PC screen only; never log it. Changes nothing,
    /// except that it forgets the QR of a session that is not open any more.
    ///
    /// Only in the phase `open` itself, read under the pairing manager's mutex: never once the
    /// token is used, nor while approving, after an approval or a rejection. The session may
    /// leave `open` right after that read, before the QR is copied; its token is then already
    /// used, so the copy lets nobody in.
    pub fn pairing_qr(&self, session_id: Uuid) -> Result<QrPayloadSecret, QrRefusal> {
        let now = OffsetDateTime::now_utc();
        // Not with the QR mutex held: never take it together with another one.
        let current = self.ops.pairing.admin_view(now).filter(|p| {
            p.session_id == session_id
                && !matches!(p.phase, SessionPhase::ResultReturned | SessionPhase::Ended)
        });
        let open = current
            .as_ref()
            .is_some_and(|p| p.phase == SessionPhase::Open);
        let mut kept = self
            .ops
            .pairing_qr
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let ours = matches!(&*kept, Some((id, _)) if *id == session_id);
        if !open {
            // It has left `open`, or ended: the QR is of no use any more.
            let old = if ours { kept.take() } else { None };
            drop(kept);
            drop(old);
            return Err(match (current, ours) {
                (None, false) => QrRefusal::Stale,
                _ => QrRefusal::NotOpen,
            });
        }
        match &*kept {
            Some((_, Some(qr))) if ours => copy_qr(qr).ok_or(QrRefusal::Unavailable),
            _ => Err(QrRefusal::Unavailable),
        }
    }

    /// End this session and no other. Takes effect at once and never waits for a start. Only
    /// requests already in progress may still finish. If the session had approved a device but
    /// never sent its certificate, that device is withdrawn and returned here.
    pub fn cancel_pairing(&self, session_id: Uuid) -> Result<Vec<RevokeApplied>, PairingError> {
        self.ops.cancel_pairing(session_id)
    }

    /// The request the PC owner can reject, or approve once it has a code. It has no code until
    /// the phone's reveal has been checked.
    pub fn pending_pairing(&self) -> Option<PendingView> {
        self.ops.pairing.pending(OffsetDateTime::now_utc())
    }

    /// The current session and its waiting request, from one moment, for the owner to look at.
    /// What the owner approves must be made from this ([`PairingRequestShown::to_approve`]).
    /// `None` if no session is active. The code is wiped when this is dropped.
    pub fn pairing_shown(&self) -> Option<PairingShown> {
        self.ops.pairing_shown(OffsetDateTime::now_utc())
    }

    /// The current session's phase, remaining time and request, from one read under the
    /// pairing manager's mutex, for the admin server. Also a session that has ended, until the
    /// next one starts. **The code inside is secret**: never log it.
    pub fn pairing_view(&self) -> Option<AdminPairing> {
        self.ops.pairing.admin_view(OffsetDateTime::now_utc())
    }

    /// PC-side approval of exactly what the owner was shown, and the only way to approve.
    /// Accepts it, or refuses it **before anything is started**: a refusal changes nothing, not
    /// even the shutdown state's revision, nor the pairing (A20, A31). In order, in one step
    /// under the `Saves` mutex: it is not poisoned (`Poisoned`), not shutting down and not too
    /// busy (`ShuttingDown`, `Busy`), not locked (`EmergencyLocked`), and every field of `shown`
    /// is what the live pairing has (`Changed`).
    ///
    /// The last check is [`PairingManager::reserve_approval`]: all six fields are compared with
    /// the live session and request under the pairing manager's mutex, and in the same step the
    /// request becomes `approving`. So only the pairing that was compared can be approved after
    /// this. If its session ends meanwhile, the accepted approval ends with
    /// [`ApproveFailure::StoppedBeforeWrite`], and never approves something else. If the
    /// approval stops before signing (a lock, a task that never runs), the reservation is
    /// released: the request is pending again if its session is still open. The lock is
    /// checked again after the disk write. The approval runs to its end whether or not anybody
    /// waits for it. The limit on operations never applies to the withdrawal of an approval
    /// that was accepted.
    pub fn begin_approve(&self, shown: &ApprovalShown) -> Result<ApproveTicket, ApproveRefusal> {
        self.begin_approve_at(Some(shown), OffsetDateTime::now_utc())
    }

    fn begin_approve_at(
        &self,
        shown: Option<&ApprovalShown>,
        now: OffsetDateTime,
    ) -> Result<ApproveTicket, ApproveRefusal> {
        let approval = self.approval_at(shown, now)?;
        let task = detached(&self.ops.runtime, approval);
        Ok(ApproveTicket(Box::pin(task)))
    }

    /// The admission of an approval, and the approval itself, which has not started yet. Only
    /// [`Self::begin_approve_at`] runs it (in a task of its own, which nothing drops), and the
    /// tests, to drop it at a point of their choice.
    fn approval_at(
        &self,
        shown: Option<&ApprovalShown>,
        now: OffsetDateTime,
    ) -> Result<
        impl Future<Output = Result<DeviceRecord, ApproveFailure>> + Send + use<>,
        ApproveRefusal,
    > {
        #[cfg(test)]
        {
            let hook = self.ops.admit_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook(&self.ops);
            }
        }
        let shown = shown.map(|shown| ShownApproval {
            session_id: shown.session_id,
            pairing_id: &shown.pairing_id,
            sas: shown.sas.expose(),
            device_spki_fingerprint: &shown.device_spki_fingerprint,
            device_name: &shown.device_name,
            platform: &shown.platform,
        });
        // One step under the `Saves` mutex: not poisoned, admitted, not locked (nobody can lock
        // while it is held), and only then the reservation. So a refused admission never
        // touches the pairing, and a refused reservation needs no permit to be released: a
        // refusal changes neither the pairing nor the revision (A20, A31).
        let (permit, reserved) = self
            .ops
            .saves
            .admit_checked(Work::Normal, || {
                if self.ops.state.is_emergency_locked() {
                    return Err(ApproveRefusal::EmergencyLocked);
                }
                let shown = shown.as_ref().ok_or(ApproveRefusal::Changed)?;
                self.ops
                    .pairing
                    .reserve_approval(shown, now)
                    .map_err(|_: NotShown| ApproveRefusal::Changed)
            })
            .map_err(|e| match e {
                NotChecked::Poisoned => ApproveRefusal::Poisoned,
                NotChecked::NotAdmitted(NotAdmitted::ShuttingDown) => ApproveRefusal::ShuttingDown,
                NotChecked::NotAdmitted(NotAdmitted::Busy) => ApproveRefusal::Busy,
                NotChecked::Refused(refusal) => refusal,
            })?;
        let ops = self.ops.clone();
        Ok(async move { ops.approve(reserved, now, &permit).await })
    }

    /// For the console, which only shows the pairing id: approve the pending request with this
    /// id **as it is now**, through [`Self::begin_approve`]. It binds the id and nothing else
    /// that the owner may have seen. The admin server must use [`Self::begin_approve`].
    pub fn approve_pairing(
        &self,
        pairing_id: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<DeviceRecord, ApproveError>> + Send + use<> {
        let shown = self.ops.pairing_shown(now).and_then(|p| {
            let request = p.request.filter(|r| r.pairing_id == pairing_id)?;
            request.to_approve(p.session_id)
        });
        let ticket = self.begin_approve_at(shown.as_ref(), now);
        async move { Ok(ticket?.outcome().await?) }
    }

    /// Reject the pending pairing, before or after the reveal. **Takes effect when this is
    /// called**, whatever happens to its audit entry. The returned future only waits for that
    /// entry; its result does not depend on it, so a caller that must answer at once can drop
    /// it. A shutdown does not wait for the entry before it closes the store. But the store
    /// cannot close before a write that has reached it has ended, and once it has closed, the
    /// shutdown is not over until an entry that had not reached it has been answered `Closed`
    /// and counted. An entry that is not written is logged and counted in
    /// [`ShutdownView::missed_rejections`].
    pub fn reject_pairing(
        &self,
        pairing_id: &str,
    ) -> impl Future<Output = Result<(), PairingError>> + Send + use<> {
        let now = OffsetDateTime::now_utc();
        let result = self
            .ops
            .pairing
            .reject(pairing_id, now)
            .map(|()| self.ops.record_rejection());
        async move {
            result?.recorded().await;
            Ok(())
        }
    }

    /// [`Self::reject_pairing`] for exactly the session and request that the owner was shown.
    /// Rejects nothing else: the session and pairing id are compared, and the request rejected,
    /// in one step under the pairing manager's mutex ([`PairingManager::reject_shown`]). A
    /// refusal rejected nothing.
    pub fn reject_shown(
        &self,
        session_id: Uuid,
        pairing_id: &str,
    ) -> Result<RejectAudit, RejectRefusal> {
        let now = OffsetDateTime::now_utc();
        match self.ops.pairing.reject_shown(session_id, pairing_id, now) {
            Ok(()) => Ok(self.ops.record_rejection()),
            Err(NotShown::StaleSession) => Err(RejectRefusal::StaleSession),
            Err(NotShown::Changed) => Err(RejectRefusal::Changed),
        }
    }

    /// Revoke a device. Before this returns, every later check refuses it and its connections
    /// are told to stop, so a slow or failing disk cannot delay that. They drop their sockets
    /// when their tasks next run, which takes at most the time for a close frame. Data that was
    /// already handed to the OS may still arrive (see `service.rs`). `None` if the device is
    /// unknown. Requests for the same device share one running save. Safe to call again after
    /// an error; that retries the save. If the device is known to be revoked on disk, nothing
    /// is written again, and the result is there at once.
    pub fn begin_revoke(&self, device_id: &str) -> Option<RevokeApplied> {
        self.ops.revoke(device_id)
    }

    /// [`Self::begin_revoke`], then wait for the save. `Ok` means the revocation is on disk too.
    pub fn revoke_device(
        &self,
        device_id: &str,
    ) -> impl Future<Output = Result<RevokeResult, RevokeError>> + Send + use<> {
        let applied = self.begin_revoke(device_id);
        async move {
            match applied {
                Some(applied) => applied.saved().await,
                None => Ok(RevokeResult::NotFound),
            }
        }
    }

    /// **PC only** (admin channel, console). Change the SSH/DB configuration: profiles, SSH keys,
    /// host keys, approval keys. `Ok` means in effect and on disk. See `rooms/mod.rs`.
    ///
    /// Nothing happens until this is polled. Then, in this order: the file that the request
    /// names is read (on a blocking thread), the change is checked against the current state,
    /// and only a change that passes is admitted (`ShuttingDown`, `Busy`). So a refusal changes
    /// nothing, not even the unsaved revision (A20). An admitted change runs to its end even if
    /// the future is dropped; it is checked again before its write, and a refusal found only
    /// then (the state changed in between) has shown it as a running operation for a moment.
    pub async fn config_change(
        &self,
        request: crate::rooms::ChangeRequest,
    ) -> Result<crate::rooms::ChangeDone, crate::rooms::ChangeError> {
        use crate::rooms::{ChangeError, read_input};
        // Reading a named file blocks: not on the event loop, and with no mutex held.
        let (request, file) = tokio::task::spawn_blocking(move || {
            let file = read_input(&request);
            (request, file)
        })
        .await
        .map_err(|_| ChangeError::Internal)?;
        let file = file?;
        self.ops
            .clone()
            .admitted_change(request, file, Work::Config)
            .await
    }

    /// The saved network settings and what this run made of them, with the ports in use now
    /// (service, pairing; the pairing port is the one asked for, 0 for any).
    pub fn network_info(&self) -> (NetworkInfo, u16, u16) {
        let info = self
            .ops
            .network_info
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        (info, self.ops.service_addr.port(), self.ops.pairing_port)
    }

    /// Save the network settings: see `Ops::network_set`. Admitted when called; `Ok(true)`
    /// means saved with the rollback protection behind.
    pub fn network_set(
        &self,
        settings: bridge_storage::network::NetworkSettings,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        self.ops.network_set(settings)
    }

    /// Give or take `room.create` of a paired device: see `Ops::permission_set`.
    pub fn device_permission_set(
        &self,
        device_id: &str,
        permission: &'static str,
        granted: bool,
    ) -> impl Future<Output = Result<bool, crate::rooms::ChangeError>> + Send + use<> {
        self.ops.permission_set(device_id.to_owned(), permission, granted)
    }

    /// **PC only.** Step 1 of an execution-profile change (S5a, `rooms/exec.rs`): open and measure
    /// the files and folders that the request names, on a blocking thread, with no mutex held and
    /// nothing admitted. Over [`crate::rooms::exec::MEASURE_LIMIT`], or for a file over
    /// [`crate::rooms::exec::MEASURE_FILE_MAX`], it is `FileUnreadable`; at most
    /// [`crate::rooms::exec::MEASURE_SLOTS`] run at once, and one more is `Busy` (the slot is
    /// held until the blocking thread ended, so a timeout can't pile up work).
    pub fn exec_measure(
        &self,
        request: crate::rooms::exec::ExecRequest,
    ) -> impl Future<Output = Result<crate::rooms::exec::ExecChange, crate::rooms::ChangeError>>
    + Send
    + use<> {
        use crate::rooms::ChangeError;
        use crate::rooms::exec::{ExecRequest, MEASURE_LIMIT, measure};
        use std::sync::atomic::{AtomicBool, Ordering};
        // A reapproval measures what is stored now.
        let stored = match &request {
            ExecRequest::Reapprove { id, .. } => self.ops.rooms.exec_spec(id),
            _ => None,
        };
        let slots = self.ops.exec_measure_slots.clone();
        // Set when nobody waits any more (timeout, or the caller went away): the blocking
        // thread then stops before it reads the next file.
        struct GiveUp(Arc<AtomicBool>);
        impl Drop for GiveUp {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        async move {
            // Full: refused before anything is read (`NotStarted`: too many operations).
            let slot = slots.try_acquire_owned().map_err(|_| ChangeError::Busy)?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _give_up = GiveUp(cancel.clone());
            let task = tokio::task::spawn_blocking(move || {
                // Free when the work really ended, not when the timeout did.
                let _slot = slot;
                measure(request, stored, &cancel)
            });
            match tokio::time::timeout(MEASURE_LIMIT, task).await {
                Ok(Ok(measured)) => measured,
                Ok(Err(_)) => Err(ChangeError::Internal),
                Err(_) => Err(ChangeError::FileUnreadable),
            }
        }
    }

    /// Step 2: plan, admit and run a measured change; see `Ops::exec_change`. Admitted when
    /// called. A review is answered at once and changes nothing.
    pub fn exec_change(
        &self,
        change: crate::rooms::exec::ExecChange,
    ) -> impl Future<Output = Result<crate::rooms::exec::ExecDone, crate::rooms::ChangeError>>
    + Send
    + use<> {
        self.ops.exec_change(change)
    }

    /// SEC-PROF-11 for one profile (`bridge/vendor_update.rs`, the cheap look) on its own task:
    /// when the PC reads an agent's MCP state. Never awaited (a measurement can take long); an
    /// approval it makes shows from the next read on.
    pub(crate) fn exec_vendor_update_later(&self, profile_id: &str) {
        self.ops
            .vendor_update_later(profile_id.to_owned(), vendor_update::Look::Cheap);
    }

    /// SEC-PROF-11 for every CLI profile, on its own task (the PC's profile lists).
    pub(crate) fn exec_vendor_sweep(&self) {
        self.ops.vendor_sweep();
    }

    /// **Tests only**: the home folder the vendor-update checks use (see `Ops::vendor_home`).
    #[cfg(test)]
    pub(crate) fn set_vendor_home_for_test(&self, home: std::path::PathBuf) {
        *self
            .ops
            .vendor_home
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(home);
    }

    /// **Tests only**: whether any vendor-update check runs now.
    #[cfg(test)]
    pub(crate) fn vendor_checks_idle_for_test(&self) -> bool {
        self.ops
            .vendor_checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    /// The identity check of an execution profile against its files now; see
    /// `Ops::exec_identity_check`. The start of an AI room (S6) runs it too.
    pub async fn exec_identity_check(
        &self,
        profile_id: &str,
    ) -> Result<Vec<bridge_rooms::exec_profile::ReapprovalReason>, crate::rooms::ChangeError> {
        self.ops
            .clone()
            .exec_identity_check(profile_id.to_owned())
            .await
    }

    /// The SSH/DB room state, for reads (admin lists) and for S5-2.
    pub fn rooms(&self) -> &Arc<crate::rooms::Rooms> {
        &self.ops.rooms
    }

    /// What the PC's MCP registration commands use (P3g2): the store's orchestration records,
    /// the static tokens of the MCP endpoint's shared registry, the data directory, the owner's
    /// home folder and the build gates. `None` before the orchestration wiring exists (no AI
    /// group store) or without a data directory: every such command is then `internal`.
    pub(crate) fn mcp_reg_env(&self) -> Option<crate::admin::mcp_reg::McpRegEnv> {
        let wire = self.ops.state.live.get()?.orch_wire()?;
        let data_dir = self.ops.state.config.data_dir.clone()?;
        Some(crate::admin::mcp_reg::McpRegEnv {
            store: Arc::new(mcp_reg_env::OpsMcpRegStore {
                ops: Arc::downgrade(&self.ops),
            }),
            tokens: Arc::new(mcp_reg_env::RegistryStaticTokens {
                registry: wire.registry.clone(),
            }),
            data_dir,
            home: crate::admin::mcp_reg::default_home(),
            build: bridge_rooms::features::build_enabled,
            lane_config: crate::admin::mcp_reg::lane_config,
        })
    }

    /// What the PC's schedule commands use (P4e, `admin/schedule.rs`): the schedule records
    /// (store and history, as the scheduler has them) and the scheduler if one was built (the
    /// `scheduler` feature was in effect at the start or after the owner's switch). `None`: no
    /// history (it could not be opened), so no schedule store.
    /// The store and whether `browser_credentials` is in effect, for the PC's saved-login
    /// commands (`admin/browser_sites.rs`).
    pub(crate) fn browser_env(&self) -> (StoreHandle, bool) {
        let on = self
            .ops
            .state
            .live
            .get()
            .and_then(|l| l.orch_wire())
            .is_some_and(|w| w.browser_credentials_on());
        (self.ops.store.clone(), on)
    }

    pub(crate) fn schedule_env(&self) -> Option<ScheduleEnv> {
        let history = self.ops.history.get()?.clone();
        let store: Arc<dyn crate::sched::ports::SchedStore> =
            Arc::new(crate::sched::ports::StorageSched {
                store: self.ops.store.clone(),
                history,
            });
        let scheduler = self
            .ops
            .state
            .live
            .get()
            .and_then(|l| l.orch_wire())
            .and_then(|w| w.scheduler());
        Some((store, scheduler))
    }

    /// The persistent host-key trust store for the SSH adapter (S5-2). An unknown key is kept as
    /// pending, in memory at once and on disk in a save of its own; only the PC owner trusts it.
    pub fn host_key_store(&self) -> Arc<dyn bridge_remote::hostkey::HostKeyStore> {
        let saver = Arc::new(PendingHostKeySaver::new(Arc::downgrade(&self.ops)));
        Arc::new(crate::rooms::DaemonHostKeys::new(
            self.ops.rooms.clone(),
            saver,
        ))
    }

    /// Lock immediately. When this returns, the lock is on, and all connections and pairing have
    /// been told to stop, even if the disk is stuck or the store is closed. Sockets are dropped
    /// as for [`Self::begin_revoke`]. It takes only short in-memory mutexes. The save runs on
    /// its own; see [`LockApplied::saved`].
    pub fn lock_now(&self) -> LockApplied {
        self.ops.lock()
    }

    /// [`Self::lock_now`], then wait for the save. Returns the number of connections cut.
    pub fn emergency_lock(&self) -> impl Future<Output = Result<usize, LockError>> + Send + use<> {
        self.lock_now().saved()
    }

    /// Lift the emergency lock. Local only: never call this from a network handler.
    ///
    /// `expected_epoch` is the epoch the owner was shown when they decided to unlock
    /// ([`LockView::epoch`] or [`LockApplied::epoch`]). Never read it just before this call:
    /// that could be a newer lock the owner knows nothing about.
    ///
    /// Accepts the unlock, or refuses it **before anything is started**, in one critical section
    /// ([`UnlockRefusal`]): a refusal changes nothing (A20). An epoch from an earlier process is
    /// refused as `EpochMismatch`, except with a chance of about 2^-52. So is the largest
    /// possible epoch, which could stand for more than one lock. A lock that is already lifted
    /// is `NotLocked`. Only one unlock runs at a time; the others get `InProgress`, even for
    /// the same epoch. The accepted unlock checks the epoch again before the write and in the
    /// step that lifts the lock, and runs to its end whether or not anybody waits for it.
    pub fn begin_unlock(&self, expected_epoch: LockEpoch) -> Result<UnlockTicket, UnlockRefusal> {
        let permit = self.ops.saves.admit_unlock(expected_epoch)?;
        let ops = self.ops.clone();
        let task = detached(&self.ops.runtime, async move {
            let _permit = permit;
            ops.hooks.at(HookPoint::Unlock).await;
            ops.unlock(expected_epoch).await
        });
        Ok(UnlockTicket(Box::pin(task)))
    }

    /// [`Self::begin_unlock`], then wait for its outcome, for the console. Decides the
    /// acceptance when it is called.
    pub fn emergency_unlock(
        &self,
        expected_epoch: LockEpoch,
    ) -> impl Future<Output = Result<UnlockOutcome, UnlockRefusal>> + Send + use<> {
        let ticket = self.begin_unlock(expected_epoch);
        async move { Ok(ticket?.outcome().await) }
    }

    /// Start shutting down, or look at a shutdown in progress. Never waits. The network and
    /// pairing stop at once, and only locks and revocations are still accepted. Then, with no
    /// time limit:
    /// 1. Wait for every accepted operation, including its later writes.
    /// 2. Retry each unsaved lock and revocation once, unless nothing can be saved any more.
    /// 3. If everything is saved, close the store. If not, stay in `BlockedUnsaved` with the
    ///    store open, until the owner's next lock or revocation saves it, or the owner
    ///    forces it.
    /// 4. Until the store has closed, locks and revocations are still accepted and reported
    ///    normally. This waits until the storage worker has ended, **however long that takes**.
    ///    Nothing ever ends it automatically. `exit_blockers` says why it is still waiting. Then
    ///    the phase is the first that applies of: `ClosedUnsaved` if anything is unsaved, too
    ///    late to be saved, or uncertain; `ClosedSavingFailed` if saving stopped or audit entries
    ///    of rejections are missing; `ClosedProtectionBehind` if the rollback protection was not
    ///    updated; and `Closed`.
    ///
    /// If the task that runs all this panics, the shutdown stays where it was, with
    /// `shutdown_failed` and `ExitBlocker::ShutdownFailed`, and never ends by itself.
    pub fn begin_shutdown(&self) -> ShutdownView {
        self.ops.begin_shutdown();
        self.ops.saves.view()
    }

    /// Progress of the shutdown and everything a restart might undo. Also valid while running.
    pub fn shutdown_view(&self) -> ShutdownView {
        self.ops.saves.view()
    }

    /// Notifies about every change of [`Self::shutdown_view`] and of the lock's save state.
    pub fn watch_changes(&self) -> watch::Receiver<()> {
        self.ops.saves.subscribe()
    }

    /// For the thread that ends the process after a forced shutdown. It stays valid after this
    /// handle is gone, but keeps neither the store nor the network open.
    pub fn shutdown_watch(&self) -> ShutdownWatch {
        ShutdownWatch(self.ops.saves.clone())
    }

    /// Everything that a state reply of the admin server says about the lock, the unsaved
    /// changes and the shutdown, with its `seq`, from one critical section. See [`AdminView`].
    pub fn admin_view(&self) -> AdminView {
        self.ops.saves.admin_view()
    }

    /// The `seq` of a reply that carries no state, in the same order as [`Self::admin_view`].
    /// `None` once there is none left.
    pub fn next_seq(&self) -> Option<u64> {
        self.ops.saves.next_seq()
    }

    /// **The only way to force a shutdown** outside the tests: give up on unsaved locks and
    /// revocations, and on everything that is still running, for exactly the state that the
    /// owner was shown and confirmed (`bridge_admin`'s prepared reply). See [`SavesGate`]. With
    /// nothing unsaved, it is always refused, whatever is stuck.
    ///
    /// This exits nothing itself. The commit sets the flag that the exit thread reads
    /// ([`ShutdownWatch::is_forced`]), and [`Self::shutdown`] returns `Forced`. **Nothing may run
    /// any cleanup then, not even through `std::process::exit` or by returning from `main`**: the
    /// storage worker may be in the middle of a write. The program ends through `exit.rs`. Until
    /// then, operations that are still running may finish.
    pub fn force_gate(&self) -> SavesGate<'_> {
        SavesGate(&self.ops.saves)
    }

    /// The committed forced shutdown, if there is one, to answer repeats of its request. Also
    /// after a panic poisoned the state: see `ForceGate`.
    pub fn force_record(&self) -> Option<bridge_admin::proto::ForceRecord> {
        self.ops.saves.force_record()
    }

    /// **The only way to abandon a shutdown** (A30-가): end, with code 5, a shutdown that can't
    /// finish by itself and has nothing unsaved, for exactly the state that the owner was shown
    /// and confirmed (`bridge_admin`'s prepared reply). See [`SavesGate`] for what it compares,
    /// and why it also works with a poisoned state. It never gives up on anything unsaved.
    ///
    /// Like [`Self::force_gate`], this exits nothing itself: the commit sets the flag that the
    /// exit thread reads ([`ShutdownWatch::is_abandoned`]).
    pub fn abandon_gate(&self) -> SavesGate<'_> {
        SavesGate(&self.ops.saves)
    }

    /// The committed abandon, if there is one, to answer repeats of its request. Also after a
    /// panic poisoned the state.
    pub fn abandon_record(&self) -> Option<bridge_admin::proto::AbandonRecord> {
        self.ops.saves.abandon_record()
    }

    /// **Test only** (`test-hooks`): a thread panics while it holds the state's mutex, which
    /// poisons it for the rest of the process.
    #[cfg(feature = "test-hooks")]
    pub fn poison_for_test(&self) {
        self.ops.saves.poison();
    }

    /// **Test only** (`test-hooks`): make every remote-room audit write fail, to show that a
    /// command whose audit entry is not on disk never runs.
    #[cfg(feature = "test-hooks")]
    pub fn fail_room_audits_for_test(&self, fail: bool) {
        if let Some(live) = self.ops.state.live.get() {
            live.fail_audits
                .store(fail, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// **Test only** (`test-hooks`): new remote sessions run their timers on `clock`.
    #[cfg(feature = "test-hooks")]
    pub fn set_room_clock_for_test(&self, clock: Arc<dyn bridge_rooms::clock::Clock>) {
        if let Some(live) = self.ops.state.live.get() {
            live.set_clock_for_test(clock);
        }
    }

    /// **Test only** (`test-hooks`): stop (or restart) the 1 s room ticker, so that a test
    /// controls when timers are enforced.
    #[cfg(feature = "test-hooks")]
    pub fn pause_room_ticker_for_test(&self, paused: bool) {
        if let Some(live) = self.ops.state.live.get() {
            live.pause_ticks
                .store(paused, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// **Test only** (`test-hooks`): moves the clock of the 30 s rule (A33) forward, as if the
    /// store's close had lasted that much longer.
    #[cfg(feature = "test-hooks")]
    pub fn advance_clock_for_test(&self, by: std::time::Duration) {
        self.ops.saves.advance_clock(by);
    }

    /// **Test only** (`test-hooks`): force for this revision, comparing nothing else. Outside the
    /// tests, only [`Self::force_gate`] can force. Pass the `unsaved_revision` of the view that
    /// was shown; the error does not say what the current value is.
    #[cfg(feature = "test-hooks")]
    pub fn force_shutdown(&self, unsaved_revision: u64) -> Result<(), ForceError> {
        self.ops.saves.force(unsaved_revision)
    }

    /// [`Self::begin_shutdown`], then wait until it [is over](ShutdownPhase::is_over). **Always
    /// check the phase and `unsaved`**: only `Closed` means that nothing was unsaved and
    /// everything was protected. After every end except `Forced`, the storage worker has ended,
    /// and the same directory can be opened again, unless the worker died (`uncertain`). The view
    /// is from the moment it was over. A later lock or revocation is only in a new
    /// [`Self::shutdown_view`]. **Does not return while an operation, a read or the close is
    /// stuck, or something is unsaved**, except when forced.
    pub fn shutdown(&self) -> impl Future<Output = ShutdownView> + Send + use<> {
        self.begin_shutdown();
        let saves = self.ops.saves.clone();
        async move {
            let mut changed = saves.subscribe();
            loop {
                changed.borrow_and_update();
                let view = saves.view();
                if view.phase.is_over() {
                    return view;
                }
                // `saves` owns the sender, so this cannot fail.
                let _ = changed.changed().await;
            }
        }
    }
}

/// Whether one bridge's shutdown was forced, from [`BridgeHandle::shutdown_watch`]. Needs no
/// runtime. Holds the shutdown state only: the store closes, and the network stops, as if it did
/// not exist.
#[derive(Clone)]
pub struct ShutdownWatch(Arc<Saves>);

impl ShutdownWatch {
    /// Whether a forced shutdown has been committed. Reads one atomic flag, which the commit sets
    /// in the step that commits it: it takes no lock and allocates nothing, so a panic or a stuck
    /// thread elsewhere cannot keep the exit thread from seeing it. Never becomes false again.
    pub fn is_forced(&self) -> bool {
        self.0.is_forced()
    }

    /// Whether an abandoned shutdown has been committed (code 5). The same as
    /// [`Self::is_forced`] in every other way.
    pub fn is_abandoned(&self) -> bool {
        self.0.is_abandoned()
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        if !self.owner {
            return;
        }
        // The storage worker exits by itself once the last `Ops` reference is gone.
        self.ops.network.cancel();
        self.ops.saves.stop_connections();
        self.ops.rooms.shutdown_sessions();
        if let Some(live) = self.ops.state.live.get() {
            live.stop_scheduler();
        }
        if let Some(ai) = self.ops.ai() {
            ai.rooms.on_bridge_shutdown();
        }
    }
}

#[cfg(all(test, windows))]
pub(crate) mod tests {
    use super::*;
    use crate::conns::{MAX_WIRE, START_LIMIT};
    use crate::saves::{
        ExitBlocker, MAX_READS, MAX_RECORDS, OperationKind, RunningOperations, SaveItem, SaveState,
        ShutdownPhase,
    };
    use bridge_storage::test_support::TestRoot;
    use bridge_storage::{AuditEvent, FaultPoint};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;

    struct TestDir(TestRoot);

    impl TestDir {
        fn new() -> Self {
            Self(TestRoot::new())
        }

        fn config(&self) -> BridgeConfig {
            BridgeConfig {
                data_dir: Some(self.0.data()),
                record_root: Some(self.0.record_root()),
                service_addr: "127.0.0.1:0".parse().unwrap(),
                pairing_addr: "127.0.0.1:0".parse().unwrap(),
                ..BridgeConfig::default()
            }
        }
    }

    /// F2: an emergency lock landing between `start_pairing`'s initial check and the stop-token
    /// install (i.e. across the bind `.await`) must not leave a pairing listener open.
    #[tokio::test]
    async fn lock_inside_start_pairing_window_refuses_and_closes() {
        let dir = TestDir::new();
        let h = Bridge::start(dir.config()).await.unwrap();
        let set_hook = |hook: InstallHook| {
            *h.ops.after_install_hook.lock().unwrap() = Some(hook);
        };
        let assert_nothing_open = || {
            let l = h.ops.pairing_listener.lock().unwrap().clone().unwrap();
            assert!(l.stop.cut.is_cancelled(), "listener left open");
            assert!(l.released.is_cancelled());
            assert_eq!(h.active_pairing(), None);
        };
        // Memory only, so that only the second check can notice it.
        set_hook(Box::new(|ops| ops.saves.lock_memory_only()));
        let e = within(h.start_pairing()).await.err().unwrap();
        assert!(
            matches!(e, PairingStartError::Failed(StartFailure::EmergencyLocked)),
            "{e}"
        );
        assert_nothing_open();

        // A lock that has already been lifted again when the second check runs.
        let epoch = h.lock_view().epoch;
        assert!(h.ops.saves.lift_lock(epoch));
        set_hook(Box::new(|ops| {
            let epoch = ops.lock().epoch;
            assert!(ops.saves.lift_lock(epoch));
        }));
        let e = within(h.start_pairing()).await.err().unwrap();
        assert!(
            matches!(e, PairingStartError::Failed(StartFailure::EmergencyLocked)),
            "{e}"
        );
        assert_nothing_open();

        // A shutdown in the same window.
        set_hook(Box::new(|ops| ops.begin_shutdown()));
        let e = within(h.start_pairing()).await.err().unwrap();
        assert!(
            matches!(e, PairingStartError::Failed(StartFailure::ShuttingDown)),
            "{e}"
        );
        assert_nothing_open();
        assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
    }

    /// A start without a data directory is refused; there is no in-memory mode.
    #[tokio::test]
    async fn start_without_data_dir_is_refused() {
        assert!(matches!(
            Bridge::start(BridgeConfig::default()).await,
            Err(StartError::Config(ConfigError::NoDataDir))
        ));
    }

    /// A start without a record root, or with one that is not valid, is refused before anything
    /// is touched. That includes the real one: no test can ever use it.
    #[tokio::test]
    async fn start_without_a_valid_record_root_is_refused() {
        let dir = TestDir::new();
        let start = |record_root| {
            let config = BridgeConfig {
                record_root,
                ..dir.config()
            };
            async move { Bridge::start(config).await.err().unwrap() }
        };
        let e = start(None).await;
        assert!(
            matches!(e, StartError::Config(ConfigError::NoRecordRoot)),
            "{e}"
        );
        for bad in [
            "",
            "Software",
            r"Software\Microsoft\Windows",
            r"HKCU\Software\AGETTALK-Test-x",
            crate::config::RECORD_ROOT,
        ] {
            let e = start(Some(bad.into())).await;
            let refused = matches!(&e, StartError::Store(OpenError::RecordRoot(r)) if r == bad);
            assert!(refused, "{bad}: {e}");
        }
        assert!(!dir.0.data().exists(), "something was created");
    }

    /// A regression must fail the test, not hang it. For waits that need no store progress, or
    /// only a few steps of it.
    async fn within<F: Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("timed out")
    }

    /// How long [`while_it_progresses`] accepts that nothing changes at all.
    const QUIET_LIMIT: Duration = Duration::from_secs(20);
    /// However much changes, a wait that takes longer than this is a hang.
    const PROGRESS_LIMIT: Duration = Duration::from_secs(120);
    /// Opening a store has no progress that a test could watch.
    const OPEN_LIMIT: Duration = Duration::from_secs(60);

    /// Like `within`, for anything that waits for the store, often for many writes in a row. On
    /// a slow disk that other tests use too, they can take longer together. So this fails only
    /// if nothing at all changes for [`QUIET_LIMIT`], or the whole wait takes longer than
    /// [`PROGRESS_LIMIT`]. A write that is stuck, or a lost wakeup, still fails the test. None of
    /// these limits proves a safety rule: they only turn a hang into a failure.
    async fn while_it_progresses<F: Future>(h: &BridgeHandle, f: F) -> F::Output {
        let deadline = tokio::time::Instant::now() + PROGRESS_LIMIT;
        let mut changed = h.watch_changes();
        let mut f = std::pin::pin!(f);
        loop {
            changed.borrow_and_update();
            tokio::select! {
                biased;
                out = &mut f => return out,
                change = tokio::time::timeout(QUIET_LIMIT, changed.changed()) => {
                    change.expect("nothing progressed").unwrap();
                }
                () = tokio::time::sleep_until(deadline) => {
                    panic!("not done after {PROGRESS_LIMIT:?}, although it progressed");
                }
            }
        }
    }

    /// For a start, which opens the store.
    async fn opening<F: Future>(f: F) -> F::Output {
        tokio::time::timeout(OPEN_LIMIT, f)
            .await
            .expect("the store did not open in time")
    }

    /// Starts a bridge whose next commit (once armed) blocks until released. Returns the arming
    /// switch, a receiver that fires when a commit is blocked, and the release sender.
    async fn start_blocking(
        dir: &TestDir,
    ) -> (
        Arc<BridgeHandle>,
        Arc<AtomicBool>,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        mpsc::Sender<()>,
    ) {
        let (h, armed, blocked, release, _) = start_faulty(dir).await;
        (h, armed, blocked, release)
    }

    /// Like `start_blocking`. While the last switch is on, commits that do not block fail with
    /// nothing written. A commit that was already blocked still succeeds.
    async fn start_faulty(
        dir: &TestDir,
    ) -> (
        Arc<BridgeHandle>,
        Arc<AtomicBool>,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        mpsc::Sender<()>,
        Arc<AtomicBool>,
    ) {
        let armed = Arc::new(AtomicBool::new(false));
        let failing = Arc::new(AtomicBool::new(false));
        let (blocked_tx, blocked_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let (arm, fail) = (armed.clone(), failing.clone());
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if p != FaultPoint::BeforeCommit {
                    return Ok(());
                }
                if arm.swap(false, Ordering::SeqCst) {
                    let _ = blocked_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                } else if fail.load(Ordering::SeqCst) {
                    return Err(std::io::Error::other("injected disk failure"));
                }
                Ok(())
            }));
        })
        .await
        .unwrap();
        (Arc::new(h), armed, blocked_rx, release_tx, failing)
    }

    /// Shut down cleanly, restart, and return (locked, devices).
    async fn restart(h: Arc<BridgeHandle>, dir: &TestDir) -> (bool, Vec<DeviceRecord>) {
        let view = while_it_progresses(&h, h.shutdown()).await;
        assert_eq!((view.phase, view.unsaved), (ShutdownPhase::Closed, vec![]));
        drop(h);
        read_state(dir).await
    }

    async fn read_state(dir: &TestDir) -> (bool, Vec<DeviceRecord>) {
        let h = opening(Bridge::start(dir.config())).await.unwrap();
        let state = (h.is_emergency_locked(), h.devices());
        while_it_progresses(&h, h.shutdown()).await;
        state
    }

    async fn wait_for_phase(h: &BridgeHandle, phase: ShutdownPhase) -> ShutdownView {
        let mut changed = h.watch_changes();
        while_it_progresses(h, async {
            loop {
                changed.borrow_and_update();
                let view = h.shutdown_view();
                if view.phase == phase {
                    return view;
                }
                changed.changed().await.unwrap();
            }
        })
        .await
    }

    fn revoked(devices: &[DeviceRecord]) -> bool {
        devices.len() == 1 && devices[0].revoked_at.is_some()
    }

    async fn seed(h: &BridgeHandle, id: &str) {
        let now = OffsetDateTime::now_utc();
        h.seed_device(DeviceRecord {
            device_id: id.into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "0a".into(),
            not_after: now + time::Duration::days(1),
            registered_at: now,
            revoked_at: None,
            permissions: Default::default(),
            device_spki_fingerprint: None,
        })
        .await
        .unwrap();
    }

    /// A lock that arrives while an unlock is being written wins, in memory and on disk. This
    /// runs on a single-threaded runtime: the blocked disk write must not block it either.
    #[tokio::test]
    async fn lock_during_unlock_write_wins_in_memory_and_on_disk() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let first = h.lock_now();
        let epoch = first.epoch;
        first.saved().await.unwrap();
        armed.store(true, Ordering::SeqCst);
        let unlock = h.emergency_unlock(epoch);
        within(blocked.recv()).await.unwrap();

        // The event loop is alive while the store worker is stuck in the write.
        let ticks = Arc::new(AtomicUsize::new(0));
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            ticks.fetch_add(1, Ordering::SeqCst);
        }
        assert_eq!(ticks.load(Ordering::SeqCst), 5);

        let lock = h.lock_now();
        release.send(()).unwrap();
        assert_eq!(within(unlock).await, Ok(UnlockOutcome::Superseded));
        within(lock.saved()).await.unwrap();
        assert!(h.is_emergency_locked());
        assert!(restart(h, &dir).await.0, "the newer lock was lost on disk");
    }

    /// With L1's write stuck, unlock U1 waits behind it, and then L2 arrives. U1 was meant for
    /// L1 and must not lift L2. A normal unlock request is refused while a lock is being saved,
    /// so U1 skips that first check: the epoch alone must be enough.
    #[tokio::test]
    async fn queued_unlock_cannot_lift_newer_lock() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        armed.store(true, Ordering::SeqCst);
        let l1 = h.lock_now();
        within(blocked.recv()).await.unwrap();
        assert_eq!(
            within(h.emergency_unlock(l1.epoch)).await,
            Err(UnlockRefusal::LockSavePending)
        );
        // Polled once: U1 is now in the queue behind L1's write.
        let (ops, epoch) = (h.ops.clone(), l1.epoch);
        let mut u1 = Box::pin(async move { ops.unlock(epoch).await });
        assert!(futures_util::poll!(&mut u1).is_pending());
        let l2 = h.lock_now();
        release.send(()).unwrap();
        let u1 = within(u1).await;
        let l1 = within(l1.saved()).await;
        let l2 = within(l2.saved()).await;
        let memory = h.is_emergency_locked();
        let disk = restart(h, &dir).await.0;
        assert_eq!(
            (u1, l1, l2, memory, disk),
            (UnlockOutcome::Superseded, Ok(0), Ok(0), true, true),
            "(U1, L1, L2, locked in memory, locked after restart)"
        );
    }

    /// The same race with an unlock that waits behind another unlock. The public API refuses a
    /// second unlock, so U2 skips that check. The epoch counts from the moment of the call.
    #[tokio::test]
    async fn second_queued_unlock_cannot_lift_newer_lock() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let l1 = h.lock_now();
        let epoch = l1.epoch;
        within(l1.saved()).await.unwrap();
        armed.store(true, Ordering::SeqCst);
        let u1 = h.emergency_unlock(epoch);
        within(blocked.recv()).await.unwrap();
        assert_eq!(
            within(h.emergency_unlock(epoch)).await,
            Err(UnlockRefusal::InProgress)
        );
        // Polled once: U2 is now in the queue behind U1's write.
        let ops = h.ops.clone();
        let mut u2 = Box::pin(async move { ops.unlock(epoch).await });
        assert!(futures_util::poll!(&mut u2).is_pending());
        let l2 = h.lock_now();
        // A request that arrives now with the old epoch is refused at once.
        assert_eq!(
            within(h.emergency_unlock(epoch)).await,
            Err(UnlockRefusal::EpochMismatch)
        );
        release.send(()).unwrap();
        assert_eq!(within(u1).await, Ok(UnlockOutcome::Superseded));
        assert_eq!(within(u2).await, UnlockOutcome::Superseded);
        assert_eq!(within(l2.saved()).await, Ok(0));
        assert!(h.is_emergency_locked());
        assert!(restart(h, &dir).await.0);
    }

    /// A lock that a valid unlock lifted before it was saved is reported as superseded, also if
    /// a newer lock shares its save. The newer one is saved. (The public API refuses an unlock
    /// while a lock save is pending, so this unlock skips that check.)
    #[tokio::test]
    async fn superseded_lock_is_not_reported_as_saved() {
        for relock in [false, true] {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            let save = h.hooks().pause_next(HookPoint::LockSave);
            let l1 = h.lock_now();
            within(save.reached).await.unwrap();
            assert_eq!(
                within(h.ops.unlock(l1.epoch)).await,
                UnlockOutcome::Unlocked
            );
            assert!(!h.is_emergency_locked());
            let l2 = relock.then(|| h.lock_now());
            drop(save.release);
            assert_eq!(
                within(l1.saved()).await,
                Err(LockError::Superseded { connections_cut: 0 })
            );
            if let Some(l2) = l2 {
                assert_eq!(within(l2.saved()).await, Ok(0));
            }
            assert_eq!(h.is_emergency_locked(), relock);
            assert_eq!(restart(h, &dir).await.0, relock);
        }
    }

    /// An unlock that cleared the lock on disk and then lost to a newer lock puts the lock back
    /// itself, without relying on the newer lock's own save (which is held back here). If that
    /// fails, the owner is told that the lock may not survive a restart.
    #[tokio::test]
    async fn losing_unlock_restores_the_lock_on_disk_or_says_so() {
        for fails in [false, true] {
            let dir = TestDir::new();
            let (h, armed, mut blocked, release, failing) = start_faulty(&dir).await;
            let l1 = h.lock_now();
            let epoch = l1.epoch;
            within(l1.saved()).await.unwrap();
            armed.store(true, Ordering::SeqCst);
            let unlock = h.emergency_unlock(epoch);
            within(blocked.recv()).await.unwrap();
            failing.store(fails, Ordering::SeqCst);
            let save = h.hooks().pause_next(HookPoint::LockSave);
            let l2 = h.lock_now();
            release.send(()).unwrap();
            let result = within(unlock).await;
            if fails {
                assert!(
                    matches!(&result, Ok(UnlockOutcome::LockMayBeLost(_))),
                    "{result:?}"
                );
                failing.store(false, Ordering::SeqCst);
            } else {
                assert_eq!(result, Ok(UnlockOutcome::Superseded));
            }
            let last = within(h.audit_log(1)).await.unwrap()[0].event;
            assert_eq!(
                last == bridge_storage::AuditEvent::EmergencyLocked,
                !fails,
                "{last:?}"
            );
            assert_eq!(h.lock_view().save, Some(SaveState::Pending));
            drop(save.release);
            assert_eq!(within(l2.saved()).await, Ok(0));
            assert!(restart(h, &dir).await.0);
        }
    }

    /// Both outcomes of a failed unlock write: the lock is on disk from before, or it never was.
    /// A failed save of a second lock does not take back that the first one is on disk.
    #[tokio::test]
    async fn failed_writes_report_what_is_on_disk() {
        let dir = TestDir::new();
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        failing.store(true, Ordering::SeqCst);
        let lock = h.lock_now();
        let epoch = lock.epoch;
        assert!(matches!(
            within(lock.saved()).await,
            Err(LockError::NotPersisted { .. })
        ));
        assert_eq!(h.lock_view().save, Some(SaveState::NotSaved));
        assert!(matches!(
            within(h.emergency_unlock(epoch)).await,
            Ok(UnlockOutcome::LockMayBeLost(_))
        ));

        failing.store(false, Ordering::SeqCst);
        within(h.emergency_lock()).await.unwrap();
        failing.store(true, Ordering::SeqCst);
        assert_eq!(within(h.emergency_lock()).await, Ok(0));
        assert_eq!(h.lock_view().save, Some(SaveState::Saved));
        assert!(matches!(
            within(h.emergency_unlock(h.lock_view().epoch)).await,
            Ok(UnlockOutcome::StillLocked(_))
        ));
        assert!(h.is_emergency_locked());
        failing.store(false, Ordering::SeqCst);
        assert!(restart(h, &dir).await.0);
    }

    /// With the disk stuck, a lock still takes effect before the call returns, from any thread,
    /// and repeated locks do not pile up saves. All of them are saved in the end.
    #[tokio::test]
    async fn lock_is_immediate_while_storage_is_stuck() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        armed.store(true, Ordering::SeqCst);
        let revoke = h.begin_revoke("dev-a").unwrap();
        within(blocked.recv()).await.unwrap();
        let conn = h.ops.state.conns.register("dev-b").unwrap();
        // Not a runtime thread.
        let h2 = h.clone();
        let locks: Vec<_> = std::thread::spawn(move || (0..50).map(|_| h2.lock_now()).collect())
            .join()
            .unwrap();
        assert!(conn.token.is_cancelled() && h.is_emergency_locked());
        // The stuck revocation, and at most one running and one waiting lock save.
        assert!(h.shutdown_view().running_operations <= 3);
        release.send(()).unwrap();
        for lock in locks {
            // `conn` is cut but stays registered until it is dropped, so every lock counts it.
            assert_eq!(within(lock.saved()).await, Ok(1));
        }
        within(revoke.saved()).await.unwrap();
        drop(conn);
        assert!(restart(h, &dir).await.0);
    }

    /// F6: a shutdown waits for operations that were accepted but have not reached the storage
    /// queue yet. Meanwhile the network is off, and only locks and revocations are accepted.
    #[tokio::test]
    async fn shutdown_waits_for_accepted_work_that_is_not_queued_yet() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        let lock_save = h.hooks().pause_next(HookPoint::LockSave);
        let revocation_save = h.hooks().pause_next(HookPoint::RevocationSave);
        let lock = h.lock_now();
        let first = h.begin_revoke("dev-a").unwrap();
        within(lock_save.reached).await.unwrap();
        within(revocation_save.reached).await.unwrap();

        let shutdown = h.shutdown();
        assert!(h.ops.network.is_cancelled(), "the network must stop first");
        assert!(h.ops.state.conns.register("dev-b").is_err());
        assert!(matches!(
            within(h.start_pairing()).await,
            Err(PairingStartError::Refused(
                StartRefusal::EmergencyLocked | StartRefusal::ShuttingDown
            ))
        ));
        let approve = h.approve_pairing("x", OffsetDateTime::now_utc());
        assert!(matches!(
            within(approve).await,
            Err(ApproveError::Refused(ApproveRefusal::ShuttingDown))
        ));
        let unlock = h.emergency_unlock(lock.epoch);
        assert_eq!(within(unlock).await, Err(UnlockRefusal::ShuttingDown));
        // Both are still accepted, and join the saves that are waiting.
        let second = h.begin_revoke("dev-a").unwrap();
        let second_lock = h.lock_now();
        // The shutdown task gets every chance to close the store too early.
        let mut shutdown = Box::pin(shutdown);
        for _ in 0..100 {
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            tokio::task::yield_now().await;
        }
        let view = h.shutdown_view();
        assert_eq!(
            (view.phase, view.running_operations, view.unsaved.len()),
            (ShutdownPhase::Draining, 2, 2)
        );
        let store = h.ops.store.clone();
        within(store.audit_log(1))
            .await
            .expect("the store is closed");
        // But a new read through the handle is refused.
        let read = within(h.audit_log(1)).await;
        assert_eq!(read, Err(ReadError::ShuttingDown));

        drop((lock_save.release, revocation_save.release));
        assert_eq!(within(lock.saved()).await, Ok(0));
        assert_eq!(within(second_lock.saved()).await, Ok(0));
        assert_eq!(within(first.saved()).await, Ok(RevokeResult::Revoked));
        assert_eq!(within(second.saved()).await, Ok(RevokeResult::Revoked));
        assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);

        // Nothing can be written any more, but the lock is already on disk.
        assert_eq!(within(h.emergency_lock()).await, Ok(0));
        drop(h);
        let (locked, devices) = read_state(&dir).await;
        assert!(locked && revoked(&devices));
    }

    /// After the store has closed, locks and revocations still take effect in memory, and are
    /// reported and listed as not saved.
    #[tokio::test]
    async fn lock_and_revocation_after_closing_are_reported_as_not_saved() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
        let lock = h.lock_now();
        assert_eq!(h.shutdown_view().phase, ShutdownPhase::ClosedUnsaved);
        // A second wait must not report a clean end either.
        let view = within(h.shutdown()).await;
        assert_eq!(view.phase, ShutdownPhase::ClosedUnsaved);
        assert_eq!(view.unsaved.len(), 1);
        let revoke = h.begin_revoke("dev-a").unwrap();
        assert!(h.is_emergency_locked() && revoked(&h.devices()));
        assert_eq!(
            within(lock.saved()).await,
            Err(LockError::NotPersisted {
                connections_cut: 0,
                source: StoreError::Closed
            })
        );
        assert_eq!(
            within(revoke.saved()).await,
            Err(RevokeError::NotPersisted(StoreError::Closed))
        );
        assert_eq!(h.shutdown_view().unsaved.len(), 2);
    }

    /// F6: an approval in progress at shutdown never becomes deliverable, and the shutdown also
    /// waits for its second write, the withdrawal.
    #[tokio::test]
    async fn shutdown_during_approval_waits_for_the_withdrawal() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();

        // Accepted, but nothing was started yet.
        let phone = Phone::pending(&h, now).await;
        armed.store(true, Ordering::SeqCst);
        let approval = h.approve_pairing(&phone.id, now);
        within(blocked.recv()).await.unwrap();
        let withdrawal = h.hooks().pause_next(HookPoint::RevocationSave);
        let mut shutdown = Box::pin(h.shutdown());
        assert!(phone.status(&h).is_err());
        release.send(()).unwrap();
        within(withdrawal.reached).await.unwrap();
        for _ in 0..100 {
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            tokio::task::yield_now().await;
        }
        let view = h.shutdown_view();
        assert_eq!(view.phase, ShutdownPhase::Draining);
        assert_eq!(view.unsaved.len(), 1);
        assert_eq!(view.unsaved[0].1, SaveState::Pending);
        drop(withdrawal.release);
        assert!(matches!(
            within(approval).await,
            Err(ApproveError::Failed(ApproveFailure::Withdrawn(
                WithdrawCause::Pairing(PairingError::Closed)
            )))
        ));
        assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);
        drop(h);
        assert!(revoked(&read_state(&dir).await.1));
    }

    /// A shutdown that begins before an accepted approval has done anything registers nothing.
    #[tokio::test]
    async fn shutdown_before_an_accepted_approval_starts_registers_nothing() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        let paused = h.hooks().pause_next(HookPoint::Approve);
        let approval = h.approve_pairing(&phone.id, now);
        within(paused.reached).await.unwrap();
        // Nothing is unsaved here, so only the permit keeps the store open.
        let mut shutdown = Box::pin(h.shutdown());
        for _ in 0..100 {
            assert!(futures_util::poll!(&mut shutdown).is_pending());
            tokio::task::yield_now().await;
        }
        let view = h.shutdown_view();
        assert_eq!(
            (view.phase, view.running_operations, view.unsaved),
            (ShutdownPhase::Draining, 1, vec![])
        );
        drop(paused.release);
        assert!(matches!(
            within(approval).await,
            Err(ApproveError::Failed(ApproveFailure::StoppedBeforeWrite(
                BeforeWrite::Pairing(PairingError::Closed)
            )))
        ));
        assert!(restart(h, &dir).await.1.is_empty());
    }

    /// A shutdown retries what is not saved once, and then stays blocked with the network off
    /// and the store open. Revoking and locking again save the rest, and it finishes.
    #[tokio::test]
    async fn shutdown_blocks_on_unsaved_state_until_it_is_saved() {
        let dir = TestDir::new();
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        seed(&h, "dev-a").await;
        failing.store(true, Ordering::SeqCst);
        within(h.emergency_lock()).await.unwrap_err();
        within(h.revoke_device("dev-a")).await.unwrap_err();
        h.begin_shutdown();
        let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
        let device = SaveItem::Revocation {
            device_id: "dev-a".into(),
        };
        assert_eq!(
            view.unsaved,
            [
                (SaveItem::EmergencyLock, SaveState::NotSaved),
                (device.clone(), SaveState::NotSaved)
            ]
        );
        assert_eq!(
            h.force_shutdown(view.unsaved_revision - 1),
            Err(ForceError::Changed)
        );
        failing.store(false, Ordering::SeqCst);
        assert_eq!(
            within(h.revoke_device("dev-a")).await,
            Ok(RevokeResult::Revoked)
        );
        // Not saved yet, and not retried by itself again.
        assert_eq!(h.shutdown_view().phase, ShutdownPhase::BlockedUnsaved);
        assert_eq!(h.shutdown_view().unsaved.len(), 1);
        within(h.emergency_lock()).await.unwrap();
        wait_for_phase(&h, ShutdownPhase::Closed).await;
        drop(h);
        let (locked, devices) = read_state(&dir).await;
        assert!(locked && revoked(&devices));
    }

    /// The one automatic retry at shutdown is enough if the disk works again.
    #[tokio::test]
    async fn shutdown_retries_unsaved_state_once() {
        let dir = TestDir::new();
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        seed(&h, "dev-a").await;
        failing.store(true, Ordering::SeqCst);
        while_it_progresses(&h, h.emergency_lock())
            .await
            .unwrap_err();
        while_it_progresses(&h, h.revoke_device("dev-a"))
            .await
            .unwrap_err();
        failing.store(false, Ordering::SeqCst);
        let (locked, devices) = restart(h, &dir).await;
        assert!(locked && revoked(&devices));
    }

    /// While an operation is stuck, a shutdown neither finishes nor gives up. Forcing it needs
    /// the current revision. Even then, the store stays open for the stuck write to finish.
    #[tokio::test]
    async fn stuck_shutdown_ends_only_when_forced_by_the_owner() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        armed.store(true, Ordering::SeqCst);
        let lock = h.lock_now();
        within(blocked.recv()).await.unwrap();
        let seen = h.shutdown_view().unsaved_revision;
        assert_eq!(h.force_shutdown(seen), Err(ForceError::NotShuttingDown));
        let mut shutdown = Box::pin(h.shutdown());
        assert!(futures_util::poll!(&mut shutdown).is_pending());
        let second = h.lock_now();
        let current = h.shutdown_view().unsaved_revision;
        assert_eq!(h.force_shutdown(seen), Err(ForceError::Changed));
        h.force_shutdown(current).unwrap();
        let view = within(shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::Forced);
        assert_eq!(
            view.unsaved,
            [(SaveItem::EmergencyLock, SaveState::Pending)],
            "must not be reported as saved"
        );
        release.send(()).unwrap();
        assert_eq!(within(lock.saved()).await, Ok(0));
        assert_eq!(within(second.saved()).await, Ok(0));
    }

    /// `open` does not listen. The port is free until `start_network`, and if that fails, the
    /// data directory can be opened again at once.
    #[tokio::test]
    async fn network_does_not_start_before_start_network() {
        let dir = TestDir::new();
        let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = free().local_addr().unwrap();
        let config = || BridgeConfig {
            service_addr: addr,
            ..dir.config()
        };
        let prepared = within(Bridge::open(config())).await.unwrap();
        let taken = std::net::TcpListener::bind(addr).expect("already listening");
        assert!(matches!(
            Bridge::open(config()).await,
            Err(StartError::Store(OpenError::InUse(_)))
        ));
        assert!(matches!(
            within(prepared.start_network()).await,
            Err(StartError::Io(_))
        ));
        let prepared = within(Bridge::open(config())).await.unwrap();
        drop(taken);
        let h = within(prepared.start_network()).await.unwrap();
        assert_eq!(h.service_addr(), addr);
        assert!(std::net::TcpStream::connect(addr).is_ok());
        within(h.shutdown()).await;
        within(Bridge::open(config()))
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
        within(Bridge::open(config()))
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
    }

    /// F2: an approved device whose certificate was never put into a response is withdrawn in
    /// memory and on disk, once, however its session ends.
    #[tokio::test]
    async fn f2_unsent_certificate_is_withdrawn_however_the_session_ends() {
        for how in ["expiry", "cancel", "replaced", "lock", "shutdown"] {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            h.approve_pairing(&phone.id, now).await.unwrap();
            assert!(h.devices()[0].revoked_at.is_none());
            // Only the owner's cancel may wait for the result; the others are in the background.
            let expire = || {
                let end = now + time::Duration::minutes(3);
                assert!(!h.ops.pairing.is_listening(phone.session, end));
            };
            match how {
                // Picked up by the watchdog.
                "expiry" => {
                    expire();
                    let mut changed = h.watch_changes();
                    while !revoked(&h.devices()) {
                        within(changed.changed()).await.unwrap();
                    }
                }
                "replaced" => {
                    expire();
                    within(h.start_pairing()).await.unwrap();
                }
                "cancel" => {
                    let mut withdrawn = h.cancel_pairing(phone.session).unwrap();
                    let withdrawn = withdrawn.pop().unwrap();
                    assert_eq!(withdrawn.device_id, h.devices()[0].device_id);
                    assert!(revoked(&h.devices()), "not cut off at once");
                    assert_eq!(within(withdrawn.saved()).await, Ok(RevokeResult::Revoked));
                }
                "lock" => drop(h.lock_now()),
                _ => drop(h.begin_shutdown()),
            }
            assert!(revoked(&h.devices()), "{how}: still active in memory");
            assert!(phone.status(&h).is_err(), "{how}: certificate sent");
            assert!(revoked(&restart(h, &dir).await.1), "{how}: active on disk");
            let h = Bridge::start(dir.config()).await.unwrap();
            let log = h.audit_log(20).await.unwrap();
            let revocations = log
                .iter()
                .filter(|e| e.event == bridge_storage::AuditEvent::DeviceRevoked);
            assert_eq!(revocations.count(), 1, "{how}: withdrawn more than once");
            within(h.shutdown()).await;
        }
    }

    /// F2: a failed withdrawal is reported and listed, blocks a shutdown, and can be retried.
    #[tokio::test]
    async fn f2_failed_withdrawal_is_reported_and_blocks_shutdown() {
        let dir = TestDir::new();
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        let id = h.approve_pairing(&phone.id, now).await.unwrap().device_id;
        failing.store(true, Ordering::SeqCst);
        let withdrawn = h.cancel_pairing(phone.session).unwrap().pop().unwrap();
        assert!(matches!(
            within(withdrawn.saved()).await,
            Err(RevokeError::NotPersisted(_))
        ));
        assert!(revoked(&h.devices()));
        h.begin_shutdown();
        let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
        let item = SaveItem::Revocation {
            device_id: id.clone(),
        };
        assert_eq!(view.unsaved, [(item, SaveState::NotSaved)]);
        failing.store(false, Ordering::SeqCst);
        assert_eq!(
            within(h.revoke_device(&id)).await,
            Ok(RevokeResult::Revoked)
        );
        assert!(revoked(&restart(h, &dir).await.1));
    }

    /// Lock, revocation and shutdown cut the pairing connections before the call returns. Cancel
    /// only starts the drain. No task has run in between, so nothing else can have done it.
    #[tokio::test]
    async fn lock_revocation_and_shutdown_cut_pairing_at_once() {
        for how in ["lock", "revoke", "shutdown", "cancel"] {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            let id = h.approve_pairing(&phone.id, now).await.unwrap().device_id;
            assert_eq!(phone.status(&h).unwrap(), "approved");
            let stop = h.ops.pairing_listener.lock().unwrap().clone().unwrap().stop;
            assert!(!stop.drain.is_cancelled());
            match how {
                "lock" => drop(h.lock_now()),
                "revoke" => drop(h.begin_revoke(&id)),
                "shutdown" => drop(h.begin_shutdown()),
                _ => drop(h.cancel_pairing(phone.session).unwrap()),
            }
            assert!(stop.drain.is_cancelled(), "{how}");
            assert_eq!(stop.cut.is_cancelled(), how != "cancel", "{how}");
            within(h.shutdown()).await;
        }
    }

    /// A revocation by the owner ends the session, before and after the certificate response.
    /// Nothing undoes it, there is no second withdrawal, and the certificate is not sent again.
    #[tokio::test]
    async fn owner_revocation_ends_the_session_and_is_never_undone() {
        for fetched in [false, true] {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            let id = h.approve_pairing(&phone.id, now).await.unwrap().device_id;
            if fetched {
                assert_eq!(phone.status(&h).unwrap(), "approved");
            }
            let revocation = h.begin_revoke(&id).unwrap();
            assert_eq!(phone.status(&h), Err(PairingError::Closed));
            assert!(h.ops.pairing.take_undelivered().is_empty());
            assert_eq!(within(revocation.saved()).await, Ok(RevokeResult::Revoked));
            let log = h.audit_log(10).await.unwrap();
            assert_eq!(log.len(), 2, "one approval and one revocation: {log:?}");
            assert!(revoked(&restart(h, &dir).await.1));
        }
    }

    /// The certificate response races with a lock, a revocation, a cancel and a shutdown. Either
    /// the response was built first, or the device is revoked. After a revocation it is always
    /// revoked.
    #[tokio::test]
    async fn certificate_response_races_with_every_way_to_stop_it() {
        for round in 0..24 {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            let id = h.approve_pairing(&phone.id, now).await.unwrap().device_id;
            let barrier = std::sync::Barrier::new(2);
            let status = || {
                barrier.wait();
                phone.status(&h)
            };
            let stop = || {
                barrier.wait();
                match round % 4 {
                    0 => drop(h.lock_now()),
                    1 => drop(h.begin_revoke(&id)),
                    2 => drop(h.cancel_pairing(phone.session)),
                    _ => drop(h.begin_shutdown()),
                }
            };
            // The spawned thread usually gets a head start, so both take turns there.
            let sent = std::thread::scope(|scope| {
                if round % 8 < 4 {
                    let status = scope.spawn(status);
                    stop();
                    status.join().unwrap()
                } else {
                    let stop = scope.spawn(stop);
                    let sent = status();
                    stop.join().unwrap();
                    sent
                }
            });
            let by_owner = round % 4 == 1;
            match sent {
                Ok(ref s) => {
                    assert_eq!(s, "approved");
                    assert_eq!(revoked(&h.devices()), by_owner, "round {round}");
                }
                Err(_) => assert!(revoked(&h.devices()), "round {round}: left active"),
            }
            let expected = sent.is_err() || by_owner;
            assert_eq!(revoked(&restart(h, &dir).await.1), expected);
        }
    }

    /// Cutting access does not wait for the disk, and a caller that disappears mid-write does
    /// not cancel the write.
    #[tokio::test]
    async fn revocation_is_immediate_and_survives_a_dropped_caller() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        armed.store(true, Ordering::SeqCst);
        let h2 = h.clone();
        let caller = tokio::spawn(async move { h2.revoke_device("dev-a").await });
        within(blocked.recv()).await.unwrap();
        assert!(
            h.devices()[0].revoked_at.is_some(),
            "still active in memory"
        );
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        h.shutdown().await;

        let h = Bridge::start(dir.config()).await.unwrap();
        assert!(h.devices()[0].revoked_at.is_some(), "revocation lost");
        h.shutdown().await;
    }

    /// Starts a bridge with a list of failing points. Each one fails as often as its count says.
    async fn start_with_faults(
        dir: &TestDir,
    ) -> (Arc<BridgeHandle>, Arc<Mutex<Vec<(FaultPoint, usize)>>>) {
        let faults = Arc::new(Mutex::new(Vec::<(FaultPoint, usize)>::new()));
        let list = faults.clone();
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                let mut list = list.lock().unwrap();
                match list.iter_mut().find(|(point, n)| *point == p && *n > 0) {
                    Some((_, n)) => {
                        *n -= 1;
                        Err(std::io::Error::other("injected failure"))
                    }
                    None => Ok(()),
                }
            }));
        });
        (Arc::new(h.await.unwrap()), faults)
    }

    const ALWAYS: usize = usize::MAX;

    /// No text for the owner may suggest to try again.
    #[track_caller]
    fn assert_no_retry(text: &str) {
        let lower = text.to_lowercase();
        for advice in [
            "lock again",
            "revoke it again",
            "approve again",
            "to retry",
            "try again",
        ] {
            assert!(!lower.contains(advice), "{advice:?} in: {text}");
        }
        assert!(text.contains("Trying again will not help"), "{text}");
    }

    /// Starts a bridge whose store fails at `point` for good, once the switch is on. Also returns
    /// how many requests have reached the store since then.
    async fn start_permanent(
        dir: &TestDir,
        point: FaultPoint,
    ) -> (Arc<BridgeHandle>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let (on, requests) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let (hook_on, count) = (on.clone(), requests.clone());
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if !hook_on.load(Ordering::SeqCst) {
                    return Ok(());
                }
                if p == FaultPoint::BeforeRequest {
                    count.fetch_add(1, Ordering::SeqCst);
                }
                if p == point {
                    return Err(std::io::ErrorKind::Unsupported.into());
                }
                Ok(())
            }));
        });
        (Arc::new(h.await.unwrap()), on, requests)
    }

    /// After a permanent error, no write reaches the store any more. Locks and revocations still
    /// take effect at once, and are reported as not saved, without any advice to try again. A
    /// shutdown does not retry them, and waits for the owner. Pairing cannot start.
    #[tokio::test]
    async fn after_a_permanent_error_changes_apply_but_nothing_reaches_the_store() {
        let dir = TestDir::new();
        let (h, on, requests) = start_permanent(&dir, FaultPoint::BeforeRequest).await;
        seed(&h, "dev-a").await;
        on.store(true, Ordering::SeqCst);
        let first = within(h.revoke_device("dev-a")).await.unwrap_err();
        assert!(matches!(&first, RevokeError::NotPersisted(e) if e.is_permanent()));
        assert_no_retry(&first.to_string());
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let lock = within(h.emergency_lock()).await.unwrap_err();
        assert!(matches!(&lock, LockError::NotPersisted { source, .. } if source.is_permanent()));
        assert_no_retry(&lock.to_string());
        assert!(h.is_emergency_locked() && revoked(&h.devices()));
        assert_eq!(within(h.revoke_device("dev-a")).await, Err(first));
        let unlock = within(h.emergency_unlock(h.lock_view().epoch)).await;
        assert!(matches!(&unlock, Ok(UnlockOutcome::LockMayBeLost(_))));
        assert_no_retry(&unlock.unwrap().to_string());
        // Unlocked in memory only, so the next check is really about the store.
        assert!(h.ops.saves.lift_lock(h.lock_view().epoch));
        let e = within(h.start_pairing()).await.err().unwrap();
        assert!(
            matches!(
                e,
                PairingStartError::Refused(StartRefusal::SavingStopped(_))
            ),
            "{e}"
        );
        assert_no_retry(&e.to_string());
        drop(h.lock_now());

        let view = h.begin_shutdown();
        assert!(view.saving_stopped && h.lock_view().saving_stopped);
        let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
        assert_eq!(view.unsaved.len(), 2);
        assert!(view.unsaved.iter().all(|(_, s)| *s == SaveState::NotSaved));
        let blockers = [ExitBlocker::Unsaved, ExitBlocker::SavingStopped];
        assert_eq!(view.exit_blockers, blockers);
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "something reached the store"
        );
        assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
        release_store(h).await;
    }

    /// After a forced shutdown: wait until the store has released its files, so that they can be
    /// deleted. Dropping the fixture would block the only thread of the runtime, which the tasks
    /// that still hold the store need.
    async fn release_store(h: Arc<BridgeHandle>) {
        let store = h.ops.store.clone();
        drop(h);
        let _ = within(store.close()).await;
    }

    /// The permanent error comes after the commit: what it saved stays saved, with a warning that
    /// nothing clears, and nothing suggests to try again. A shutdown has nothing to wait for.
    #[tokio::test]
    async fn a_permanent_error_after_a_commit_stays_saved_and_unprotected() {
        let dir = TestDir::new();
        let (h, on, _) = start_permanent(&dir, FaultPoint::BeforeAnchor).await;
        seed(&h, "dev-a").await;
        on.store(true, Ordering::SeqCst);
        let lock = within(h.emergency_lock()).await.unwrap_err();
        let behind = matches!(&lock, LockError::RollbackProtectionBehind { .. });
        assert!(behind, "{lock}");
        assert_no_retry(&lock.to_string());
        on.store(false, Ordering::SeqCst);
        let again = within(h.emergency_lock()).await.unwrap_err();
        assert!(
            matches!(&again, LockError::RollbackProtectionBehind { .. }),
            "{again}"
        );
        assert_no_retry(&again.to_string());
        let view = h.shutdown_view();
        assert_eq!(
            (view.unsaved, view.warnings),
            (vec![], vec![SaveItem::EmergencyLock])
        );
        let view = within(h.shutdown()).await;
        // Every lock is saved, but saving stopped: never a clean end, and 7 comes before 6.
        let end = (ShutdownPhase::ClosedSavingFailed, vec![]);
        assert_eq!((view.phase, view.unsaved), end);
        assert!(view.protection_behind && view.saving_stopped && !view.uncertain);
        assert_eq!(view.warnings, [SaveItem::EmergencyLock]);
        drop(h);
        assert!(read_state(&dir).await.0);
    }

    /// After a permanent error, an approval is never offered again, whether it failed before or
    /// after its commit. Before it, nothing is on disk. After it, the device was saved, and its
    /// withdrawal cannot be. The certificate is never delivered.
    #[tokio::test]
    async fn after_a_permanent_error_an_approval_is_never_offered_again() {
        for point in [FaultPoint::BeforeRequest, FaultPoint::BeforeAnchor] {
            let dir = TestDir::new();
            let (h, on, _) = start_permanent(&dir, point).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            on.store(true, Ordering::SeqCst);
            let e = within(h.approve_pairing(&phone.id, now)).await.unwrap_err();
            on.store(false, Ordering::SeqCst);
            let written = point == FaultPoint::BeforeAnchor;
            match &e {
                ApproveError::Failed(ApproveFailure::NotRegistered(e)) if !written => {
                    assert!(e.nothing_written())
                }
                ApproveError::Failed(ApproveFailure::NotWithdrawn { source, .. }) if written => {
                    assert!(source.is_permanent());
                }
                e => panic!("{point:?}: {e}"),
            }
            assert_no_retry(&e.to_string());
            assert!(h.pending_pairing().is_none(), "{point:?}: offered again");
            // Final, and what the phone is told. It never gets a certificate.
            assert_eq!(phone.status(&h).unwrap(), "rejected", "{point:?}");
            let again = within(h.approve_pairing(&phone.id, now)).await;
            assert!(
                matches!(again, Err(ApproveError::Refused(ApproveRefusal::Changed))),
                "{again:?}"
            );
            assert_eq!(h.devices().len(), usize::from(written));
            assert_eq!(h.shutdown_view().unsaved.len(), usize::from(written));
            let view = h.begin_shutdown();
            if written {
                assert!(revoked(&h.devices()));
                let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
                assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
                release_store(h).await;
            } else {
                assert_eq!(view.unsaved, []);
                // Nothing is unsaved, but saving stopped, so this is no clean end.
                let end = within(h.shutdown()).await.phase;
                assert_eq!(end, ShutdownPhase::ClosedSavingFailed);
                assert_eq!(read_state(&dir).await.1, []);
            }
        }
    }

    /// `AnchorBehind` from the real store: saved, with a warning. Only a later write that
    /// succeeds clears the warning. Reading the update state proves nothing, and neither does a
    /// failed write. An unlock with this result is not complete: the lock goes back on disk, or
    /// the owner is told that it may be lost.
    #[tokio::test]
    async fn anchor_behind_results_and_when_their_warnings_clear() {
        let dir = TestDir::new();
        let (h, faults) = start_with_faults(&dir).await;
        seed(&h, "dev-a").await;
        let fail = |n| *faults.lock().unwrap() = vec![(FaultPoint::BeforeAnchor, n)];
        let device = SaveItem::Revocation {
            device_id: "dev-a".into(),
        };
        for item in [SaveItem::EmergencyLock, device] {
            fail(ALWAYS);
            if item == SaveItem::EmergencyLock {
                let result = within(h.emergency_lock()).await;
                assert!(
                    matches!(
                        result,
                        Err(LockError::RollbackProtectionBehind {
                            source: StoreError::AnchorBehind(_),
                            ..
                        })
                    ),
                    "{result:?}"
                );
                let save = h.lock_view().save;
                assert_eq!(save, Some(SaveState::RollbackProtectionBehind));
            } else {
                let result = within(h.revoke_device("dev-a")).await;
                let expected = matches!(
                    result,
                    Err(RevokeError::RollbackProtectionBehind(
                        StoreError::AnchorBehind(_)
                    ))
                );
                assert!(expected, "{result:?}");
            }
            let warned = [item];
            let update = h.update_state().await.unwrap();
            assert_eq!(h.shutdown_view().warnings, warned, "cleared by a read");
            let result = within(h.record_update_state(update)).await;
            assert!(matches!(result, Err(StoreError::NotSaved(_))));
            let view = h.shutdown_view();
            assert_eq!((view.unsaved, &view.warnings[..]), (vec![], &warned[..]));
            fail(0);
            within(h.record_update_state(update)).await.unwrap();
            assert_eq!(h.shutdown_view().warnings, [], "not cleared by a write");
        }
        assert_eq!(h.lock_view().save, Some(SaveState::Saved));

        // Only the unlock's own write is affected. The lock goes back on disk.
        let epoch = h.lock_view().epoch;
        fail(1);
        assert!(matches!(
            within(h.emergency_unlock(epoch)).await,
            Ok(UnlockOutcome::StillLocked(StoreError::AnchorBehind(_)))
        ));
        assert_eq!(h.lock_view().save, Some(SaveState::Saved));
        // The lock cannot go back on disk either.
        fail(ALWAYS);
        assert!(matches!(
            within(h.emergency_unlock(epoch)).await,
            Ok(UnlockOutcome::LockMayBeLost(_))
        ));
        let view = h.lock_view();
        assert_eq!((view.locked, view.save), (true, Some(SaveState::NotSaved)));
        fail(0);
        let (locked, devices) = restart(h, &dir).await;
        assert!(locked && revoked(&devices));
    }

    /// `Unknown` from the real store, for a write that was committed and for one that was not.
    /// It is never reported as saved, and shutdown saves it again.
    #[tokio::test]
    async fn unknown_results_are_never_reported_as_saved() {
        for point in [FaultPoint::BeforeCommit, FaultPoint::AfterCommit] {
            let dir = TestDir::new();
            let (h, faults) = start_with_faults(&dir).await;
            seed(&h, "dev-a").await;
            let fail = |n| {
                *faults.lock().unwrap() = vec![(point, n), (FaultPoint::Reopen, n)];
            };
            fail(ALWAYS);
            let result = within(h.emergency_lock()).await;
            assert!(
                matches!(
                    result,
                    Err(LockError::NotPersisted {
                        source: StoreError::Unknown(_),
                        ..
                    })
                ),
                "{result:?}"
            );
            assert_eq!(h.lock_view().save, Some(SaveState::Unknown));
            fail(0);
            within(h.emergency_lock()).await.unwrap();

            fail(ALWAYS);
            let result = within(h.revoke_device("dev-a")).await;
            let unknown = Err(StoreError::Unknown("".into()));
            let kind = result.map_err(|e| match e {
                RevokeError::NotPersisted(StoreError::Unknown(_)) => StoreError::Unknown("".into()),
                e => panic!("{e:?}"),
            });
            assert_eq!(kind, unknown);
            assert_eq!(h.shutdown_view().unsaved[0].1, SaveState::Unknown);
            fail(0);
            within(h.revoke_device("dev-a")).await.unwrap();
            assert_eq!(h.shutdown_view().unsaved, []);

            fail(ALWAYS);
            let unlock = h.emergency_unlock(h.lock_view().epoch);
            assert!(matches!(
                within(unlock).await,
                Ok(UnlockOutcome::LockMayBeLost(_))
            ));
            let view = h.lock_view();
            assert_eq!((view.locked, view.save), (true, Some(SaveState::Unknown)));
            fail(0);
            let (locked, devices) = restart(h, &dir).await;
            assert!(locked && revoked(&devices), "{point:?}");
        }
    }

    /// A lock save or unlock that panics or is dropped after its write has started leaves the
    /// disk unknown and the bridge locked. It blocks neither later work nor the retry.
    #[tokio::test]
    async fn interrupted_emergency_writes_are_unknown_and_retried() {
        for how in ["lock panics", "unlock panics", "unlock dropped"] {
            let dir = TestDir::new();
            let (h, armed, mut blocked, release) = start_blocking(&dir).await;
            if how == "lock panics" {
                h.hooks().panic_next(HookPoint::EmergencyWrite);
                let result = within(h.emergency_lock()).await;
                let interrupted = matches!(
                    result,
                    Err(LockError::NotPersisted {
                        source: StoreError::Unknown(_),
                        ..
                    })
                );
                assert!(interrupted, "{result:?}");
            } else {
                within(h.emergency_lock()).await.unwrap();
                let epoch = h.lock_view().epoch;
                if how == "unlock panics" {
                    h.hooks().panic_next(HookPoint::EmergencyWrite);
                    let unlock = tokio::spawn(h.emergency_unlock(epoch));
                    assert!(within(unlock).await.unwrap_err().is_panic());
                } else {
                    armed.store(true, Ordering::SeqCst);
                    let ops = h.ops.clone();
                    let mut unlock = Box::pin(async move { ops.unlock(epoch).await });
                    assert!(futures_util::poll!(&mut unlock).is_pending());
                    within(blocked.recv()).await.unwrap();
                    drop(unlock);
                    // This write still finishes, and it clears the lock on disk.
                    release.send(()).unwrap();
                    within(h.audit_log(1)).await.unwrap();
                }
            }
            let view = h.lock_view();
            let expected = (true, Some(SaveState::Unknown));
            assert_eq!((view.locked, view.save), expected, "{how}");
            assert_eq!(h.shutdown_view().running_operations, 0, "{how}");
            assert!(restart(h, &dir).await.0, "{how}: not saved again");
        }
    }

    /// A lock loaded at startup counts as saved. A shutdown writes nothing for it, so it
    /// finishes even if every write would fail.
    #[tokio::test]
    async fn a_loaded_lock_is_saved_and_not_written_again() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        within(h.emergency_lock()).await.unwrap();
        assert!(restart(h, &dir).await.0);
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        failing.store(true, Ordering::SeqCst);
        let view = h.lock_view();
        let expected = (true, 0, Some(SaveState::Saved));
        let number = view.number.for_display();
        assert_eq!((view.locked, number, view.save), expected);
        assert_eq!(h.shutdown_view().unsaved, []);
        assert_eq!(h.audit_log(10).await.unwrap().len(), 1);
        assert!(restart(h, &dir).await.0);
        let h = Bridge::start(dir.config()).await.unwrap();
        assert_eq!(h.audit_log(10).await.unwrap().len(), 1, "written again");
        within(h.shutdown()).await;
    }

    /// F1: evidence survives a restart (loaded as revoked). A failed write of a revocation that
    /// is already on disk is not a failure, not even after the store has closed.
    #[tokio::test]
    async fn loaded_revocations_count_as_saved() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        within(h.revoke_device("dev-a")).await.unwrap();
        assert!(revoked(&restart(h, &dir).await.1));
        let (h, _, _, _, failing) = start_faulty(&dir).await;
        failing.store(true, Ordering::SeqCst);
        let saved = Ok(RevokeResult::AlreadyRevoked);
        assert_eq!(within(h.revoke_device("dev-a")).await, saved);
        assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
        assert_eq!(within(h.revoke_device("dev-a")).await, saved);
        assert_eq!(h.shutdown_view().unsaved, []);
    }

    /// F3: an unlock from before a restart never lifts a lock in this process. That includes a
    /// saved lock that both processes show as #0, and locks that both show as #1.
    #[tokio::test]
    async fn unlock_from_before_a_restart_never_lifts_a_lock() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let set = h.lock_now();
        let mut old = vec![h.lock_view()];
        within(set.saved()).await.unwrap();
        assert!(restart(h, &dir).await.0);
        for round in 0..2 {
            let h = Bridge::start(dir.config()).await.unwrap();
            let loaded = h.lock_view();
            assert_eq!((loaded.locked, loaded.number.for_display()), (true, 0));
            let set = h.lock_now();
            within(set.saved()).await.unwrap();
            let newest = h.lock_view();
            assert_eq!((newest.locked, newest.number.for_display()), (true, 1));
            assert_eq!(newest.epoch.to_wire(), loaded.epoch.to_wire() + 1);
            for v in [loaded, newest] {
                assert!(v.epoch.to_wire() <= START_LIMIT, "{v:?}");
            }
            for stale in &old {
                let unlock = h.emergency_unlock(stale.epoch);
                assert_eq!(
                    within(unlock).await,
                    Err(UnlockRefusal::EpochMismatch),
                    "round {round}: lifted by the old #{}",
                    stale.number
                );
                assert!(h.is_emergency_locked());
            }
            old.extend([loaded, newest]);
            assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
        }
        // Without a new lock: both processes show the loaded one as #0.
        let h = Bridge::start(dir.config()).await.unwrap();
        for stale in &old {
            let unlock = h.emergency_unlock(stale.epoch);
            assert_eq!(within(unlock).await, Err(UnlockRefusal::EpochMismatch));
        }
        assert_eq!(
            within(h.emergency_unlock(h.lock_view().epoch)).await,
            Ok(UnlockOutcome::Unlocked)
        );
        assert!(!h.is_emergency_locked());
        within(h.shutdown()).await;
    }

    /// F5: with everything saved, the store closes by itself. Forcing it then is refused, and
    /// the result is `Closed`, not `Forced`. A lock that comes too late to be saved changes that.
    #[tokio::test]
    async fn force_while_closing_needs_something_unsaved() {
        for late_lock in [false, true] {
            let dir = TestDir::new();
            let (h, armed, mut blocked, release) = start_blocking(&dir).await;
            let stuck = block_store(&h, &armed, &mut blocked).await;
            let shutdown = h.shutdown();
            wait_for_phase(&h, ShutdownPhase::Closing).await;
            let revision = || h.shutdown_view().unsaved_revision;
            assert_eq!(
                h.force_shutdown(revision()),
                Err(ForceError::NothingUnsaved)
            );
            assert_eq!(h.shutdown_view().phase, ShutdownPhase::Closing);
            let mut expected = ShutdownPhase::Closed;
            if late_lock {
                drop(h.lock_now());
                assert_eq!(h.force_shutdown(revision()), Ok(()));
                expected = ShutdownPhase::Forced;
            }
            release.send(()).unwrap();
            assert_eq!(within(shutdown).await.phase, expected);
            within(stuck).await.unwrap();
        }
    }

    /// Makes the storage worker stuck in a call that the bridge knows nothing about. The bridge
    /// can only see that the worker is busy, so this stands in for a read that is stuck in
    /// `SELECT` or a close that is stuck. The store has no point where a test could stop those.
    async fn block_store(
        h: &BridgeHandle,
        armed: &AtomicBool,
        blocked: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        armed.store(true, Ordering::SeqCst);
        let store = h.ops.store.clone();
        let stuck = tokio::spawn(async move {
            let update = store.update_state().await.unwrap();
            store.record_update_state(update).await.unwrap();
        });
        within(blocked.recv()).await.unwrap();
        stuck
    }

    /// Let the paused clock run past every timer, for at least `for_at_least`.
    async fn skip(for_at_least: Duration) {
        tokio::time::sleep(for_at_least).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// The limit after which the removed automatic exit used to end the process. Far longer is
    /// waited for below.
    const OLD_EXIT_LIMIT: Duration = Duration::from_secs(10);

    /// Far past the removed limit, the bridge is still closing, says why, cannot be forced
    /// without anything unsaved, and has not ended. Pauses the clock for it, so it must not be
    /// paused yet. The caller must have polled `shutdown` at least once.
    async fn assert_never_ends<F: Future<Output = ShutdownView> + Unpin>(
        h: &BridgeHandle,
        shutdown: &mut F,
        blockers: &[ExitBlocker],
    ) {
        tokio::time::pause();
        skip(OLD_EXIT_LIMIT * 100).await;
        let pending = futures_util::poll!(&mut *shutdown).is_pending();
        tokio::time::resume();
        assert!(pending, "it ended by itself");
        let view = h.shutdown_view();
        assert_eq!(view.phase, ShutdownPhase::Closing);
        assert_eq!(view.exit_blockers, blockers);
        if view.unsaved.is_empty() {
            let nothing = Err(ForceError::NothingUnsaved);
            assert_eq!(h.force_shutdown(view.unsaved_revision), nothing);
        }
    }

    /// A read that is really queued in a stuck store, with every other condition of the removed
    /// exit met. The shutdown never ends by itself. Late locks and revocations still take effect
    /// at once. When the store works again, they are saved, and the late close is a normal one.
    #[tokio::test]
    async fn a_stuck_read_never_ends_the_shutdown_by_itself() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        let stuck = block_store(&h, &armed, &mut blocked).await;
        // Nobody waits for this one, but it still runs.
        drop(h.audit_log(5));
        let read = h.audit_log(5);
        assert_eq!(within(h.audit_log(5)).await, Err(ReadError::Busy));
        wait_for_reads(&h, MAX_READS).await;
        let mut shutdown = Box::pin(h.shutdown());
        let view = wait_for_phase(&h, ShutdownPhase::Closing).await;
        assert_eq!((view.unsaved, view.running_reads), (vec![], MAX_READS));
        assert_never_ends(&h, &mut shutdown, &[ExitBlocker::StoreClosing]).await;

        let conn = h.ops.state.conns.register("dev-a");
        assert!(conn.is_err(), "the network is on");
        let lock = h.lock_now();
        let revoke = h.begin_revoke("dev-a").unwrap();
        assert!(h.is_emergency_locked() && revoked(&h.devices()));
        // With these, there is something to force, but nothing does that by itself.
        let blockers = [
            ExitBlocker::OperationsRunning,
            ExitBlocker::Unsaved,
            ExitBlocker::StoreClosing,
            ExitBlocker::WritesRunning,
        ];
        assert_never_ends(&h, &mut shutdown, &blockers).await;
        assert_eq!(h.shutdown_view().unsaved.len(), 2);
        release.send(()).unwrap();
        within(stuck).await.unwrap();
        within(read).await.unwrap();
        assert_eq!(within(lock.saved()).await, Ok(0));
        assert_eq!(within(revoke.saved()).await, Ok(RevokeResult::Revoked));
        let view = within(shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::Closed);
        assert_eq!((view.unsaved, view.exit_blockers), (vec![], vec![]));
        drop(h);
        let (locked, devices) = read_state(&dir).await;
        assert!(locked && revoked(&devices));
    }

    async fn wait_for_reads(h: &BridgeHandle, n: usize) {
        let mut changed = h.watch_changes();
        while h.shutdown_view().running_reads != n {
            within(changed.changed()).await.unwrap();
        }
        // Give the tasks a chance to hand them to the store.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    /// The anchor is behind, so this "read" replaces the anchor and is stuck there, in a write.
    /// Nothing is unsaved and no tracked write is running. The shutdown waits. The read repairs
    /// the anchor in the end, but only a write proves that, so the end still says that the
    /// protection is behind. The next start works, because the anchor is one commit behind.
    #[tokio::test]
    async fn a_read_that_is_stuck_repairing_the_anchor_is_waited_for() {
        let dir = TestDir::new();
        let (blocked_tx, mut blocked) = tokio::sync::mpsc::unbounded_channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        // 1: fail, then 2: block.
        let mode = Arc::new(AtomicUsize::new(0));
        let hook_mode = mode.clone();
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if p != FaultPoint::BeforeAnchor {
                    return Ok(());
                }
                match hook_mode.load(Ordering::SeqCst) {
                    1 => return Err(std::io::Error::other("injected failure")),
                    2 => {
                        let _ = blocked_tx.send(());
                        let _ = release_rx.lock().unwrap().recv();
                    }
                    _ => {}
                }
                Ok(())
            }));
        });
        let h = Arc::new(h.await.unwrap());
        mode.store(1, Ordering::SeqCst);
        let lock = within(h.emergency_lock()).await;
        let behind = matches!(lock, Err(LockError::RollbackProtectionBehind { .. }));
        assert!(behind, "{lock:?}");
        assert!(h.shutdown_view().protection_behind);
        mode.store(2, Ordering::SeqCst);
        let read = h.audit_log(5);
        within(blocked.recv()).await.unwrap();
        let mut shutdown = Box::pin(h.shutdown());
        wait_for_phase(&h, ShutdownPhase::Closing).await;
        let blockers = [ExitBlocker::StoreClosing, ExitBlocker::StoreUnsettled];
        assert_never_ends(&h, &mut shutdown, &blockers).await;
        assert_eq!(h.shutdown_view().warnings, [SaveItem::EmergencyLock]);
        mode.store(0, Ordering::SeqCst);
        release.send(()).unwrap();
        within(read).await.unwrap();
        let view = within(shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::ClosedProtectionBehind);
        assert!(view.protection_behind && !view.uncertain && view.unsaved.is_empty());
        drop(h);
        assert!(read_state(&dir).await.0);
    }

    /// Asking for the shutdown again and again changes nothing while a store is stuck: neither
    /// the end nor the revision.
    #[tokio::test]
    async fn asking_again_never_ends_a_stuck_shutdown() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let stuck = block_store(&h, &armed, &mut blocked).await;
        let shutdown = h.shutdown();
        wait_for_phase(&h, ShutdownPhase::Closing).await;
        let revision = h.shutdown_view().unsaved_revision;
        let mut shutdown = Box::pin(shutdown);
        for n in 0..5 {
            let view = h.begin_shutdown();
            assert_eq!(view.unsaved_revision, revision, "call {n}");
            assert_never_ends(&h, &mut shutdown, &[ExitBlocker::StoreClosing]).await;
        }
        release.send(()).unwrap();
        within(stuck).await.unwrap();
        assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);
    }

    /// With work stuck, the owner can take any time to confirm. Asking again, looking and
    /// cancelling change nothing that was shown, so the confirmation stays valid.
    #[tokio::test]
    async fn a_shown_revision_stays_valid_until_something_changes() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let update = h.update_state().await.unwrap();
        armed.store(true, Ordering::SeqCst);
        let record = h.record_update_state(update);
        within(blocked.recv()).await.unwrap();
        h.begin_shutdown();
        let view = h.shutdown_view();
        assert_eq!((view.unsaved, view.running_operations), (vec![], 1));
        let refused = h.force_shutdown(view.unsaved_revision);
        assert_eq!(
            refused,
            Err(ForceError::NothingUnsaved),
            "only a stuck write"
        );
        let lock = h.lock_now();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        let shown = h.shutdown_view();
        assert_eq!((shown.unsaved.len(), shown.running_operations), (1, 2));
        // It takes some time, but only an operation that starts or ends changes the view.
        std::thread::sleep(Duration::from_millis(20));
        for _ in 0..20 {
            h.begin_shutdown();
            drop(h.shutdown());
            assert!(h.cancel_pairing(Uuid::new_v4()).is_err());
            assert!(h.ops.withdraw_undelivered().is_empty());
            assert_eq!(h.audit_log(1).await, Err(ReadError::ShuttingDown));
            tokio::task::yield_now().await;
        }
        assert_eq!(h.shutdown_view(), shown);
        assert_eq!(h.force_shutdown(shown.unsaved_revision), Ok(()));
        release.send(()).unwrap();
        within(record).await.unwrap();
        within(lock.saved()).await.unwrap();
    }

    /// Only the close itself is stuck, so the worker is free, and late changes are really saved.
    /// A lock, a repeated lock, a new revocation and a repeated one all take effect at once. None
    /// of them ends the shutdown, not even once everything is saved. The close that ends late is
    /// a normal one, and what is saved survives the restart.
    #[tokio::test]
    async fn late_locks_and_revocations_never_end_a_stuck_close() {
        for what in [
            "nothing",
            "lock",
            "repeated lock",
            "revocation",
            "repeated revocation",
        ] {
            let dir = TestDir::new();
            let (h, ..) = start_blocking(&dir).await;
            seed(&h, "dev-a").await;
            if what == "repeated lock" {
                within(h.emergency_lock()).await.unwrap();
            }
            if what == "repeated revocation" {
                within(h.revoke_device("dev-a")).await.unwrap();
            }
            let close = h.hooks().pause_next(HookPoint::StoreClose);
            let mut shutdown = Box::pin(h.shutdown());
            within(close.reached).await.unwrap();
            assert_never_ends(&h, &mut shutdown, &[ExitBlocker::StoreClosing]).await;
            let revoking = what.ends_with("revocation");
            if what == "nothing" {
            } else if revoking {
                let expected = if what == "revocation" {
                    RevokeResult::Revoked
                } else {
                    RevokeResult::AlreadyRevoked
                };
                let saved = h.begin_revoke("dev-a").unwrap();
                assert!(revoked(&h.devices()));
                assert_eq!(within(saved.saved()).await, Ok(expected));
            } else {
                let lock = h.lock_now();
                assert!(h.is_emergency_locked());
                assert_eq!(within(lock.saved()).await, Ok(0));
            }
            assert_never_ends(&h, &mut shutdown, &[ExitBlocker::StoreClosing]).await;
            drop(close.release);
            let view = within(shutdown).await;
            assert_eq!(view.phase, ShutdownPhase::Closed, "{what}");
            assert_eq!((view.unsaved, view.exit_blockers), (vec![], vec![]));
            drop(h);
            let (locked, devices) = read_state(&dir).await;
            let expected = (what.ends_with("lock"), revoking);
            assert_eq!((locked, revoked(&devices)), expected, "{what}");
        }
    }

    /// The worker dies while nothing uses the store, and no call is made. Saving stops by itself,
    /// in the view and for pairing. A lock and a revocation still take effect at once, and are
    /// reported as not saved. The end is never clean, and never says that only the protection is
    /// behind.
    #[tokio::test]
    async fn the_death_of_an_idle_worker_stops_saving_without_any_call() {
        for with_lock in [false, true] {
            let dir = TestDir::new();
            let armed = Arc::new(AtomicBool::new(false));
            let arm = armed.clone();
            let h = Bridge::start_with_store(dir.config(), |o| {
                o.fault_hook = Some(Arc::new(move |p| {
                    let dies = p == FaultPoint::BeforeRequest && arm.load(Ordering::SeqCst);
                    assert!(!dies, "injected panic");
                    Ok(())
                }));
            });
            let h = h.await.unwrap();
            seed(&h, "dev-a").await;
            assert!(!h.shutdown_view().saving_stopped);
            let revision = h.shutdown_view().unsaved_revision;
            let mut changed = h.watch_changes();
            changed.borrow_and_update();
            armed.store(true, Ordering::SeqCst);
            // The daemon does not track this call, so it is only told of the death itself.
            drop(h.untracked_store().audit_log(1).await);
            within(async {
                while !h.shutdown_view().saving_stopped {
                    changed.changed().await.unwrap();
                }
            })
            .await;
            let view = h.shutdown_view();
            assert!(view.uncertain && view.unsaved_revision > revision);
            assert_eq!((view.phase, view.unsaved), (ShutdownPhase::Running, vec![]));
            let e = within(h.start_pairing()).await.err().unwrap();
            assert!(
                matches!(
                    e,
                    PairingStartError::Refused(StartRefusal::SavingStopped(_))
                ),
                "{e}"
            );
            if with_lock {
                let lock = h.lock_now();
                assert!(h.is_emergency_locked());
                let saved = within(lock.saved()).await;
                assert!(matches!(saved, Err(LockError::NotPersisted { .. })));
                h.begin_shutdown();
                let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
                let blockers = [ExitBlocker::Unsaved, ExitBlocker::SavingStopped];
                assert_eq!(view.exit_blockers, blockers);
                assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
                assert_eq!(h.shutdown_view().phase, ShutdownPhase::Forced);
            } else {
                let view = within(h.shutdown()).await;
                assert_eq!(
                    (view.phase, view.unsaved),
                    (ShutdownPhase::ClosedUnsaved, vec![])
                );
            }
        }
    }

    /// A read that fails with a permanent error stops saving, even if nobody waited for it. A
    /// temporary error does not. The store has no such error for a read alone, so the request
    /// that every read starts with fails here.
    #[tokio::test]
    async fn a_permanent_error_of_a_read_stops_saving_and_a_temporary_one_does_not() {
        for permanent in [false, true] {
            let dir = TestDir::new();
            let failing = Arc::new(AtomicBool::new(false));
            let fail = failing.clone();
            let h = Bridge::start_with_store(dir.config(), |o| {
                o.fault_hook = Some(Arc::new(move |p| {
                    if p != FaultPoint::BeforeRequest || !fail.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    Err(if permanent {
                        std::io::ErrorKind::Unsupported.into()
                    } else {
                        std::io::Error::other("injected failure")
                    })
                }));
            });
            let h = Arc::new(h.await.unwrap());
            failing.store(true, Ordering::SeqCst);
            // Nobody waits for the result.
            drop(h.audit_log(1));
            let mut changed = h.watch_changes();
            while h.shutdown_view().running_reads > 0 {
                within(changed.changed()).await.unwrap();
            }
            assert_eq!(h.shutdown_view().saving_stopped, permanent);
            assert_eq!(h.lock_view().saving_stopped, permanent);
            failing.store(false, Ordering::SeqCst);
            let lock = h.lock_now();
            assert!(h.is_emergency_locked());
            assert_eq!(within(lock.saved()).await.is_ok(), !permanent);
            if permanent {
                h.begin_shutdown();
                let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
                assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
                release_store(h).await;
            } else {
                assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
            }
        }
    }

    /// F3: with only a write stuck, the exit stays impossible, and nothing can be forced. The
    /// view says what is running, since when, and why the process cannot exit. No time that
    /// passes changes the view or its revision.
    #[tokio::test]
    async fn f3_a_stuck_write_is_explained_and_never_given_up() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let update = h.update_state().await.unwrap();
        tokio::time::pause();
        let before = tokio::time::Instant::now();
        armed.store(true, Ordering::SeqCst);
        let record = h.record_update_state(update);
        blocked.recv().await.unwrap();
        let accepted = h.shutdown_view().operations[0].oldest;
        assert!(accepted >= before);
        skip(Duration::from_secs(60)).await;
        let mut shutdown = Box::pin(h.shutdown());
        let shown = h.shutdown_view();
        assert_eq!(shown.phase, ShutdownPhase::Draining);
        assert_eq!(shown.unsaved, []);
        assert_eq!(shown.exit_blockers, [ExitBlocker::OperationsRunning]);
        let only = RunningOperations {
            kind: OperationKind::UpdateRecord,
            count: 1,
            oldest: accepted,
        };
        assert_eq!(
            (shown.operations.clone(), shown.running_operations),
            (vec![only], 1)
        );
        assert!(only.oldest.elapsed() >= Duration::from_secs(60));
        skip(OLD_EXIT_LIMIT * 100).await;
        assert!(futures_util::poll!(&mut shutdown).is_pending(), "gave up");
        assert_eq!(h.shutdown_view(), shown, "time alone changed it");
        let nothing = Err(ForceError::NothingUnsaved);
        assert_eq!(h.force_shutdown(shown.unsaved_revision), nothing);
        tokio::time::resume();
        release.send(()).unwrap();
        within(record).await.unwrap();
        assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);
    }

    /// The close is stuck, so a lock is stuck behind it as well. The shutdown waits, however long
    /// it takes, and still offers the owner what it did before.
    #[tokio::test]
    async fn a_late_lock_behind_a_stuck_store_is_waited_for() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let stuck = block_store(&h, &armed, &mut blocked).await;
        let mut shutdown = Box::pin(h.shutdown());
        wait_for_phase(&h, ShutdownPhase::Closing).await;
        let lock = h.lock_now();
        tokio::time::pause();
        skip(OLD_EXIT_LIMIT * 100).await;
        assert!(futures_util::poll!(&mut shutdown).is_pending());
        tokio::time::resume();
        let view = h.shutdown_view();
        let unsaved = [(SaveItem::EmergencyLock, SaveState::Pending)];
        assert_eq!(
            (view.phase, view.running_operations),
            (ShutdownPhase::Closing, 1)
        );
        assert_eq!(view.unsaved, unsaved);
        release.send(()).unwrap();
        within(stuck).await.unwrap();
        // Queued before or after the close, the result is true either way.
        let saved = within(lock.saved()).await;
        let view = within(shutdown).await;
        drop(h);
        let locked = read_state(&dir).await.0;
        let expected = if saved.is_ok() {
            (ShutdownPhase::Closed, true)
        } else {
            (ShutdownPhase::ClosedUnsaved, false)
        };
        assert_eq!((view.phase, locked), expected, "{saved:?}");
    }

    /// The store has closed, but the bridge has not recorded it yet. A lock and a revocation are
    /// still accepted, get the store's real answer (not saved), and end up in `ClosedUnsaved`.
    #[tokio::test]
    async fn changes_after_the_store_closed_end_as_closed_unsaved() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        let closed = h.hooks().pause_next(HookPoint::StoreClosed);
        let shutdown = h.shutdown();
        within(closed.reached).await.unwrap();
        assert_eq!(h.shutdown_view().phase, ShutdownPhase::Closing);
        let source = StoreError::Closed;
        let lock = within(h.emergency_lock()).await;
        let not_saved = LockError::NotPersisted {
            connections_cut: 0,
            source: source.clone(),
        };
        assert_eq!(lock, Err(not_saved));
        let revoke = within(h.revoke_device("dev-a")).await;
        assert_eq!(revoke, Err(RevokeError::NotPersisted(source)));
        drop(closed.release);
        let view = within(shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::ClosedUnsaved);
        assert_eq!(view.unsaved.len(), 2);
        drop(h);
        let (locked, devices) = read_state(&dir).await;
        assert!(!locked && !revoked(&devices));
    }

    // ------------------------------------------------------------- rollback record

    /// Every file of the data directory.
    fn save_files(dir: &TestDir) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let store = dir.0.data().join("store");
        let entries = std::fs::read_dir(store).unwrap();
        let paths = entries.map(|e| e.unwrap().path());
        let read = |path: std::path::PathBuf| {
            let data = std::fs::read(&path).unwrap();
            (path, data)
        };
        paths.map(read).collect()
    }

    /// A start that is refused opens neither port, whatever the reason. This test holds both, so
    /// trying to open one of them would be a different error.
    #[tokio::test]
    async fn no_refused_start_opens_the_service_or_pairing_port() {
        use bridge_storage::test_support::{plant_record, restore_record, save_record};
        #[derive(Debug, Clone, Copy)]
        enum Case {
            Files,
            Directory,
            Removed,
            NoRecord,
            NewerRecord,
            RecordUnavailable,
        }
        use Case::*;
        for case in [
            Files,
            Directory,
            Removed,
            NoRecord,
            NewerRecord,
            RecordUnavailable,
        ] {
            let dir = TestDir::new();
            let data = dir.0.data();
            let root = dir.0.record_root();
            let h = Bridge::start(dir.config()).await.unwrap();
            seed(&h, "dev-a").await;
            within(h.shutdown()).await;
            drop(h);
            // The revocation and the lock come after the copy.
            let old = save_files(&dir);
            let aside = data.with_extension("old");
            if matches!(case, Directory) {
                std::fs::create_dir(&aside).unwrap();
                std::fs::create_dir(aside.join("store")).unwrap();
                for (path, bytes) in &old {
                    let name = path.file_name().unwrap();
                    std::fs::write(aside.join("store").join(name), bytes).unwrap();
                }
                for name in ["initialized", "bridge.lock"] {
                    std::fs::copy(data.join(name), aside.join(name)).unwrap();
                }
            }
            let h = Bridge::start(dir.config()).await.unwrap();
            within(h.revoke_device("dev-a")).await.unwrap();
            within(h.emergency_lock()).await.unwrap();
            within(h.shutdown()).await;
            drop(h);
            let newest = save_files(&dir);
            let record = save_record(&data, &root);

            let mut fail_open = false;
            match case {
                Files => {
                    for (path, bytes) in &old {
                        if path.ends_with("bridge.db") || path.ends_with("anchor") {
                            std::fs::write(path, bytes).unwrap();
                        }
                    }
                }
                Directory => {
                    std::fs::remove_dir_all(&data).unwrap();
                    std::fs::rename(&aside, &data).unwrap();
                }
                Removed => std::fs::remove_dir_all(&data).unwrap(),
                NoRecord => restore_record(&data, &root, &Default::default()),
                NewerRecord => plant_record(&data, &root, 0, b"AGTREC99 newer"),
                RecordUnavailable => fail_open = true,
            }
            let held = [
                std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
                std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            ];
            let config = || BridgeConfig {
                service_addr: held[0].local_addr().unwrap(),
                pairing_addr: held[1].local_addr().unwrap(),
                ..dir.config()
            };
            for _ in 0..2 {
                let start = Bridge::start_with_store(config(), |o| {
                    if fail_open {
                        o.record_fault_hook = Some(Arc::new(|p| match p {
                            bridge_storage::RecordFault::OpenFlush => Err(1016),
                            _ => Ok(()),
                        }));
                    }
                });
                let e = within(start).await.err().unwrap();
                let StartError::Store(e) = e else {
                    panic!("{case:?}: {e}");
                };
                let expected = match case {
                    Files | Directory | NoRecord => matches!(e, OpenError::ReviewRequired(_)),
                    Removed => matches!(e, OpenError::StoreRemoved(_)),
                    NewerRecord => matches!(e, OpenError::RecordRefused(_)),
                    RecordUnavailable => matches!(e, OpenError::Record(_)),
                };
                assert!(expected, "{case:?}: {e}");
            }
            drop(held);
            // With the newest copy and its record back, it starts as before.
            if matches!(case, Removed | Directory) {
                let _ = std::fs::remove_dir_all(&data);
                // Made by the production code, so it has the private DACL.
                std::fs::create_dir_all(data.join("store")).unwrap();
            }
            for (path, bytes) in &newest {
                std::fs::write(path, bytes).unwrap();
            }
            restore_record(&data, &root, &record);
            let (locked, devices) = read_state(&dir).await;
            assert!(locked && revoked(&devices), "{case:?}");
        }
    }

    /// Every commit writes the database, the anchor and the registry, and flushes HKCU. So nobody
    /// may be able to cause them without the owner. Starting, requesting, revealing, cancelling
    /// and wrong tokens reach the store not even once. Each approval or rejection by the owner
    /// causes a known, small number of them.
    #[tokio::test]
    async fn pairing_requests_alone_never_reach_the_store() {
        let dir = TestDir::new();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if p == FaultPoint::BeforeRequest {
                    count.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }));
        });
        let h = Arc::new(h.await.unwrap());
        requests.store(0, Ordering::SeqCst);
        let now = OffsetDateTime::now_utc();
        for round in 0..20 {
            let phone = Phone::pending(&h, now).await;
            if round % 2 == 0 {
                let session = h.active_pairing().unwrap();
                h.cancel_pairing(session).unwrap();
            } else {
                // Wrong tokens are only refused (SEC-DOS-04); replays of the token lock the
                // session out.
                for _ in 0..10 {
                    let wrong = h.ops.pairing.status(&phone.id, "wrong-token", now);
                    assert!(wrong.is_err());
                }
                let replay = bridge_protocol::pairing::CsrRequest {
                    pairing_token: phone.token.clone(),
                    csr_der: "AA".into(),
                    device_name: "phone".into(),
                    platform: "android".into(),
                    client_commitment: "A".repeat(43),
                };
                for _ in 0..10 {
                    assert!(h.ops.pairing.submit_csr(&replay, now).is_err());
                }
            }
        }
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        let phone = Phone::pending(&h, now).await;
        within(h.reject_pairing(&phone.id)).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1, "a rejection");
        within(h.shutdown()).await;
    }

    /// Starts a bridge whose rollback record runs `hook` at each step.
    async fn start_record(
        dir: &TestDir,
        hook: impl Fn(bridge_storage::RecordFault) -> Result<(), u32> + Send + Sync + 'static,
    ) -> Arc<BridgeHandle> {
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.record_fault_hook = Some(Arc::new(hook));
        });
        Arc::new(h.await.unwrap())
    }

    /// Fails each set or flush of the record while the switch is on.
    async fn start_failing_record(
        dir: &TestDir,
        flush: bool,
    ) -> (Arc<BridgeHandle>, Arc<AtomicBool>) {
        use bridge_storage::RecordFault::{Flush, Set};
        let on = Arc::new(AtomicBool::new(false));
        let failing = on.clone();
        let h = start_record(dir, move |p| {
            let here = if flush {
                p == Flush
            } else {
                matches!(p, Set(_))
            };
            if here && failing.load(Ordering::SeqCst) {
                return Err(1016);
            }
            Ok(())
        });
        (h.await, on)
    }

    /// The record could not be set or flushed after a commit. That is saved but unprotected, never
    /// not saved, and it never counts as a success. The warning goes away only after a later write
    /// has brought everything up to date. Reading repairs the record, but proves nothing.
    #[tokio::test]
    async fn a_failed_record_write_is_saved_and_unprotected_until_a_later_write() {
        for flush in [false, true] {
            let dir = TestDir::new();
            let (h, failing) = start_failing_record(&dir, flush).await;
            seed(&h, "dev-a").await;
            failing.store(true, Ordering::SeqCst);
            let e = within(h.revoke_device("dev-a")).await.unwrap_err();
            assert!(
                matches!(&e, RevokeError::RollbackProtectionBehind(_)),
                "{e}"
            );
            let lock = within(h.emergency_lock()).await.unwrap_err();
            // Nothing of it was written: the record must be repaired first.
            assert!(matches!(&lock, LockError::NotPersisted { .. }), "{lock}");
            let view = h.shutdown_view();
            assert_eq!(view.warnings.len(), 1);
            assert!(!view.saving_stopped, "it can be repaired");
            failing.store(false, Ordering::SeqCst);
            within(h.audit_log(5)).await.unwrap();
            within(h.update_state()).await.unwrap();
            assert_eq!(h.shutdown_view().warnings.len(), 1, "a read cleared it");
            within(h.emergency_lock()).await.unwrap();
            let view = h.shutdown_view();
            assert_eq!((view.warnings, view.unsaved), (vec![], vec![]));
            let (locked, devices) = restart(h, &dir).await;
            assert!(locked && revoked(&devices));
        }
    }

    /// An approval whose registration was saved but not protected never delivers a certificate.
    /// If that can be repaired, the device is withdrawn. Otherwise, the withdrawal is listed as
    /// not saved. In both cases, the pairing cannot be approved again.
    #[tokio::test]
    async fn an_approval_without_a_protected_registration_never_delivers() {
        for flush in [false, true] {
            for repaired in [false, true] {
                let dir = TestDir::new();
                let (h, failing) = start_failing_record(&dir, flush).await;
                let now = OffsetDateTime::now_utc();
                let phone = Phone::pending(&h, now).await;
                failing.store(true, Ordering::SeqCst);
                let withdrawal = h.hooks().pause_next(HookPoint::RevocationSave);
                let approval = h.approve_pairing(&phone.id, now);
                within(withdrawal.reached).await.unwrap();
                failing.store(!repaired, Ordering::SeqCst);
                drop(withdrawal.release);
                let e = within(approval).await.unwrap_err();
                match &e {
                    ApproveError::Failed(ApproveFailure::Withdrawn(WithdrawCause::Storage(e)))
                        if repaired =>
                    {
                        assert!(matches!(e, StoreError::AnchorBehind(_)), "{e}");
                    }
                    ApproveError::Failed(ApproveFailure::NotWithdrawn { source, .. })
                        if !repaired =>
                    {
                        assert!(matches!(source, StoreError::NotSaved(_)), "{source}");
                    }
                    e => panic!("flush {flush}, repaired {repaired}: {e}"),
                }
                assert_eq!(phone.status(&h).unwrap(), "rejected");
                assert!(h.pending_pairing().is_none());
                assert!(revoked(&h.devices()));
                failing.store(false, Ordering::SeqCst);
                if !repaired {
                    let id = h.devices()[0].device_id.clone();
                    let saved = within(h.revoke_device(&id)).await;
                    assert_eq!(saved, Ok(RevokeResult::Revoked));
                }
                let (_, devices) = restart(h, &dir).await;
                assert!(revoked(&devices));
            }
        }
    }

    /// An unlock whose record could not be written is not complete, and the bridge stays locked.
    /// Nobody is told that the lock is safe if it could not be put back on disk.
    #[tokio::test]
    async fn an_unlock_without_a_protected_write_stays_locked() {
        for flush in [false, true] {
            let dir = TestDir::new();
            let (h, failing) = start_failing_record(&dir, flush).await;
            within(h.emergency_lock()).await.unwrap();
            failing.store(true, Ordering::SeqCst);
            let unlock = within(h.emergency_unlock(h.lock_view().epoch)).await;
            let lost = matches!(&unlock, Ok(UnlockOutcome::LockMayBeLost(_)));
            assert!(lost && h.is_emergency_locked(), "{unlock:?}");
            assert_eq!(h.shutdown_view().unsaved.len(), 1);
            failing.store(false, Ordering::SeqCst);
            within(h.emergency_lock()).await.unwrap();
            assert!(restart(h, &dir).await.0);
        }
    }

    /// A newer record that appears while the bridge runs is never replaced. The lock that noticed
    /// it is saved, but not protected. After that, nothing is saved any more, and the owner is
    /// never told to try again. The next start refuses.
    #[tokio::test]
    async fn a_newer_record_while_running_stops_all_saving() {
        use bridge_storage::test_support::{plant_record, save_record};
        let dir = TestDir::new();
        let (data, root) = (dir.0.data(), dir.0.record_root());
        let (h, _) = start_failing_record(&dir, false).await;
        let before = save_record(&data, &root);
        seed(&h, "dev-a").await;
        let after = save_record(&data, &root);
        // The record alternates between two slots, and a write looks again only at the slot it
        // replaces. The newer record goes there: into the slot that the commit of `seed` did not
        // write. Which one that is depends on how many commits the start made (the history
        // checkpoint is one of them), so it is found out, not assumed.
        let written: Vec<usize> = (0..2)
            .filter(|&i| before.slot(i) != after.slot(i))
            .collect();
        assert_eq!(written.len(), 1, "seed wrote {written:?}");
        plant_record(&data, &root, 1 - written[0], b"AGTREC99 newer");
        let planted = save_record(&data, &root);
        let lock = within(h.emergency_lock()).await.unwrap_err();
        let behind = matches!(&lock, LockError::RollbackProtectionBehind { .. });
        assert!(behind, "{lock}");
        assert_no_retry(&lock.to_string());
        let revoke = within(h.revoke_device("dev-a")).await.unwrap_err();
        assert!(matches!(&revoke, RevokeError::NotPersisted(e) if e.is_permanent()));
        assert_no_retry(&revoke.to_string());
        assert!(h.is_emergency_locked() && revoked(&h.devices()));
        assert_eq!(save_record(&data, &root), planted, "it was replaced");
        h.begin_shutdown();
        let view = wait_for_phase(&h, ShutdownPhase::BlockedUnsaved).await;
        assert!(view.saving_stopped);
        assert_eq!((view.unsaved.len(), view.warnings.len()), (1, 1));
        assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
        release_store(h).await;
        let e = within(Bridge::start(dir.config())).await.err().unwrap();
        let refused = matches!(e, StartError::Store(OpenError::RecordRefused(_)));
        assert!(refused, "{e}");
    }

    /// Where a step of the record blocks.
    type Blocked = tokio::sync::mpsc::UnboundedReceiver<()>;

    /// Starts a bridge whose record can fail a flush (mode 1) and block at a point (mode 2).
    async fn start_blocking_record(
        dir: &TestDir,
        flush: bool,
    ) -> (
        Arc<BridgeHandle>,
        Arc<AtomicUsize>,
        Blocked,
        mpsc::Sender<()>,
    ) {
        use bridge_storage::RecordFault::{Flush, Set};
        let mode = Arc::new(AtomicUsize::new(0));
        let (blocked_tx, blocked) = tokio::sync::mpsc::unbounded_channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let current = mode.clone();
        let h = start_record(dir, move |p| {
            match current.load(Ordering::SeqCst) {
                1 if p == Flush => return Err(1016),
                2 if (flush && p == Flush) || (!flush && matches!(p, Set(_))) => {
                    let _ = blocked_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
                _ => {}
            }
            Ok(())
        });
        (h.await, mode, blocked, release)
    }

    /// The same danger as with the anchor: the record is behind, so this "read" sets and flushes
    /// it, and is stuck there. Nothing is unsaved and no tracked write is running. But the result
    /// of that registry write is unknown, so the bridge waits. It finishes once the registry
    /// works again.
    #[tokio::test]
    async fn a_read_that_is_stuck_writing_the_record_is_waited_for() {
        for flush in [false, true] {
            let dir = TestDir::new();
            let (h, mode, mut blocked, release) = start_blocking_record(&dir, flush).await;
            mode.store(1, Ordering::SeqCst);
            let lock = within(h.emergency_lock()).await;
            let behind = matches!(lock, Err(LockError::RollbackProtectionBehind { .. }));
            assert!(behind, "{lock:?}");
            mode.store(2, Ordering::SeqCst);
            let read = h.audit_log(5);
            within(blocked.recv()).await.unwrap();
            tokio::time::pause();
            let mut shutdown = Box::pin(h.shutdown());
            wait_for_phase(&h, ShutdownPhase::Closing).await;
            skip(OLD_EXIT_LIMIT * 100).await;
            assert!(futures_util::poll!(&mut shutdown).is_pending(), "left it");
            tokio::time::resume();
            let view = h.shutdown_view();
            assert_eq!((view.phase, view.unsaved), (ShutdownPhase::Closing, vec![]));
            let blockers = [ExitBlocker::StoreClosing, ExitBlocker::StoreUnsettled];
            assert_eq!(view.exit_blockers, blockers);
            mode.store(0, Ordering::SeqCst);
            release.send(()).unwrap();
            within(read).await.unwrap();
            // Only a write could prove that the read has updated the record.
            let end = within(shutdown).await.phase;
            assert_eq!(end, ShutdownPhase::ClosedProtectionBehind);
            drop(h);
            assert!(read_state(&dir).await.0);
        }
    }

    /// A commit that is stuck in the registry is not a success, however long it takes. While
    /// draining, the shutdown waits for it. In `Closing`, the audit entry of a rejection keeps the
    /// store from being left. Both end normally once the registry works again.
    #[tokio::test]
    async fn a_commit_that_is_stuck_in_the_registry_is_waited_for() {
        for flush in [false, true] {
            let dir = TestDir::new();
            let (h, mode, mut blocked, release) = start_blocking_record(&dir, flush).await;
            mode.store(2, Ordering::SeqCst);
            let lock = h.lock_now();
            within(blocked.recv()).await.unwrap();
            tokio::time::pause();
            let mut shutdown = Box::pin(h.shutdown());
            skip(OLD_EXIT_LIMIT * 100).await;
            assert!(futures_util::poll!(&mut shutdown).is_pending(), "gave up");
            tokio::time::resume();
            let view = h.shutdown_view();
            let pending = [(SaveItem::EmergencyLock, SaveState::Pending)];
            assert_eq!(view.unsaved, pending);
            let blockers = [ExitBlocker::OperationsRunning, ExitBlocker::Unsaved];
            assert_eq!(view.exit_blockers, blockers);
            mode.store(0, Ordering::SeqCst);
            release.send(()).unwrap();
            assert_eq!(within(lock.saved()).await, Ok(0));
            assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);
            drop(h);
            assert!(read_state(&dir).await.0);

            let dir = TestDir::new();
            let (h, mode, mut blocked, release) = start_blocking_record(&dir, flush).await;
            let now = OffsetDateTime::now_utc();
            let phone = Phone::pending(&h, now).await;
            mode.store(2, Ordering::SeqCst);
            let reject = h.reject_pairing(&phone.id);
            within(blocked.recv()).await.unwrap();
            tokio::time::pause();
            let mut shutdown = Box::pin(h.shutdown());
            wait_for_phase(&h, ShutdownPhase::Closing).await;
            skip(OLD_EXIT_LIMIT * 100).await;
            assert!(futures_util::poll!(&mut shutdown).is_pending(), "left it");
            tokio::time::resume();
            let blockers = [
                ExitBlocker::StoreClosing,
                ExitBlocker::AuditEntriesRunning,
                ExitBlocker::WritesRunning,
            ];
            assert_eq!(h.shutdown_view().exit_blockers, blockers);
            mode.store(0, Ordering::SeqCst);
            release.send(()).unwrap();
            within(reject).await.unwrap();
            assert_eq!(within(shutdown).await.phase, ShutdownPhase::Closed);
            assert_eq!(h.missed_rejections(), MissedRejections::default());
        }
    }

    /// With every read stuck, new reads are refused, but locks, revocations, normal work and
    /// rejections are accepted. A shutdown waits for what is unsaved, and not for the reads.
    #[tokio::test]
    async fn stuck_reads_never_block_safety_work_or_draining() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        let pauses: Vec<_> = (0..MAX_READS)
            .map(|_| h.hooks().pause_next(HookPoint::Read))
            .collect();
        // Dropping the caller's future does not free its room.
        for n in 0..MAX_READS {
            if n % 2 == 0 {
                drop(h.audit_log(1));
            } else {
                drop(h.update_state());
            }
        }
        let mut releases = Vec::new();
        for pause in pauses {
            within(pause.reached).await.unwrap();
            releases.push(pause.release);
        }
        for _ in 0..50 {
            assert_eq!(within(h.audit_log(1)).await, Err(ReadError::Busy));
            assert!(matches!(h.update_state().await, Err(ReadError::Busy)));
        }
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        within(h.reject_pairing(&phone.id)).await.unwrap();
        assert_eq!(within(h.emergency_lock()).await, Ok(0));
        assert_eq!(
            within(h.revoke_device("dev-a")).await,
            Ok(RevokeResult::Revoked)
        );
        assert_eq!(h.shutdown_view().running_reads, MAX_READS);
        // These reads have not reached the store, so the store can close.
        let (locked, devices) = restart(h, &dir).await;
        assert!(locked && revoked(&devices));
        drop(releases);
    }

    /// Only a few starts may wait. The next one is refused at once, and a start that ends or is
    /// dropped makes room again. Locking does not wait for any of them.
    #[tokio::test]
    async fn waiting_pairing_starts_are_limited() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let first = h.ops.pairing_starts.lock().await;
        let mut waiting: Vec<_> = (0..MAX_PAIRING_STARTS)
            .map(|_| Box::pin(h.start_pairing()))
            .collect();
        for start in &mut waiting {
            assert!(futures_util::poll!(start).is_pending());
        }
        for _ in 0..50 {
            let refused = within(h.start_pairing()).await;
            assert!(matches!(
                refused,
                Err(PairingStartError::Refused(StartRefusal::TooManyStarts))
            ));
        }
        waiting.pop();
        let mut again = Box::pin(h.start_pairing());
        assert!(futures_util::poll!(&mut again).is_pending());
        let lock = h.lock_now();
        within(lock.saved()).await.unwrap();
        drop(first);
        for start in waiting.into_iter().chain([again]) {
            let refused = within(start).await;
            assert!(matches!(
                refused,
                Err(PairingStartError::Failed(StartFailure::EmergencyLocked))
            ));
        }
        let refused = within(h.start_pairing()).await;
        assert!(matches!(
            refused,
            Err(PairingStartError::Refused(StartRefusal::EmergencyLocked))
        ));
        within(h.shutdown()).await;
    }

    /// A rejection takes effect at once, whatever happens to its audit entry. A missing entry is
    /// counted. The shutdown does not wait for an entry that has not reached the store. One that
    /// is stuck in the store holds up the close, because it is a write.
    #[tokio::test]
    async fn rejections_always_apply_and_missing_entries_are_counted() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release, failing) = start_faulty(&dir).await;
        let now = OffsetDateTime::now_utc();
        let missed = |h: &BridgeHandle| {
            let m = h.missed_rejections();
            (m.missing, m.uncertain)
        };
        failing.store(true, Ordering::SeqCst);
        let phone = Phone::pending(&h, now).await;
        assert_eq!(
            while_it_progresses(&h, h.reject_pairing(&phone.id)).await,
            Ok(())
        );
        assert_eq!(phone.status(&h), Ok("rejected".into()));
        assert_eq!(missed(&h), (1, 0));
        h.hooks().panic_next(HookPoint::RejectionRecord);
        let phone = Phone::pending(&h, now).await;
        let rejected = tokio::spawn(h.reject_pairing(&phone.id));
        assert!(
            while_it_progresses(&h, rejected)
                .await
                .unwrap_err()
                .is_panic()
        );
        assert_eq!(phone.status(&h), Ok("rejected".into()));
        assert_eq!(missed(&h), (1, 1));
        failing.store(false, Ordering::SeqCst);

        // All stuck: the first in the store, the others behind it.
        armed.store(true, Ordering::SeqCst);
        for n in 0..=MAX_RECORDS {
            let phone = Phone::pending(&h, now).await;
            drop(h.reject_pairing(&phone.id));
            assert_eq!(phone.status(&h), Ok("rejected".into()), "{n}");
        }
        while_it_progresses(&h, blocked.recv()).await.unwrap();
        assert_eq!(missed(&h), (2, 1));
        let mut shutdown = Box::pin(h.shutdown());
        // However long it is stuck, the bridge waits for the store below.
        let view = wait_for_phase(&h, ShutdownPhase::Closing).await;
        assert_eq!(view.running_operations, MAX_RECORDS);
        tokio::time::pause();
        skip(OLD_EXIT_LIMIT * 100).await;
        assert!(
            futures_util::poll!(&mut shutdown).is_pending(),
            "left a write"
        );
        tokio::time::resume();
        // No lock or revocation is unsaved, so there is nothing to force either.
        let revision = h.shutdown_view().unsaved_revision;
        let refused = Err(ForceError::NothingUnsaved);
        assert_eq!(h.force_shutdown(revision), refused);
        release.send(()).unwrap();
        // Two entries are missing and one may be: never a clean end.
        let view = while_it_progresses(&h, shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::ClosedSavingFailed);
        assert_eq!(view.missed_rejections, h.missed_rejections());
        drop(h);
        let h = Bridge::start(dir.config()).await.unwrap();
        let log = h.audit_log(20).await.unwrap();
        assert_eq!(log.len(), MAX_RECORDS);
        assert!(log.iter().all(|e| e.event == AuditEvent::PairRejected));
        assert_eq!(missed(&h), (0, 0), "the count is lost on a restart");
        while_it_progresses(&h, h.shutdown()).await;
    }

    /// An audit entry of a rejection that is paused before `begin_write` until the store has
    /// closed. Its answer (`Closed`) is counted only after that, so until then the shutdown is not
    /// over, and it never ends as `Closed` with nothing missing (appendix 6).
    #[tokio::test]
    async fn an_audit_entry_after_the_close_is_counted_before_the_end() {
        let dir = TestDir::new();
        let h = opening(Bridge::start(dir.config())).await.unwrap();
        let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        let paused = h.hooks().pause_next(HookPoint::RejectionRecord);
        let rejected = tokio::spawn(h.reject_pairing(&phone.id));
        within(paused.reached).await.unwrap();
        assert_eq!(phone.status(&h), Ok("rejected".into()));
        let mut shutdown = Box::pin(h.shutdown());
        let mut changed = h.watch_changes();
        let closed = while_it_progresses(&h, async {
            loop {
                changed.borrow_and_update();
                let view = h.shutdown_view();
                if view.store_closed {
                    return view;
                }
                changed.changed().await.unwrap();
            }
        });
        let view = closed.await;
        assert_eq!(view.phase, ShutdownPhase::Closing, "{view:?}");
        assert_eq!(view.exit_blockers, [ExitBlocker::AuditEntriesRunning]);
        assert_eq!(view.missed_rejections, MissedRejections::default());
        assert_eq!(view.running_operations, 1);
        assert!(futures_util::poll!(&mut shutdown).is_pending(), "it ended");
        drop(paused.release);
        let view = while_it_progresses(&h, shutdown).await;
        assert_eq!(view.phase, ShutdownPhase::ClosedSavingFailed, "{view:?}");
        let missed = MissedRejections {
            missing: 1,
            uncertain: 0,
        };
        assert_eq!(view.missed_rejections, missed);
        assert!(view.exit_blockers.is_empty(), "{view:?}");
        assert_eq!(within(rejected).await.unwrap(), Ok(()));
    }

    /// A shutdown task that panics, here right before it closes the store, is reported as what
    /// it is. The view never claims that the close is being waited for, and nothing ends. Locks
    /// still take effect, and a forced shutdown is allowed exactly as before.
    #[tokio::test]
    async fn a_shutdown_task_that_panics_is_reported_and_ends_nothing() {
        let dir = TestDir::new();
        let h = Bridge::start(dir.config()).await.unwrap();
        let store = h.untracked_store();
        h.hooks().panic_next(HookPoint::StoreClose);
        let mut shutdown = Box::pin(h.shutdown());
        let mut changed = h.watch_changes();
        let failed = tokio::time::timeout(QUIET_LIMIT, async {
            loop {
                changed.borrow_and_update();
                let view = h.shutdown_view();
                if view.shutdown_failed {
                    return view;
                }
                changed.changed().await.unwrap();
            }
        });
        let Ok(view) = failed.await else {
            let view = h.shutdown_view();
            panic!(
                "the panic is never shown: {:?} {:?}",
                view.phase, view.exit_blockers
            );
        };
        assert_eq!(view.phase, ShutdownPhase::Closing);
        assert_eq!(view.exit_blockers, [ExitBlocker::ShutdownFailed]);
        assert!(!view.store_closed);
        tokio::time::pause();
        skip(OLD_EXIT_LIMIT * 100).await;
        assert!(futures_util::poll!(&mut shutdown).is_pending(), "it ended");
        tokio::time::resume();
        assert_eq!(h.shutdown_view().phase, ShutdownPhase::Closing);
        let lock = h.lock_now();
        let view = h.shutdown_view();
        assert!(view.shutdown_failed && !view.phase.is_over());
        assert!(!view.exit_blockers.contains(&ExitBlocker::StoreClosing));
        assert_eq!(h.force_shutdown(view.unsaved_revision), Ok(()));
        assert_eq!(within(shutdown).await.phase, ShutdownPhase::Forced);
        drop((lock, h));
        // Nobody closed it, so only the last handle can.
        within(store.close()).await.unwrap();
    }

    /// A30 (e): a panic after `begin_drain`, here before anything was stopped, never leaves a
    /// shutdown that looks as if it were going on. The other steps still run, the view says
    /// `ShutdownFailed` at once, no shutdown task is started, and nothing ends.
    #[tokio::test]
    async fn a_panic_after_the_drain_began_is_a_failed_shutdown() {
        let dir = TestDir::new();
        let h = Bridge::start(dir.config()).await.unwrap();
        let store = h.untracked_store();
        h.hooks().call_next(HookPoint::AfterDrain, || {
            panic!("injected panic after the drain")
        });
        let view = h.begin_shutdown();
        assert!(view.shutdown_failed, "{view:?}");
        assert_eq!(view.phase, ShutdownPhase::Draining);
        assert_eq!(view.exit_blockers, [ExitBlocker::ShutdownFailed]);
        assert!(h.ops.network.is_cancelled(), "the network is still on");
        // No task moves it on, also not after a second call.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let again = h.begin_shutdown();
        assert!(again.shutdown_failed && again.phase == ShutdownPhase::Draining);
        assert!(!h.shutdown_watch().is_forced());
        drop(h);
        // Nobody closed it, so only the last handle can.
        within(store.close()).await.unwrap();
    }

    /// A panic in `begin_drain` itself, under the `Saves` mutex, poisons it. It is caught like
    /// the later steps: they all still run, no shutdown task is started, and the view says
    /// `ShutdownFailed` and `poisoned`. It is not over, so it has no ending yet (A31), and it can
    /// never end clean.
    #[tokio::test]
    async fn a_panic_in_begin_drain_is_a_failed_and_poisoned_shutdown() {
        let dir = TestDir::new();
        let h = Bridge::start(dir.config()).await.unwrap();
        let store = h.untracked_store();
        let open = within(h.start_pairing()).await.unwrap();
        h.hooks().call_next(HookPoint::InDrain, || {
            panic!("injected panic under the Saves mutex in begin_drain")
        });
        let view = h.begin_shutdown();
        assert!(view.poisoned && view.shutdown_failed, "{view:?}");
        assert_eq!(crate::ending::ending(&view), crate::ending::Ending::NotOver);
        assert!(h.ops.network.is_cancelled(), "the network is still on");
        assert_eq!(h.active_pairing(), None, "the pairing is still open");
        let listener = h.ops.pairing_listener.lock().unwrap().clone().unwrap();
        assert_eq!(listener.session_id, open.session_id);
        assert!(listener.stop.cut.is_cancelled());
        // No task moves it on.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let again = h.shutdown_view();
        assert!(again.poisoned && again.shutdown_failed && !again.phase.is_over());
        assert!(!h.shutdown_watch().is_forced());
        drop(h);
        within(store.close()).await.unwrap();
    }

    /// A failing OS RNG, for either value, is a start error. It comes before anything else, so a
    /// new data directory is not even created, and an existing one can be opened again at once.
    /// No listener is ever opened.
    #[tokio::test]
    async fn a_failing_rng_is_a_start_error_and_changes_nothing() {
        let dir = TestDir::new();
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap();
        let config = || BridgeConfig {
            service_addr: addr,
            ..dir.config()
        };
        for existing in [false, true] {
            for fails_at in 0..2 {
                let mut calls = 0;
                let random = || {
                    calls += 1;
                    if calls > fails_at {
                        return Err(RngError);
                    }
                    Ok([7; 8])
                };
                let options = Bridge::store_options(&config()).unwrap();
                let result = match Bridge::open_inner(config(), options, random).await {
                    Ok(prepared) => prepared.start_network().await.err(),
                    Err(e) => Some(e),
                };
                assert!(matches!(result, Some(StartError::Random(_))), "{result:?}");
                assert_eq!(dir.0.data().exists(), existing);
                drop(std::net::TcpListener::bind(addr).expect("something listens"));
            }
            let h = within(Bridge::start(config())).await.unwrap();
            assert_eq!(h.is_first_run(), !existing);
            assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
        }
    }

    /// Both values that a client sends back are random in each process, and in range.
    #[tokio::test]
    async fn epoch_and_revision_start_at_random_values_in_each_process() {
        let dir = TestDir::new();
        let mut seen = Vec::new();
        for _ in 0..2 {
            let h = Bridge::start(dir.config()).await.unwrap();
            let revision = h.shutdown_view().unsaved_revision;
            let epoch = h.lock_view().epoch.to_wire();
            assert!(revision < START_LIMIT && epoch < START_LIMIT);
            const { assert!(START_LIMIT * 2 - 1 == MAX_WIRE) };
            seen.extend([revision, epoch]);
            within(h.shutdown()).await;
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 4, "{seen:?}");
    }

    /// Anything that ends the session while the certificate is being signed: nothing is
    /// registered in memory, and nothing is written, so the stored audit log stays empty. If the
    /// session ends after the check instead, the registration is withdrawn as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_is_registered_if_the_session_ends_while_signing() {
        for how in ["cancel", "close", "lock", "reveal", "expiry", "shutdown"] {
            for after_check in [false, true] {
                let dir = TestDir::new();
                let (h, armed, mut blocked, release) = start_blocking(&dir).await;
                let now = OffsetDateTime::now_utc();
                let phone = Phone::pending(&h, now).await;
                let (signing_tx, signing) = tokio::sync::oneshot::channel();
                let (sign, sign_rx) = mpsc::channel::<()>();
                let parts = Mutex::new((Some(signing_tx), sign_rx));
                if !after_check {
                    h.ops.pairing.set_sign_hook(Some(Arc::new(move |_| {
                        let mut g = parts.lock().unwrap();
                        let _ = g.0.take().unwrap().send(());
                        let _ = g.1.recv();
                        Ok(())
                    })));
                }
                armed.store(after_check, Ordering::SeqCst);
                let approval = h.approve_pairing(&phone.id, now);
                if after_check {
                    while_it_progresses(&h, blocked.recv()).await.unwrap();
                } else {
                    while_it_progresses(&h, signing).await.unwrap();
                }
                assert!(h.devices().is_empty());
                match how {
                    "cancel" => drop(h.cancel_pairing(phone.session).unwrap()),
                    "close" => h.ops.pairing.close(),
                    "lock" => drop(h.lock_now()),
                    "reveal" => assert_eq!(
                        phone.reveal(&h, [2; 32], now),
                        Err(PairingError::CommitmentMismatch)
                    ),
                    "expiry" => {
                        let end = now + time::Duration::minutes(3);
                        assert!(!h.ops.pairing.is_listening(phone.session, end));
                    }
                    _ => drop(h.begin_shutdown()),
                }
                if after_check {
                    release.send(()).unwrap();
                } else {
                    sign.send(()).unwrap();
                }
                let result = while_it_progresses(&h, approval).await;
                use ApproveFailure::{StoppedBeforeWrite, Withdrawn};
                let expected = match (&result, how == "lock", after_check) {
                    (Err(ApproveError::Failed(Withdrawn(cause))), locked, true) => matches!(
                        (cause, locked),
                        (WithdrawCause::EmergencyLocked, true)
                            | (WithdrawCause::Pairing(PairingError::Closed), false)
                    ),
                    (Err(ApproveError::Failed(StoppedBeforeWrite(why))), locked, false) => {
                        matches!(
                            (why, locked),
                            (BeforeWrite::EmergencyLocked, true)
                                | (BeforeWrite::Pairing(PairingError::Closed), false)
                        )
                    }
                    _ => false,
                };
                assert!(
                    expected,
                    "{how}, after the check: {after_check}: {result:?}"
                );
                assert!(phone.status(&h).is_err(), "{how}");
                assert_eq!(h.devices().is_empty(), !after_check, "{how}: memory");
                let (locked, devices) = restart(h, &dir).await;
                assert_eq!(locked, how == "lock");
                assert_eq!(devices.is_empty(), !after_check, "{how}: disk");
                assert_eq!(revoked(&devices), after_check, "{how}: disk");
                let h = Bridge::start(dir.config()).await.unwrap();
                let log = h.audit_log(20).await.unwrap().into_iter();
                let mut events: Vec<_> = log.map(|e| e.event).collect();
                events.retain(|e| *e != AuditEvent::EmergencyLocked);
                let expected: &[_] = if after_check {
                    &[AuditEvent::PairApproved, AuditEvent::DeviceRevoked]
                } else {
                    &[]
                };
                assert_eq!(events, expected, "{how}: audit log");
                while_it_progresses(&h, h.shutdown()).await;
            }
        }
    }

    /// Saves that really overlap: while the store is stuck, everything below is accepted and
    /// waits in its queue at the same time, sent from several threads. All of it is saved.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn overlapping_saves_are_all_stored() {
        const DEVICES: usize = 12;
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        for n in 0..DEVICES {
            seed(&h, &format!("dev-{n}")).await;
        }
        let update = h.update_state().await.unwrap();
        armed.store(true, Ordering::SeqCst);
        let first = h.record_update_state(update);
        while_it_progresses(&h, blocked.recv()).await.unwrap();
        let (revocations, locks) = std::thread::scope(|scope| {
            let revoke = |from| {
                let h = &h;
                move || -> Vec<_> {
                    let ids = (from..DEVICES).step_by(2);
                    ids.map(|n| h.begin_revoke(&format!("dev-{n}")).unwrap())
                        .collect()
                }
            };
            let (a, b) = (scope.spawn(revoke(0)), scope.spawn(revoke(1)));
            let locks = scope.spawn(|| (0..20).map(|_| h.lock_now()).collect::<Vec<_>>());
            let mut revocations = a.join().unwrap();
            revocations.extend(b.join().unwrap());
            (revocations, locks.join().unwrap())
        });
        let running = h.shutdown_view().running_operations;
        assert!(running > DEVICES, "only {running} overlap");
        assert_eq!(h.shutdown_view().unsaved.len(), DEVICES + 1);
        release.send(()).unwrap();
        while_it_progresses(&h, first).await.unwrap();
        for revocation in revocations {
            assert_eq!(
                while_it_progresses(&h, revocation.saved()).await,
                Ok(RevokeResult::Revoked)
            );
        }
        for lock in locks {
            assert_eq!(while_it_progresses(&h, lock.saved()).await, Ok(0));
        }
        let (locked, devices) = restart(h, &dir).await;
        assert!(locked && devices.len() == DEVICES);
        assert!(devices.iter().all(|d| d.revoked_at.is_some()));
    }

    /// Two saves that overlap in the real store. The second one succeeds and repairs the anchor
    /// that the first one left behind. But it was sent before that was known, so it may just as
    /// well have run first. The warning stays until a later write succeeds.
    #[tokio::test]
    async fn an_overlapping_success_does_not_clear_a_newer_warning() {
        let dir = TestDir::new();
        let armed = Arc::new(AtomicBool::new(false));
        let anchor_fails = Arc::new(AtomicBool::new(false));
        let (blocked_tx, mut blocked) = tokio::sync::mpsc::unbounded_channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let (arm, fail) = (armed.clone(), anchor_fails.clone());
        let h = Bridge::start_with_store(dir.config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if p == FaultPoint::BeforeCommit && arm.swap(false, Ordering::SeqCst) {
                    let _ = blocked_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
                if p == FaultPoint::BeforeAnchor && fail.swap(false, Ordering::SeqCst) {
                    return Err(std::io::Error::other("injected failure"));
                }
                Ok(())
            }));
        });
        let h = Arc::new(h.await.unwrap());
        seed(&h, "dev-a").await;
        seed(&h, "dev-b").await;
        armed.store(true, Ordering::SeqCst);
        anchor_fails.store(true, Ordering::SeqCst);
        let first = h.begin_revoke("dev-a").unwrap();
        within(blocked.recv()).await.unwrap();
        let second = h.begin_revoke("dev-b").unwrap();
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(h.shutdown_view().running_operations, 2);
        release.send(()).unwrap();
        let first = within(first.saved()).await;
        let behind = matches!(first, Err(RevokeError::RollbackProtectionBehind(_)));
        assert!(behind, "{first:?}");
        assert_eq!(within(second.saved()).await, Ok(RevokeResult::Revoked));
        let warned = [SaveItem::Revocation {
            device_id: "dev-a".into(),
        }];
        assert_eq!(h.shutdown_view().warnings, warned);
        let again = within(h.revoke_device("dev-a")).await;
        assert_eq!(again, Ok(RevokeResult::AlreadyRevoked));
        assert_eq!(h.shutdown_view().warnings, []);
        within(h.shutdown()).await;
    }

    /// F4: with the disk stuck, only one of many unlocks runs. The others are told so, and what
    /// they are told is true whether or not the first one succeeds. Locking is unaffected.
    #[tokio::test]
    async fn concurrent_unlocks_do_not_pile_up_while_storage_is_stuck() {
        for relock in [false, true] {
            let dir = TestDir::new();
            let (h, armed, mut blocked, release) = start_blocking(&dir).await;
            within(h.emergency_lock()).await.unwrap();
            let epoch = h.lock_view().epoch;
            armed.store(true, Ordering::SeqCst);
            let first = h.emergency_unlock(epoch);
            within(blocked.recv()).await.unwrap();
            let others: Vec<_> = std::thread::scope(|scope| {
                let calls: Vec<_> = (0..4)
                    .map(|_| {
                        let call = || (0..25).map(|_| h.emergency_unlock(epoch)).collect();
                        scope.spawn::<_, Vec<_>>(call)
                    })
                    .collect();
                calls.into_iter().flat_map(|c| c.join().unwrap()).collect()
            });
            assert_eq!(others.len(), 100);
            assert_eq!(h.shutdown_view().running_operations, 1);
            for other in others {
                assert_eq!(within(other).await, Err(UnlockRefusal::InProgress));
            }
            let lock = relock.then(|| h.lock_now());
            assert!(h.is_emergency_locked());
            release.send(()).unwrap();
            let expected = if relock {
                Ok(UnlockOutcome::Superseded)
            } else {
                Ok(UnlockOutcome::Unlocked)
            };
            assert_eq!(within(first).await, expected);
            if let Some(lock) = lock {
                assert_eq!(within(lock.saved()).await, Ok(0));
            }
            assert_eq!(h.is_emergency_locked(), relock);
            assert_eq!(restart(h, &dir).await.0, relock);
        }
    }

    /// F4: with the disk stuck and the limit reached, further approvals and records are refused
    /// before they start. A rejection still takes effect and its audit entry has room of its own.
    /// Locks, revocations, the withdrawal of the stuck approval and cancelling all still work.
    #[tokio::test]
    async fn normal_limit_never_stops_safety_work_or_withdrawals() {
        use crate::saves::MAX_NORMAL;
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        seed(&h, "dev-a").await;
        let update = h.update_state().await.unwrap();
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        armed.store(true, Ordering::SeqCst);
        let approval = h.approve_pairing(&phone.id, now);
        within(blocked.recv()).await.unwrap();
        let records: Vec<_> = (1..MAX_NORMAL)
            .map(|_| h.record_update_state(update))
            .collect();
        for _ in 0..50 {
            let record = within(h.record_update_state(update)).await;
            assert!(matches!(record, Err(StoreError::NotSaved(_))), "{record:?}");
            let refused = within(h.approve_pairing(&phone.id, now)).await;
            assert!(
                matches!(refused, Err(ApproveError::Refused(ApproveRefusal::Busy))),
                "{refused:?}"
            );
        }
        assert_eq!(h.shutdown_view().running_operations, MAX_NORMAL);

        // Ends the session, so the stuck approval must withdraw its registration later.
        h.cancel_pairing(phone.session).unwrap();
        // A new pairing can be rejected at once, although its audit entry is stuck as well.
        let other = Phone::pending(&h, now).await;
        let rejection = h.reject_pairing(&other.id);
        assert_eq!(other.status(&h), Ok("rejected".into()));
        let revocations: Vec<_> = (0..50).map(|_| h.begin_revoke("dev-a").unwrap()).collect();
        let locks: Vec<_> = (0..50).map(|_| h.lock_now()).collect();
        assert!(h.is_emergency_locked() && revoked(&h.devices()));
        // One save for the device, and at most one running and one waiting lock save.
        assert!(h.shutdown_view().running_operations <= MAX_NORMAL + 4);

        release.send(()).unwrap();
        // Its withdrawal comes after about a dozen other writes.
        let result = while_it_progresses(&h, approval).await;
        assert!(
            matches!(
                result,
                Err(ApproveError::Failed(ApproveFailure::Withdrawn(
                    WithdrawCause::EmergencyLocked
                )))
            ),
            "{result:?}"
        );
        for record in records {
            within(record).await.unwrap();
        }
        within(rejection).await.unwrap();
        assert_eq!(h.missed_rejections(), MissedRejections::default());
        for revocation in revocations {
            within(revocation.saved()).await.unwrap();
        }
        for lock in locks {
            within(lock.saved()).await.unwrap();
        }
        let (locked, devices) = restart(h, &dir).await;
        assert!(locked && devices.len() == 2);
        assert!(devices.iter().all(|d| d.revoked_at.is_some()));
    }

    /// A phone that has committed and revealed. Also used by the admin server's tests.
    pub(crate) struct Phone {
        pub(crate) session: Uuid,
        token: String,
        pub(crate) id: String,
        nonce: [u8; 32],
    }

    impl Phone {
        pub(crate) async fn pending(h: &BridgeHandle, now: OffsetDateTime) -> Self {
            use bridge_security::rng::{b64std, b64url};
            use rcgen::PublicKeyData;
            let started = within(h.start_pairing()).await.unwrap();
            let (session, token) = (started.session_id, started.qr.pairing_token);
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let csr = rcgen::CertificateParams::new(vec![])
                .unwrap()
                .serialize_request(&key)
                .unwrap();
            let nonce = [1; 32];
            let commitment = bridge_security::sas::compute_commitment(
                h.bridge_id(),
                &h.ops.state.identity.server_spki_der(),
                &key.subject_public_key_info(),
                &nonce,
            );
            let request = bridge_protocol::pairing::CsrRequest {
                pairing_token: token.clone(),
                csr_der: b64std(csr.der()),
                device_name: "phone".into(),
                platform: "android".into(),
                client_commitment: b64url(&commitment),
            };
            let id = h.ops.pairing.submit_csr(&request, now).unwrap().pairing_id;
            let phone = Self {
                session,
                token,
                id,
                nonce,
            };
            phone.reveal(h, phone.nonce, now).unwrap();
            phone
        }

        /// Ask for the status directly, without the network.
        fn status(&self, h: &BridgeHandle) -> Result<String, PairingError> {
            let now = OffsetDateTime::now_utc();
            let result = h.ops.pairing.status(&self.id, &self.token, now);
            result.map(|s| s.status)
        }

        fn reveal(
            &self,
            h: &BridgeHandle,
            nonce: [u8; 32],
            now: OffsetDateTime,
        ) -> Result<(), PairingError> {
            let request = bridge_protocol::pairing::RevealRequest {
                pairing_id: self.id.clone(),
                client_nonce: bridge_security::rng::b64url(&nonce),
            };
            let result = h.ops.pairing.reveal(&request, &self.token, now);
            result.map(|_| ())
        }
    }

    /// A conflicting reveal while the registration is being written ends the approval with an
    /// error. The written registration is revoked in memory and on disk.
    #[tokio::test]
    async fn conflicting_reveal_during_approval_write_withdraws_device() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        armed.store(true, Ordering::SeqCst);
        let (h2, id) = (h.clone(), phone.id.clone());
        let approval = tokio::spawn(async move { h2.approve_pairing(&id, now).await });
        within(blocked.recv()).await.unwrap();
        assert_eq!(
            phone.reveal(&h, [2; 32], now),
            Err(PairingError::CommitmentMismatch)
        );
        release.send(()).unwrap();
        assert!(matches!(
            within(approval).await.unwrap(),
            Err(ApproveError::Failed(ApproveFailure::Withdrawn(
                WithdrawCause::Pairing(PairingError::Closed)
            )))
        ));
        assert_eq!(
            h.ops.pairing.status(&phone.id, &phone.token, now).err(),
            Some(PairingError::Closed)
        );
        assert!(revoked(&h.devices()), "still active in memory");
        assert!(revoked(&restart(h, &dir).await.1), "still active on disk");
    }

    /// Repeating the accepted reveal during the write changes nothing. Once the approval is
    /// complete, even a conflicting reveal does not undo it, and the phone gets its certificate.
    #[tokio::test]
    async fn reveals_during_and_after_approval_do_not_disturb_it() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        armed.store(true, Ordering::SeqCst);
        let (h2, id) = (h.clone(), phone.id.clone());
        let approval = tokio::spawn(async move { h2.approve_pairing(&id, now).await });
        within(blocked.recv()).await.unwrap();
        assert_eq!(phone.reveal(&h, phone.nonce, now), Ok(()));
        let st = h.ops.pairing.status(&phone.id, &phone.token, now).unwrap();
        assert_eq!(st.status, "pending_approval");
        assert!(st.certificate_der.is_none());
        release.send(()).unwrap();
        let rec = within(approval).await.unwrap().unwrap();

        assert_eq!(phone.reveal(&h, phone.nonce, now), Ok(()));
        assert_eq!(
            phone.reveal(&h, [2; 32], now),
            Err(PairingError::CommitmentMismatch)
        );
        let st = h.ops.pairing.status(&phone.id, &phone.token, now).unwrap();
        assert_eq!(st.status, "approved");
        assert_eq!(st.device_id.as_ref(), Some(&rec.device_id));
        assert!(st.certificate_der.is_some());
        h.shutdown().await;
        let h = Bridge::start(dir.config()).await.unwrap();
        assert_eq!(h.devices().len(), 1);
        assert!(h.devices()[0].revoked_at.is_none());
        h.shutdown().await;
    }

    /// A caller that disappears between the disk write and the rest of an approval must not
    /// leave the device stored but unknown in memory, with the pairing stuck.
    #[tokio::test]
    async fn approval_finishes_after_a_dropped_caller() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let Phone { token, id, .. } = Phone::pending(&h, now).await;

        armed.store(true, Ordering::SeqCst);
        let (h2, id2) = (h.clone(), id.clone());
        let caller = tokio::spawn(async move { h2.approve_pairing(&id2, now).await });
        within(blocked.recv()).await.unwrap();
        // Nothing is deliverable or usable while the write is still in progress.
        let st = h.ops.pairing.status(&id, &token, now).unwrap();
        assert_eq!(st.status, "pending_approval");
        assert!(st.certificate_der.is_none() && h.devices().is_empty());
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        let st = within(async {
            loop {
                let st = h.ops.pairing.status(&id, &token, now).unwrap();
                if st.status == "approved" {
                    break st;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(st.certificate_der.is_some());
        assert_eq!(st.device_id.as_deref(), Some(&*h.devices()[0].device_id));
        h.shutdown().await;
    }

    /// F1: a second request arrives between the cut in memory and the moment the first one would
    /// have registered its save. Nothing reaches the disk, so neither may be reported as saved,
    /// and a shutdown must not finish as if everything were saved.
    #[tokio::test]
    async fn racing_revocations_are_never_reported_as_saved_without_evidence() {
        let mut outcomes = Vec::new();
        for first in ["owner", "undelivered", "approval"] {
            let dir = TestDir::new();
            let (h, armed, mut blocked, release, failing) = start_faulty(&dir).await;
            let now = OffsetDateTime::now_utc();
            let second = Arc::new(Mutex::new(None));
            let race = {
                let second = second.clone();
                move |ops: &Arc<Ops>| {
                    let id = ops.state.registry.list()[0].device_id.clone();
                    *second.lock().unwrap() = ops.revoke(&id);
                }
            };
            *h.ops.after_cut_hook.lock().unwrap() = Some(Box::new(race));
            let first_saved = match first {
                "owner" => {
                    seed(&h, "dev-a").await;
                    failing.store(true, Ordering::SeqCst);
                    let applied = h.begin_revoke("dev-a").unwrap();
                    within(applied.saved()).await.is_ok()
                }
                "undelivered" => {
                    let phone = Phone::pending(&h, now).await;
                    h.approve_pairing(&phone.id, now).await.unwrap();
                    failing.store(true, Ordering::SeqCst);
                    let applied = h.cancel_pairing(phone.session).unwrap().pop().unwrap();
                    within(applied.saved()).await.is_ok()
                }
                // The registration is stored, but the session has ended: the approval withdraws.
                _ => {
                    let phone = Phone::pending(&h, now).await;
                    armed.store(true, Ordering::SeqCst);
                    let approval = h.approve_pairing(&phone.id, now);
                    within(blocked.recv()).await.unwrap();
                    h.cancel_pairing(phone.session).unwrap();
                    failing.store(true, Ordering::SeqCst);
                    release.send(()).unwrap();
                    let result = within(approval).await;
                    !matches!(
                        result,
                        Err(ApproveError::Failed(ApproveFailure::NotWithdrawn { .. }))
                    )
                }
            };
            let second = second.lock().unwrap().take().expect("the race did not run");
            let second_saved = within(second.saved()).await.is_ok();
            assert!(revoked(&h.devices()), "{first}: not cut off in memory");
            let unsaved = h.shutdown_view().unsaved.len();
            h.begin_shutdown();
            let mut changed = h.watch_changes();
            let phase = within(async {
                loop {
                    changed.borrow_and_update();
                    let phase = h.shutdown_view().phase;
                    if matches!(phase, ShutdownPhase::Closed | ShutdownPhase::BlockedUnsaved) {
                        return phase;
                    }
                    changed.changed().await.unwrap();
                }
            })
            .await;
            failing.store(false, Ordering::SeqCst);
            if phase == ShutdownPhase::BlockedUnsaved {
                let id = h.devices()[0].device_id.clone();
                within(h.revoke_device(&id)).await.unwrap();
                wait_for_phase(&h, ShutdownPhase::Closed).await;
            }
            drop(h);
            let after_restart = revoked(&read_state(&dir).await.1);
            let outcome = (first_saved, second_saved, unsaved, phase, after_restart);
            outcomes.push((first, outcome));
        }
        let safe = (false, false, 1, ShutdownPhase::BlockedUnsaved, true);
        assert_eq!(
            outcomes,
            ["owner", "undelivered", "approval"].map(|first| (first, safe)),
            "(first saved, second saved, unsaved items, shutdown, revoked after restart)"
        );
    }

    // ------------------------------------------------------------- acceptance (A20, A30 (f))

    /// Everything that a refusal before acceptance must leave as it was. Reads only: `seq` is
    /// not part of it, because reading it takes one.
    #[derive(Debug, PartialEq)]
    struct Unchanged {
        view: ShutdownView,
        lock: LockView,
        active: Option<Uuid>,
        shown: Option<PairingShown>,
        listener: Option<(Uuid, bool, bool)>,
        qr: Option<Uuid>,
        devices: Vec<DeviceRecord>,
    }

    fn unchanged(h: &BridgeHandle) -> Unchanged {
        let listener = h.ops.pairing_listener.lock().unwrap().clone();
        let qr = h.ops.pairing_qr.lock().unwrap().as_ref().map(|(id, _)| *id);
        Unchanged {
            view: h.shutdown_view(),
            lock: h.lock_view(),
            active: h.active_pairing(),
            shown: h.pairing_shown(),
            listener: listener.map(|l| {
                let stop = &l.stop;
                (
                    l.session_id,
                    stop.cut.is_cancelled(),
                    stop.drain.is_cancelled(),
                )
            }),
            qr,
            devices: h.devices(),
        }
    }

    /// Each refusal of an unlock is decided in the step that would have accepted it, in the
    /// order of A30 (f), and changes nothing: not the lock, its save, the revision, the running
    /// operations, the pairing.
    #[tokio::test]
    async fn unlock_refusals_before_acceptance_change_nothing() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let refuse = |epoch: LockEpoch, expected: UnlockRefusal| {
            let before = unchanged(&h);
            assert_eq!(h.begin_unlock(epoch).err(), Some(expected));
            assert_eq!(unchanged(&h), before, "{expected:?}");
        };
        let never_locked = h.lock_view().epoch;
        refuse(never_locked, UnlockRefusal::NotLocked);

        within(h.lock_now().saved()).await.unwrap();
        let first = h.lock_view().epoch;
        refuse(never_locked, UnlockRefusal::EpochMismatch);

        // A lock whose save is stuck.
        armed.store(true, Ordering::SeqCst);
        let second = h.lock_now();
        within(blocked.recv()).await.unwrap();
        refuse(second.epoch, UnlockRefusal::LockSavePending);
        refuse(first, UnlockRefusal::EpochMismatch);
        release.send(()).unwrap();
        within(second.saved()).await.unwrap();

        // An unlock whose write is stuck. Each arming blocks one commit.
        armed.store(true, Ordering::SeqCst);
        let epoch = h.lock_view().epoch;
        let running = h.begin_unlock(epoch).unwrap();
        within(blocked.recv()).await.unwrap();
        refuse(epoch, UnlockRefusal::InProgress);
        release.send(()).unwrap();
        assert_eq!(within(running.outcome()).await, UnlockOutcome::Unlocked);

        // Already lifted. An older epoch is a mismatch, not "not locked".
        refuse(epoch, UnlockRefusal::NotLocked);
        refuse(first, UnlockRefusal::EpochMismatch);

        within(h.lock_now().saved()).await.unwrap();
        let locked = h.lock_view().epoch;
        drop(h.begin_shutdown());
        refuse(locked, UnlockRefusal::ShuttingDown);
        assert!(h.is_emergency_locked());
        within(h.shutdown()).await;
    }

    /// Each refusal of a pairing start is decided before anything is started, and opens,
    /// closes, withdraws and saves nothing. A ticket that is never polled starts nothing.
    #[tokio::test]
    async fn pairing_start_refusals_before_acceptance_change_nothing() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let refuse = |expected: fn(&StartRefusal) -> bool| {
            let before = unchanged(&h);
            let refusal = h.begin_pairing_start().err();
            assert!(refusal.as_ref().is_some_and(expected), "{refusal:?}");
            assert_eq!(unchanged(&h), before, "{refusal:?}");
        };
        let open = within(h.start_pairing()).await.unwrap();
        assert_eq!(h.active_pairing(), Some(open.session_id));
        refuse(|r| matches!(r, StartRefusal::PairingActive));

        h.cancel_pairing(open.session_id).unwrap();
        let tickets: Vec<_> = (0..MAX_PAIRING_STARTS)
            .map(|_| h.begin_pairing_start().unwrap())
            .collect();
        refuse(|r| matches!(r, StartRefusal::TooManyStarts));
        let before = unchanged(&h);
        drop(tickets);
        assert_eq!(
            unchanged(&h),
            before,
            "an unpolled ticket started something"
        );

        within(h.lock_now().saved()).await.unwrap();
        refuse(|r| matches!(r, StartRefusal::EmergencyLocked));
        let epoch = h.lock_view().epoch;
        assert_eq!(
            within(h.emergency_unlock(epoch)).await,
            Ok(UnlockOutcome::Unlocked)
        );

        drop(h.begin_shutdown());
        refuse(|r| matches!(r, StartRefusal::ShuttingDown));
        within(h.shutdown()).await;
    }

    /// `notStarted{savingStopped}` is "not run" for `pairingStart` in the admin protocol. That
    /// is only true because it is refused here, before acceptance, with nothing changed.
    #[tokio::test]
    async fn pairing_start_after_saving_stopped_is_refused_before_acceptance() {
        let dir = TestDir::new();
        let (h, on, _) = start_permanent(&dir, FaultPoint::BeforeRequest).await;
        // A previous session, which an accepted start would close.
        let open = within(h.start_pairing()).await.unwrap();
        h.cancel_pairing(open.session_id).unwrap();
        seed(&h, "dev-a").await;
        on.store(true, Ordering::SeqCst);
        assert!(within(h.revoke_device("dev-a")).await.is_err());
        on.store(false, Ordering::SeqCst);
        assert!(h.shutdown_view().saving_stopped);
        let before = unchanged(&h);
        let refusal = h.begin_pairing_start().err();
        assert!(
            matches!(refusal, Some(StartRefusal::SavingStopped(_))),
            "{refusal:?}"
        );
        assert_eq!(unchanged(&h), before);
        drop(h.lock_now());
    }

    fn shown_now(h: &BridgeHandle) -> ApprovalShown {
        let shown = h.pairing_shown().unwrap();
        shown.request.unwrap().to_approve(shown.session_id).unwrap()
    }

    /// Each field that the owner was shown is compared: any other value is `Changed`, before
    /// acceptance, with nothing written or changed. With all of them right, it approves.
    #[tokio::test]
    async fn approval_with_any_shown_field_changed_is_refused_and_writes_nothing() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        let shown = shown_now(&h);
        assert_eq!(
            (shown.session_id, &shown.pairing_id),
            (phone.session, &phone.id)
        );
        let other_sas = if shown.sas.expose() == "000000" {
            "000001"
        } else {
            "000000"
        };
        type Change = fn(&mut ApprovalShown);
        let changes: [(&str, Change); 6] = [
            ("sessionId", |s| s.session_id = Uuid::new_v4()),
            ("pairingId", |s| s.pairing_id = Uuid::new_v4().to_string()),
            ("sas", |_| {}),
            ("fingerprint", |s| s.device_spki_fingerprint.push('0')),
            ("name", |s| s.device_name.push('2')),
            ("platform", |s| s.platform = "ios".into()),
        ];
        for (field, change) in changes {
            let mut wrong = shown.clone();
            change(&mut wrong);
            if field == "sas" {
                wrong.sas = Sas::new(other_sas).unwrap();
            }
            assert_ne!(wrong, shown, "{field}");
            let before = unchanged(&h);
            let refusal = h.begin_approve(&wrong).err();
            assert_eq!(refusal, Some(ApproveRefusal::Changed), "{field}");
            assert_eq!(unchanged(&h), before, "{field}");
            assert!(h.devices().is_empty(), "{field}");
            assert_eq!(phone.status(&h).unwrap(), "pending_approval", "{field}");
        }
        let record = within(h.begin_approve(&shown).unwrap().outcome())
            .await
            .unwrap();
        assert_eq!(
            (record.name.as_str(), record.platform.as_str()),
            ("phone", "android")
        );
        assert_eq!(h.devices().len(), 1);
        within(h.shutdown()).await;
    }

    /// An approval and the end of its session, in each order, set up with hooks instead of
    /// threads (A31). Cancelled first: refused, nothing changes. Cancelled after the acceptance:
    /// stopped before the write. Cancelled during the registration write: withdrawn. Nothing
    /// is ever delivered, and the cancel itself always works.
    #[tokio::test]
    async fn approval_and_cancel_in_each_order() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();

        let phone = Phone::pending(&h, now).await;
        let shown = shown_now(&h);
        assert!(h.cancel_pairing(phone.session).unwrap().is_empty());
        let before = unchanged(&h);
        assert_eq!(h.begin_approve(&shown).err(), Some(ApproveRefusal::Changed));
        assert_eq!(unchanged(&h), before);

        let phone = Phone::pending(&h, now).await;
        let paused = h.hooks().pause_next(HookPoint::Approve);
        let ticket = h.begin_approve(&shown_now(&h)).unwrap();
        within(paused.reached).await.unwrap();
        assert!(h.cancel_pairing(phone.session).unwrap().is_empty());
        drop(paused.release);
        let outcome = within(ticket.outcome()).await;
        assert!(
            matches!(
                outcome,
                Err(ApproveFailure::StoppedBeforeWrite(BeforeWrite::Pairing(_)))
            ),
            "{outcome:?}"
        );
        assert!(h.devices().is_empty());

        let phone = Phone::pending(&h, now).await;
        armed.store(true, Ordering::SeqCst);
        let ticket = h.begin_approve(&shown_now(&h)).unwrap();
        within(blocked.recv()).await.unwrap();
        assert!(h.cancel_pairing(phone.session).unwrap().is_empty());
        release.send(()).unwrap();
        let outcome = within(ticket.outcome()).await;
        assert!(
            matches!(
                outcome,
                Err(ApproveFailure::Withdrawn(WithdrawCause::Pairing(_)))
            ),
            "{outcome:?}"
        );
        assert!(revoked(&h.devices()));
        within(h.shutdown()).await;
    }

    /// A31: the admission is decided before the reservation. A refused admission never touches
    /// the pairing: it stays pending, and a reject at the moment of the admission still works
    /// (with the reservation first, it would find the request `approving`).
    #[tokio::test]
    async fn a_refused_admission_never_touches_the_pairing() {
        use crate::saves::MAX_NORMAL;
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        let shown = shown_now(&h);
        let held: Vec<_> = (0..MAX_NORMAL)
            .map(|_| h.ops.saves.admit(Work::Normal).unwrap())
            .collect();
        let before = unchanged(&h);
        assert_eq!(h.begin_approve(&shown).err(), Some(ApproveRefusal::Busy));
        assert_eq!(unchanged(&h), before);
        assert_eq!(phone.status(&h).unwrap(), "pending_approval");
        let phase = h.pairing_view().map(|v| v.phase);
        assert_eq!(phase, Some(SessionPhase::Pending));

        let rejected = Arc::new(Mutex::new(None));
        let (seen, session, id) = (rejected.clone(), phone.session, phone.id.clone());
        *h.ops.admit_hook.lock().unwrap() = Some(Box::new(move |ops: &Arc<Ops>| {
            let now = OffsetDateTime::now_utc();
            *seen.lock().unwrap() = Some(ops.pairing.reject_shown(session, &id, now));
        }));
        assert_eq!(h.begin_approve(&shown).err(), Some(ApproveRefusal::Busy));
        assert_eq!(*rejected.lock().unwrap(), Some(Ok(())));
        assert_eq!(phone.status(&h).unwrap(), "rejected");
        assert!(h.devices().is_empty());
        drop(held);
        within(h.shutdown()).await;
    }

    /// An unlock accepted for one lock never lifts a newer one, whether the newer lock comes
    /// before the unlock's write or during it. The newer lock stays, also after a restart.
    #[tokio::test]
    async fn unlock_racing_a_lock_never_lifts_the_newer_lock() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        within(h.lock_now().saved()).await.unwrap();

        let epoch = h.lock_view().epoch;
        let paused = h.hooks().pause_next(HookPoint::Unlock);
        let unlock = h.begin_unlock(epoch).unwrap();
        within(paused.reached).await.unwrap();
        let newer = h.lock_now();
        let newer_epoch = newer.epoch;
        assert_ne!(newer_epoch, epoch);
        drop(paused.release);
        assert_eq!(within(unlock.outcome()).await, UnlockOutcome::Superseded);
        within(newer.saved()).await.unwrap();
        assert!(h.is_emergency_locked());
        assert_eq!(h.lock_view().epoch, newer_epoch);

        let epoch = newer_epoch;
        armed.store(true, Ordering::SeqCst);
        let unlock = h.begin_unlock(epoch).unwrap();
        within(blocked.recv()).await.unwrap();
        let newer = h.lock_now();
        let newer_epoch = newer.epoch;
        release.send(()).unwrap();
        assert_eq!(within(unlock.outcome()).await, UnlockOutcome::Superseded);
        within(newer.saved()).await.unwrap();
        assert!(h.is_emergency_locked());
        assert_eq!(h.lock_view().epoch, newer_epoch);
        assert!(restart(h, &dir).await.0, "the newer lock was lost");
    }

    /// A31: once the `Saves` mutex is poisoned, approval, pairing start and unlock are refused
    /// before acceptance, and change nothing. Locks and revocations still work, and the lock's
    /// view says that it is poisoned.
    #[tokio::test]
    async fn a_poisoned_state_refuses_approval_start_and_unlock() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let store = h.untracked_store();
        seed(&h, "dev-a").await;
        let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        let shown = shown_now(&h);
        assert!(!h.lock_view().poisoned);
        h.ops.saves.poison();

        let before = unchanged(&h);
        assert_eq!(
            h.begin_approve(&shown).err(),
            Some(ApproveRefusal::Poisoned)
        );
        assert_eq!(unchanged(&h), before);
        assert_eq!(phone.status(&h).unwrap(), "pending_approval");
        let refusal = h.begin_pairing_start().err();
        assert_eq!(refusal, Some(StartRefusal::Poisoned));
        assert_eq!(unchanged(&h), before);

        let applied = h.lock_now();
        let epoch = applied.epoch;
        within(applied.saved()).await.unwrap();
        let view = h.lock_view();
        assert!(view.locked && view.poisoned && view.epoch == epoch);
        let before = unchanged(&h);
        assert_eq!(h.begin_unlock(epoch).err(), Some(UnlockRefusal::Poisoned));
        assert_eq!(unchanged(&h), before);
        assert!(h.is_emergency_locked());
        let revoked = within(h.revoke_device("dev-a")).await;
        assert_eq!(revoked, Ok(RevokeResult::Revoked));
        drop(h);
        within(store.close()).await.unwrap();
    }

    /// A33: `cut_off`, the one way to revoke, still works in full once a panic has poisoned the
    /// `Saves` mutex (A31: revocations keep taking effect). The registry refuses the device at
    /// once, its live connection is cut, and the revocation is saved, so it stays revoked after
    /// a restart.
    #[tokio::test]
    async fn a_poisoned_state_still_cuts_off_a_device() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let store = h.untracked_store();
        seed(&h, "dev-a").await;
        let conn = h.ops.state.conns.register("dev-a").unwrap();
        h.ops.saves.poison();
        assert!(h.shutdown_view().poisoned);
        let applied = h
            .ops
            .cut_off("dev-a", OffsetDateTime::now_utc(), None, None);
        assert!(applied.newly_cut());
        assert!(conn.token.is_cancelled(), "the connection was not cut");
        assert!(revoked(&h.devices()), "{:?}", h.devices());
        assert_eq!(within(applied.saved()).await, Ok(RevokeResult::Revoked));
        assert!(h.shutdown_view().unsaved.is_empty());
        drop(h);
        within(store.close()).await.unwrap();
        let (_, devices) = read_state(&dir).await;
        assert!(revoked(&devices), "{devices:?}");
    }

    /// A31: an approval that panics after its registration write leaves no registration that
    /// nobody owns. It is withdrawn, in memory and on disk, and the session ends as rejected
    /// instead of staying `approving` until it expires.
    #[tokio::test]
    async fn a_panic_after_the_registration_write_withdraws_it() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        *h.ops.after_register_hook.lock().unwrap() = Some(Box::new(|_: &Arc<Ops>| {
            panic!("injected panic after the registration write")
        }));
        let ticket = h.begin_approve(&shown_now(&h)).unwrap();
        let outcome = tokio::spawn(ticket.outcome());
        assert!(within(outcome).await.unwrap_err().is_panic());
        let mut changes = h.watch_changes();
        within(async {
            loop {
                changes.borrow_and_update();
                let view = h.shutdown_view();
                if view.running_operations == 0 && view.unsaved.is_empty() {
                    return;
                }
                changes.changed().await.unwrap();
            }
        })
        .await;
        assert!(revoked(&h.devices()), "{:?}", h.devices());
        let phase = h.pairing_view().map(|v| v.phase);
        assert_eq!(phase, Some(SessionPhase::Rejected));
        assert_eq!(phone.status(&h).unwrap(), "rejected");
        let (_, devices) = restart(h, &dir).await;
        assert!(revoked(&devices), "{devices:?}");
    }

    /// Until nothing runs and nothing is unsaved.
    async fn settled(h: &BridgeHandle) {
        let mut changes = h.watch_changes();
        within(async {
            loop {
                changes.borrow_and_update();
                let view = h.shutdown_view();
                if view.running_operations == 0 && view.unsaved.is_empty() {
                    return;
                }
                changes.changed().await.unwrap();
            }
        })
        .await;
    }

    /// A31 after acceptance (slice 5 review): a state that is poisoned after the registration
    /// write never lets the device in. `add_registered` refuses, and the approval withdraws the
    /// registration through its usual path, in memory and on disk.
    #[tokio::test]
    async fn a_poisoned_state_after_the_registration_write_withdraws_it() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let _phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        *h.ops.after_register_hook.lock().unwrap() =
            Some(Box::new(|ops: &Arc<Ops>| ops.saves.poison()));
        let ticket = h.begin_approve(&shown_now(&h)).unwrap();
        let outcome = within(ticket.outcome()).await;
        let withdrawn = matches!(
            outcome,
            Err(ApproveFailure::Withdrawn(WithdrawCause::Internal))
        );
        assert!(withdrawn, "{outcome:?}");
        settled(&h).await;
        assert!(revoked(&h.devices()), "{:?}", h.devices());
        assert!(h.shutdown_view().poisoned);
        let store = h.untracked_store();
        drop(h);
        within(store.close()).await.unwrap();
        let (_, devices) = read_state(&dir).await;
        assert!(revoked(&devices), "{devices:?}");
    }

    /// Slice 5 review: an approval whose task is dropped while its registration write waits in
    /// the store's queue. The drop guard withdraws it at once; the withdrawal's save queues
    /// behind the registration, so the store registers, then revokes (or, had the registration
    /// never reached the queue, finds nothing, which is saved as well). Nothing is left unsaved
    /// that could hold up a shutdown, and the shutdown closes cleanly.
    #[tokio::test]
    async fn a_dropped_approval_with_its_registration_in_flight_leaves_nothing_unsaved() {
        let dir = TestDir::new();
        let (h, armed, mut blocked, release) = start_blocking(&dir).await;
        let _phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        let stuck = block_store(&h, &armed, &mut blocked).await;
        let before = h.ops.saves.writes_running();
        // Not the detached task that `begin_approve` runs, which nothing drops: the approval
        // itself, to drop it here as a panic or a dropped runtime would.
        let approval = h.approval_at(Some(&shown_now(&h)), OffsetDateTime::now_utc());
        let task = tokio::spawn(approval.unwrap());
        within(async {
            while h.ops.saves.writes_running() <= before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // Into the queue, behind the stuck call.
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(within(task).await.unwrap_err().is_cancelled());
        // Withdrawn in memory at once; its save waits.
        assert!(revoked(&h.devices()), "{:?}", h.devices());
        release.send(()).unwrap();
        within(stuck).await.unwrap();
        settled(&h).await;
        let (_, devices) = restart(h, &dir).await;
        assert!(devices.is_empty() || revoked(&devices), "{devices:?}");
    }

    /// A31: the watcher forgets the QR once the session has left `open`, even if nobody asks
    /// for it. While it is open, the QR is kept.
    #[tokio::test]
    async fn the_qr_is_forgotten_once_the_session_leaves_open() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let kept = |h: &BridgeHandle, session| {
            let kept = h.ops.pairing_qr.lock().unwrap();
            matches!(&*kept, Some((id, Some(_))) if *id == session)
        };
        let open = within(h.start_pairing()).await.unwrap();
        // More than one tick of the watcher.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(kept(&h, open.session_id));
        h.cancel_pairing(open.session_id).unwrap();

        let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
        within(async {
            while kept(&h, phone.session) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert_eq!(h.active_pairing(), Some(phone.session));
        within(h.shutdown()).await;
    }

    /// A lock's reply data is decided in the step that set it: a state read afterwards has a
    /// higher `seq`, and a save is pending.
    #[tokio::test]
    async fn lock_applied_has_its_seq_and_persistence() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let before = h.admin_view().seq.unwrap();
        let applied = h.lock_now();
        let seq = applied.seq.unwrap();
        assert!(seq > before);
        assert_eq!(applied.persistence, AppliedPersistence::Pending);
        assert!(h.admin_view().seq.unwrap() > seq);
        within(applied.saved()).await.unwrap();
        within(h.shutdown()).await;
    }

    /// The QR is there again only for the current session while no phone has used its token.
    #[tokio::test]
    async fn pairing_qr_is_kept_only_while_the_session_is_open() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let open = within(h.start_pairing()).await.unwrap();
        let qr = h.pairing_qr(open.session_id).unwrap();
        assert_eq!(qr.pairing_token(), open.qr.pairing_token);
        assert_eq!(h.pairing_qr(Uuid::new_v4()).err(), Some(QrRefusal::Stale));
        h.cancel_pairing(open.session_id).unwrap();
        assert_eq!(h.pairing_qr(open.session_id).err(), Some(QrRefusal::Stale));
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        assert_eq!(h.pairing_qr(phone.session).err(), Some(QrRefusal::NotOpen));
        drop(h.lock_now());
        assert_eq!(h.pairing_qr(phone.session).err(), Some(QrRefusal::Stale));
        within(h.shutdown()).await;
    }

    /// No QR outside the phase `open`, even if nobody asked for it while the request was
    /// pending: not while approving, not once approved, not once rejected. The phase alone
    /// refuses it, whether or not the watcher has forgotten the QR yet (it does at its next
    /// tick, see `the_qr_is_forgotten_once_the_session_leaves_open`).
    #[tokio::test]
    async fn pairing_qr_is_refused_while_approving_approved_or_rejected() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phase = |h: &BridgeHandle| h.pairing_view().map(|v| v.phase);

        // Approving: the accepted approval waits before signing.
        let phone = Phone::pending(&h, now).await;
        let paused = h.hooks().pause_next(HookPoint::Approve);
        let ticket = h.begin_approve(&shown_now(&h)).unwrap();
        within(paused.reached).await.unwrap();
        assert_eq!(phase(&h), Some(SessionPhase::Approving));
        assert_eq!(h.pairing_qr(phone.session).err(), Some(QrRefusal::NotOpen));
        drop(paused.release);
        within(ticket.outcome()).await.unwrap();

        // Approved, certificate not collected yet. The session stays active.
        for applied in h.cancel_pairing(phone.session).unwrap() {
            within(applied.saved()).await.unwrap();
        }
        let phone = Phone::pending(&h, now).await;
        within(h.begin_approve(&shown_now(&h)).unwrap().outcome())
            .await
            .unwrap();
        assert_eq!(phase(&h), Some(SessionPhase::ApprovedNotCollected));
        assert_eq!(h.pairing_qr(phone.session).err(), Some(QrRefusal::NotOpen));

        // Rejected, not read by the phone yet. The session stays active.
        for applied in h.cancel_pairing(phone.session).unwrap() {
            within(applied.saved()).await.unwrap();
        }
        let phone = Phone::pending(&h, now).await;
        let shown = h.pairing_shown().unwrap();
        let id = shown.request.unwrap().pairing_id;
        within(h.reject_shown(shown.session_id, &id).unwrap().recorded()).await;
        assert_eq!(phase(&h), Some(SessionPhase::Rejected));
        assert_eq!(h.pairing_qr(phone.session).err(), Some(QrRefusal::NotOpen));
        within(h.shutdown()).await;
    }

    /// `reject_shown` compares the session and the pairing id in the step that rejects: a
    /// refusal changes nothing, and after a rejection the code is gone.
    #[tokio::test]
    async fn reject_shown_rejects_only_the_shown_pairing() {
        let dir = TestDir::new();
        let (h, ..) = start_blocking(&dir).await;
        let now = OffsetDateTime::now_utc();
        let phone = Phone::pending(&h, now).await;
        let before = unchanged(&h);
        let refusal = h.reject_shown(Uuid::new_v4(), &phone.id).err();
        assert_eq!(refusal, Some(RejectRefusal::StaleSession));
        let refusal = h.reject_shown(phone.session, "other").err();
        assert_eq!(refusal, Some(RejectRefusal::Changed));
        assert_eq!(unchanged(&h), before);
        within(h.reject_shown(phone.session, &phone.id).unwrap().recorded()).await;
        let view = h.pairing_view().unwrap();
        assert_eq!((view.phase, view.request), (SessionPhase::Rejected, None));
        let again = h.reject_shown(phone.session, &phone.id).err();
        assert_eq!(again, Some(RejectRefusal::Changed));
        assert_eq!(phone.status(&h).unwrap(), "rejected");
        within(h.shutdown()).await;
    }

    /// M1: saved settings whose service port can't be opened (here held by another socket, as
    /// another program would hold it) don't stop every later start: the Bridge listens on this
    /// PC only, on the default ports (the base configuration's, port 0 in tests), says so, and
    /// the owner can save other settings. Addresses named on the command line still fail.
    #[tokio::test]
    async fn a_saved_port_that_cannot_be_opened_falls_back_to_this_pc_only() {
        use crate::config::NetworkStatus;
        use bridge_storage::network::NetworkSettings;
        let dir = TestDir::new();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(port >= crate::config::MIN_PORT);
        let other = |p: u16| if p == port { p - 1 } else { p };
        let saved = NetworkSettings {
            server_name: Some("서재 PC".into()),
            lan_access: false,
            lan_address: None,
            service_port: port,
            pairing_port: other(28444),
            external_access: false,
            external_host: None,
        };
        let h = Bridge::start(dir.config()).await.unwrap();
        within(h.network_set(saved.clone())).await.unwrap();
        within(h.shutdown()).await;

        // As the program starts: the saved settings are used.
        let program = BridgeConfig {
            use_saved_network: true,
            ..dir.config()
        };
        let h = Bridge::start(program.clone()).await.unwrap();
        let (info, service_port, pairing_port) = h.network_info();
        assert_eq!(info.running, NetworkStatus::BindFailed);
        assert_eq!((&info.saved, &info.started), (&saved, &saved));
        assert!(h.service_addr().ip().is_loopback());
        assert_ne!(service_port, port);
        assert_eq!(pairing_port, 0, "the base's pairing port");
        assert_eq!(h.server_name(), "서재 PC");
        // Pairing works, on this PC only.
        let session = within(h.start_pairing()).await.unwrap();
        assert!(session.addr.ip().is_loopback());
        assert!(session.qr.endpoint.starts_with("wss://127.0.0.1:"));
        // The owner repairs it from the PC.
        let fixed = NetworkSettings {
            service_port: other(28443),
            ..saved.clone()
        };
        within(h.network_set(fixed.clone())).await.unwrap();
        assert_eq!(h.network_info().0.saved, fixed);
        within(h.shutdown()).await;

        // The same port named on the command line: the start fails as before.
        let named = BridgeConfig {
            service_addr: SocketAddr::new([127, 0, 0, 1].into(), port),
            ..dir.config()
        };
        assert!(matches!(Bridge::start(named).await, Err(StartError::Io(_))));
        // Repaired: the saved port is used again.
        let h = Bridge::start(program).await.unwrap();
        assert_eq!(h.network_info().0.running, NetworkStatus::LoopbackOnly);
        assert_eq!(h.service_addr().port(), fixed.service_port);
        within(h.shutdown()).await;
        drop(held);
    }

    /// 2026-12-14: an emergency lock that cannot be read (the Bridge is going away) still
    /// refuses (fail closed), but is never read as "on" for the purges that destroy waiting
    /// work (queued tasks, pending approvals, drafts).
    #[test]
    fn an_unreadable_emergency_lock_refuses_but_purges_nothing() {
        use crate::rooms::live::Backend;
        let gone = LiveBackend(Weak::new());
        assert!(gone.emergency_locked());
        assert!(!gone.emergency_lock_seen_on());
    }
}
