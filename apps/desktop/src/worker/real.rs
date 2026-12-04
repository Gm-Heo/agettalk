//! The [`AdminPort`] that talks to the daemon's named pipe (bridge-admin). Nothing else in the
//! GUI touches a pipe.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use admin_view::convert::{
    AbandonOutcome, ChangeOutcome, ForceOutcome, abandon_outcome, change_outcome, force_outcome,
};
use admin_view::text;
use bridge_admin::process_token::AllowedProcess;
use bridge_admin::proto::{
    AbandonConfirmation, Action, ClientKind, Command, ForceConfirmation, InstanceId,
    OperationHandle, OperationStatus, StateLog, Version,
};
use bridge_admin::transport::{
    AdminTarget, ConnectError, LOCK_NOW_TOTAL, LockNowResult, NotSentReason, NothingThisTime,
    OpenError, RequestError, Session, StopResult, TargetError, lock_now, stop_gracefully,
};

use super::port::{AdminPort, CHANGE_TOTAL, READ_TOTAL, ReadReply, SessionPort};

/// Why the GUI can't build a target at all. Nothing can be sent then, not even a lock.
#[derive(Debug, Clone, Copy)]
pub enum NoTarget {
    /// The process token policy refused this process (for example, it runs elevated).
    ProcessRefused,
    /// The default data folder is unknown (Windows: `%LOCALAPPDATA%` missing or not absolute;
    /// macOS: `$HOME`), and no `--data-dir` was given.
    NoDataDir,
}

impl NoTarget {
    /// The specific reason, for results that sent nothing because of it.
    pub fn reason(self) -> &'static str {
        match self {
            NoTarget::ProcessRefused => text::NO_TARGET_PROCESS,
            NoTarget::NoDataDir => text::NO_TARGET_DATA_DIR,
        }
    }
}

/// The directory I/O that makes a target for a lock may take this long at most. A hung data
/// folder (a stuck network drive, a filter driver) must not hold the lock up indefinitely: the
/// press is then reported as not sent, and the next press tries again.
pub const LOCK_TARGET_LIMIT: Duration = Duration::from_secs(1);

/// Runs `work` (blocking I/O) on a thread of its own and waits at most `limit`. `None` if it
/// took longer or panicked. A late `work` finishes on its own; its result is dropped.
pub async fn bounded<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(work)).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(_)) | Err(_) => None,
    }
}

#[derive(Debug, Clone)]
pub struct RealPort {
    process: Option<AllowedProcess>,
    dir: Option<PathBuf>,
    client: ClientKind,
    version: Version,
}

impl RealPort {
    pub fn new(
        process: Option<AllowedProcess>,
        dir: Option<PathBuf>,
        client: ClientKind,
        version: Version,
    ) -> Self {
        RealPort {
            process,
            dir,
            client,
            version,
        }
    }

    pub fn problem(&self) -> Option<NoTarget> {
        match (&self.process, &self.dir) {
            (None, _) => Some(NoTarget::ProcessRefused),
            (Some(_), None) => Some(NoTarget::NoDataDir),
            (Some(_), Some(_)) => None,
        }
    }

    /// A new target for every call, as bridge-admin asks. The folder is never created. Every
    /// failure here is "nothing was written". Without a process token or a data folder,
    /// bridge-admin's reasons have no word for it; the UI then shows [`NoTarget::reason`]
    /// next to the result (`ShellView::no_target`).
    fn target(&self) -> Result<AdminTarget, NotSentReason> {
        let unreachable = NotSentReason::Connect(ConnectError::Unreachable(0));
        let (Some(process), Some(dir)) = (&self.process, &self.dir) else {
            return Err(unreachable);
        };
        AdminTarget::for_existing_dir(dir, process).map_err(|e| match e {
            TargetError::Directory(code)
            | TargetError::DirectoryId(code)
            | TargetError::Hash(code) => NotSentReason::Connect(ConnectError::Unreachable(code)),
            TargetError::Unsupported => NotSentReason::Connect(ConnectError::Unsupported),
            // Linux and macOS only (no per-user socket folder, or a path that is too long).
            TargetError::RuntimeDir(_) | TargetError::PathTooLong => {
                NotSentReason::Connect(ConnectError::Unreachable(0))
            }
        })
    }
}

impl AdminPort for RealPort {
    type Session = RealSession;

    async fn open(&self, log: &StateLog) -> Result<RealSession, OpenError> {
        let target = self.target().map_err(OpenError::NotSent)?;
        Session::open(
            &target,
            log,
            self.client.clone(),
            self.version.clone(),
            READ_TOTAL,
        )
        .await
        .map(RealSession)
    }

    /// The target is made anew for every lock, as bridge-admin asks (a cached pipe name could
    /// reach another directory's daemon after a junction changes), but its directory I/O runs
    /// off the safety thread and is bounded by [`LOCK_TARGET_LIMIT`].
    async fn lock_now(&self) -> LockNowResult {
        let port = self.clone();
        let not_sent = |reason| LockNowResult::NothingThisTime(NothingThisTime::NotSent(reason));
        match bounded(LOCK_TARGET_LIMIT, move || port.target()).await {
            Some(Ok(target)) => lock_now(&target, LOCK_NOW_TOTAL).await,
            Some(Err(reason)) => not_sent(reason),
            // Nothing was written: the pipe wasn't even opened.
            None => not_sent(NotSentReason::Connect(ConnectError::DeadlinePassed)),
        }
    }

    async fn stop_gracefully(&self, instance: InstanceId) -> StopResult {
        match self.target() {
            Ok(target) => stop_gracefully(&target, instance, CHANGE_TOTAL).await,
            Err(reason) => StopResult::NothingThisTime(NothingThisTime::NotSent(reason)),
        }
    }
}

#[derive(Debug)]
pub struct RealSession(Session);

impl SessionPort for RealSession {
    fn instance_id(&self) -> InstanceId {
        self.0.hello().instance_id
    }

    fn is_open(&self) -> bool {
        self.0.is_open()
    }

    async fn read(&mut self, cmd: Command) -> Result<ReadReply, RequestError> {
        let request = self.0.request(cmd).map_err(RequestError::NotSent)?;
        let reply = request.send(READ_TOTAL).await?;
        let read_at = Instant::now();
        let force_warning = reply.force_warning().ok();
        let abandon_warning = reply.abandon_warning().ok();
        Ok(ReadReply {
            instance_id: reply.instance_id,
            seq: reply.seq.get(),
            read_at,
            force_warning,
            abandon_warning,
            result: reply.into_result(),
        })
    }

    async fn change(&mut self, cmd: Command, action: &mut Action) -> ChangeOutcome {
        let result = match self.0.change(cmd, action) {
            Ok(prepared) => prepared.send(CHANGE_TOTAL).await,
            Err(result) => result,
        };
        change_outcome(result)
    }

    async fn operation(
        &mut self,
        operation: OperationHandle,
    ) -> Result<OperationStatus, RequestError> {
        self.0.operation(&operation, READ_TOTAL).await
    }

    async fn force(
        &mut self,
        confirmation: ForceConfirmation,
        log: &StateLog,
        action: &mut Action,
    ) -> ForceOutcome {
        force_outcome(
            self.0
                .force_shutdown(confirmation, log, action, CHANGE_TOTAL)
                .await,
        )
    }

    async fn abandon(
        &mut self,
        confirmation: AbandonConfirmation,
        log: &StateLog,
        action: &mut Action,
    ) -> AbandonOutcome {
        abandon_outcome(
            self.0
                .abandon_shutdown(confirmation, log, action, CHANGE_TOTAL)
                .await,
        )
    }
}
