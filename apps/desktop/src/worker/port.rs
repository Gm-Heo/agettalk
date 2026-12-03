//! [`AdminPort`]: everything the workers can do with the daemon, behind a trait so that the
//! tests can use a fake (design section 9, slice G2). [`super::real::RealPort`] is the only
//! implementation that talks to a pipe.
//!
//! bridge-admin's result types for changes can only be made inside bridge-admin, so a session
//! returns them already converted with `admin_view::convert` (the one thin, hand-reviewed
//! conversion). The results of reads, of `lock_now` and of `stop_gracefully` are bridge-admin's
//! own: their variants can be built by a fake.

use std::future::Future;
use std::time::{Duration, Instant};

use admin_view::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome};
use bridge_admin::proto::{
    AbandonConfirmation, AbandonWarning, Action, Command, ForceConfirmation, ForceWarning,
    InstanceId, OperationHandle, OperationStatus, ReadResult, StateLog,
};
use bridge_admin::transport::{LockNowResult, OpenError, RequestError, StopResult};

/// Hello and every read: "요청 제한 2초" (design section 4).
pub const READ_TOTAL: Duration = Duration::from_secs(2);
/// One transmission of a change, from the write to its reply.
pub const CHANGE_TOTAL: Duration = Duration::from_secs(5);

/// The answer to a read, with what the ordering rules need.
#[derive(Debug)]
pub struct ReadReply {
    pub instance_id: InstanceId,
    pub seq: u64,
    /// When the reply arrived, on the clock that the UI uses.
    pub read_at: Instant,
    pub result: ReadResult,
    /// Only for a `snapshot` whose state can be forced (see `Reply::force_warning`).
    pub force_warning: Option<ForceWarning>,
    /// Only for a `snapshot` whose state (or whose `internal`: a daemon that can't read its own
    /// state) can be abandoned (see `Reply::abandon_warning`).
    pub abandon_warning: Option<AbandonWarning>,
}

/// The daemon, as the workers see it. `Send + Sync`: the control worker and the safety worker
/// share one, each on its own thread and runtime.
pub trait AdminPort: Send + Sync + 'static {
    type Session: SessionPort;

    /// Connects and says Hello. Changes nothing in the daemon. Every session must record its
    /// states in the one shared `log`.
    fn open(&self, log: &StateLog) -> impl Future<Output = Result<Self::Session, OpenError>>;

    /// `transport::lock_now`, on a connection of its own. **Only the safety worker calls it.**
    fn lock_now(&self) -> impl Future<Output = LockNowResult>;

    /// `transport::stop_gracefully`: the graceful shutdown when the protocol versions differ.
    fn stop_gracefully(&self, instance: InstanceId) -> impl Future<Output = StopResult>;
}

/// One session after Hello. One request at a time.
pub trait SessionPort {
    fn instance_id(&self) -> InstanceId;

    /// Whether another request can be sent. A request whose reply is unconfirmed closes it.
    fn is_open(&self) -> bool;

    /// A read (`snapshot`, `devicesList`, `pairingQr`). Harmless to send again.
    fn read(&mut self, cmd: Command) -> impl Future<Output = Result<ReadReply, RequestError>>;

    /// One transmission of the owner's `action`. Converted with `convert::change_outcome`.
    fn change(&mut self, cmd: Command, action: &mut Action) -> impl Future<Output = ChangeOutcome>;

    /// `operationGet`: a read about an operation that an action may have started.
    fn operation(
        &mut self,
        operation: OperationHandle,
    ) -> impl Future<Output = Result<OperationStatus, RequestError>>;

    /// The forced shutdown, sent once, with the shared `log`. Converted with
    /// `convert::force_outcome`.
    fn force(
        &mut self,
        confirmation: ForceConfirmation,
        log: &StateLog,
        action: &mut Action,
    ) -> impl Future<Output = ForceOutcome>;

    /// "확인 후 종료" (`shutdownAbandon`), sent once, with the shared `log`. Converted with
    /// `convert::abandon_outcome`.
    fn abandon(
        &mut self,
        confirmation: AbandonConfirmation,
        log: &StateLog,
        action: &mut Action,
    ) -> impl Future<Output = AbandonOutcome>;
}
