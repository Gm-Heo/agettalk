//! The client's typed calls. Design: appendices A9, A13, A15 and A16.
//!
//! # "Not sent" or "not confirmed"
//! Each call has two parts with different types, so they can't be mixed up:
//! 1. Make the ID, build the frame, connect and check the owner. This writes nothing, and every
//!    failure is a [`NotSent`]. The result is an [`Unsent`].
//! 2. [`exchange`] writes the frame and reads the reply. Its only error is [`Unconfirmed`].
//!
//! Both parts use the same end time, which is computed when the call is **made**, not when its
//! future is first polled.
//!
//! The two parts are only about one call. For a LockNow or a stop, neither ever says what
//! happened to an earlier one: see [`NothingThisTime`].
//!
//! # After Hello
//! A reply can't be read without judging it together with its request.
//! * [`Session::request`] only takes reads. Their results have no "not run".
//! * [`Session::change`] takes every command that can change anything, and needs the owner's
//!   [`Action`]. Its [`ChangeResult`] covers every transmission of that action.
//! * `operationGet` and `shutdownForce` have calls of their own: [`Session::operation`] and
//!   [`Session::force_shutdown`].

use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use super::{AdminTarget, Conn, ConnError, ConnectError, FrameError, Lane, connect, os_random};
use crate::frame::{Direction, Frame, ReadDeadline};
use crate::proto::{
    self, AbandonConfirmation, AbandonWarning, Action, ActionState, Attempt, AttemptProblem,
    ClientKind, Command, Effect, FirstFrame, FirstReply, ForceConfirmation, ForceWarning, Hello,
    HelloMismatch, HelloOk, InstanceId, LockAppliedFrame, LockNow, Magic, NoAbandon, NoWarning,
    OkResult, OperationHandle, OperationStatus, ProtoError, ProtocolVersion, ReadResult, Refusal,
    RefusedCode, Request, RequestId, Response, SafeU64, SentRequest, ShutdownAbandoned,
    ShutdownForced, StateLog, StopAccepted, StopGracefully, Version,
};

/// A sensible `total` for [`lock_now`]. A healthy daemon replies within milliseconds. The rest
/// is for waiting while every instance is busy.
pub const LOCK_NOW_TOTAL: Duration = Duration::from_secs(5);
/// Every `total` in this module is limited to this.
pub const MAX_TOTAL: Duration = Duration::from_secs(60);

/// Computed once per call.
fn end_of(total: Duration) -> Instant {
    Instant::now() + total.min(MAX_TOTAL)
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// Why the last transmission of an action wasn't sent, **when no transmission of it ran**. Only
/// [`ChangeResult::NotSent`] and [`ForceResult::NotSent`] have one. Everything that is only
/// about one attempt has just a [`NotSentReason`], which says nothing about an action. Only
/// this module can make one, and it can't be copied. It is about the moment of that result.
///
/// ```
/// use bridge_admin::transport::{ChangeResult, NotSent, NotSentReason};
/// fn reason(result: ChangeResult) -> Option<NotSentReason> {
///     match result {
///         ChangeResult::NotSent(not_sent) => Some(NotSent::reason(&not_sent)),
///         _ => None,
///     }
/// }
/// ```
/// The same imports and variant, but with an attempt to make one (there is also no `From`):
/// ```compile_fail,E0423
/// use bridge_admin::transport::{ChangeResult, NotSent, NotSentReason};
/// fn lie(reason: NotSentReason) -> ChangeResult {
///     ChangeResult::NotSent(NotSent(reason))
/// }
/// ```
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(transparent)]
pub struct NotSent(NotSentReason);

/// Why no byte of **one attempt** was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotSentReason {
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error("the request couldn't be built: {0}")]
    Encode(#[from] ProtoError),
    /// Windows gave no random bytes for the request ID. No other source is ever used.
    #[error("no random request ID (NTSTATUS {0:#x})")]
    Random(u32),
    /// The time was up before the first write.
    #[error("the deadline passed before anything was written")]
    DeadlinePassed,
    /// Only for a [`Session`]: it was closed earlier.
    #[error("the session is closed")]
    SessionClosed,
    /// The command can't be sent with this call. [`Session::request`] only takes reads, and
    /// [`Session::change`] only changes. `operationGet` and `shutdownForce` have calls of their
    /// own: [`Session::operation`] and [`Session::force_shutdown`]. Nothing was decided about
    /// any action.
    #[error("this command needs another call")]
    WrongCall,
    /// The command doesn't belong to this [`Action`]. Nothing was decided about either of them.
    #[error("the request doesn't belong to this action")]
    OtherAction,
    /// Only for a forced shutdown: a newer state has replaced the one that the owner confirmed
    /// (see [`StateLog`]), or the session is with another daemon run. Show the new state and
    /// ask again.
    #[error("the state that the owner confirmed has changed")]
    WarningChanged,
    /// Only for a forced shutdown: this session records its states in another [`StateLog`]
    /// than the one passed (the one it was opened with). A bug in the caller: every session
    /// must share one.
    /// Like [`WrongCall`](Self::WrongCall), nothing was decided about any action.
    #[error("the session shares another state log")]
    OtherStateLog,
}

impl NotSent {
    pub fn reason(&self) -> NotSentReason {
        self.0
    }
}

/// Why it isn't known whether a request took effect: part of it may have been written, and
/// there is no reply that certainly belongs to it. Show "not confirmed", never "failed". The
/// reason is only for diagnostics. The connection is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unconfirmed {
    /// Writing failed. Part of the request may have arrived.
    WriteFailed(ConnError),
    /// Reading the reply failed, or it was cut short.
    ReadFailed(ConnError),
    /// The connection ended before a reply.
    NoReply,
    /// The call's time was up, or the whole reply only came after that.
    TimedOut,
    /// The reply can't be understood.
    Unreadable(ProtoError),
    /// The reply is for another request, for example a late one for an earlier request.
    OtherRequest,
    /// The reply comes from another daemon run.
    OtherInstance,
    /// The same for the reply to a [`Session::operation`]: the operation's result is lost.
    OperationLost,
    /// The reply's `seq` isn't higher than the last one on this connection.
    OldSeq,
    /// Not a reply to this kind of request.
    OtherReply,
    /// `invalidRequest`. It has no request ID, so it can't be matched to a request.
    InvalidRequest,
    /// A refusal that doesn't prove that nothing was done.
    UnclearRefusal(RefusedCode),
}

/// Why **this one call** of [`lock_now`] or [`stop_gracefully`] did nothing. **It says nothing
/// about any earlier call, or about the state now.** An earlier LockNow may have locked the
/// bridge, and an earlier stop may even be why this one couldn't connect. Show "not confirmed",
/// and use the reason only for diagnostics.
///
/// Nothing tracks these calls. So tracking can never delay or refuse one, or hold one up
/// behind another. It isn't needed either: no result of one call ever says "not locked" or "not
/// stopping", so forgetting earlier calls can't turn into that. A later result never takes
/// back an earlier `Confirmed` or `Accepted`, so the client should keep showing it, as what was
/// true then, until it has a newer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NothingThisTime {
    /// No byte of this request was written.
    NotSent(NotSentReason),
    /// The daemon says that it did nothing with this request. For `busy` and `invalidFrame`,
    /// that relies on this being the only request on its connection, which these calls
    /// guarantee. `instanceChanged` is only for a stop: it named another daemon run.
    Refused(RefusedCode),
}

/// What a client may say about its LockNow. **Only [`Confirmed`](Self::Confirmed) means that
/// this request locked the bridge. Nothing here ever means "not locked"**: the bridge may have
/// been locked before, by an earlier LockNow whose reply was lost, or by someone else.
///
/// There is no "not sent" that could be taken for the whole lock:
/// ```
/// use bridge_admin::transport::{LockNowResult, NothingThisTime};
/// fn confirmed(result: &LockNowResult) -> bool {
///     matches!(result, LockNowResult::Confirmed(_))
/// }
/// # let _: Option<NothingThisTime> = None;
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::transport::{LockNowResult, NothingThisTime};
/// fn not_sent(result: &LockNowResult) -> bool {
///     matches!(result, LockNowResult::NotSent(_))
/// }
/// # let _: Option<NothingThisTime> = None;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "only `Confirmed` means that the bridge is locked"]
pub enum LockNowResult {
    /// Not confirmed: this call did nothing, but an earlier one may have. Another LockNow is
    /// always safe.
    NothingThisTime(NothingThisTime),
    /// The lock may or may not be in effect. Check the state, or send another LockNow: locking
    /// twice is harmless.
    Unconfirmed(Unconfirmed),
    /// Locked in memory at that moment. `persistence` says what is known about the save. An
    /// unrecognized value still means locked.
    Confirmed(LockAppliedFrame),
}

/// What a client may say about its request for a graceful stop. **Nothing here means "not
/// stopping"**, also because of earlier calls: see [`NothingThisTime`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "only `Accepted` means that the daemon is stopping"]
pub enum StopResult {
    /// Not confirmed: this call did nothing, but an earlier one may have.
    NothingThisTime(NothingThisTime),
    /// The daemon may or may not be stopping. Check its state.
    Unconfirmed(Unconfirmed),
    /// The daemon has started to stop. It hasn't stopped yet, and may wait for saves.
    Accepted(StopAccepted),
}

// ---------------------------------------------------------------------------
// Request IDs
// ---------------------------------------------------------------------------

/// Fills the buffer with random bytes from the OS, or returns an error code. A parameter only
/// so that tests can make it fail.
type Random = fn(&mut [u8; 16]) -> Result<(), u32>;

/// A new version 4 UUID. All random bits come from the OS: there is no other source.
fn new_request_id(random: Random) -> Result<RequestId, NotSentReason> {
    let mut bytes = [0u8; 16];
    random(&mut bytes).map_err(NotSentReason::Random)?;
    let uuid = uuid::Builder::from_random_bytes(bytes).into_uuid();
    Ok(RequestId::from_uuid(uuid))
}

// ---------------------------------------------------------------------------
// One request on its own connection
// ---------------------------------------------------------------------------

/// Writes the request and reads one frame, both by `end`. From its first poll on, there is no
/// "not sent" any more.
async fn exchange(conn: &mut Conn, frame: &Frame, end: Instant) -> Result<Frame, Unconfirmed> {
    let timed_out = |e: ConnError| matches!(e, ConnError::Frame(FrameError::TimedOut(_)));
    if let Err(e) = conn.write(frame, Direction::Request, end).await {
        return Err(if timed_out(e) {
            Unconfirmed::TimedOut
        } else {
            Unconfirmed::WriteFailed(e)
        });
    }
    let reply = conn
        .read(Direction::Response, ReadDeadline::Until(end))
        .await;
    match reply {
        // The frame code would still use a reply that was there when time ran out.
        Ok(Some(_)) if Instant::now() >= end => Err(Unconfirmed::TimedOut),
        Ok(Some(reply)) => Ok(reply),
        Ok(None) => Err(Unconfirmed::NoReply),
        Err(e) if timed_out(e) => Err(Unconfirmed::TimedOut),
        Err(e) => Err(Unconfirmed::ReadFailed(e)),
    }
}

/// A new connection and the frame to send on it. Nothing has been written.
struct Unsent {
    conn: Conn,
    frame: Frame,
    end: Instant,
}

impl Unsent {
    async fn new(
        frame: Result<Frame, ProtoError>,
        connect: impl Future<Output = Result<Conn, ConnectError>>,
        end: Instant,
    ) -> Result<Self, NotSentReason> {
        let frame = frame?;
        let late = |_| NotSentReason::DeadlinePassed;
        check_not_late(end)?;
        let conn = timeout_at(end, connect).await.map_err(late)??;
        // `timeout_at` polls first, so the connection may be too late.
        check_not_late(end)?;
        Ok(Unsent { conn, frame, end })
    }

    /// Sends the request and reads its reply. The connection carries nothing else.
    async fn exchange(mut self) -> (Conn, Result<Frame, Unconfirmed>) {
        let reply = exchange(&mut self.conn, &self.frame, self.end).await;
        (self.conn, reply)
    }
}

fn check_not_late(end: Instant) -> Result<(), NotSentReason> {
    if Instant::now() >= end {
        return Err(NotSentReason::DeadlinePassed);
    }
    Ok(())
}

/// Locks the bridge: connects, checks the pipe's owner, sends one LockNow and reads its reply,
/// on a connection used for nothing else. `total` (at most [`MAX_TOTAL`]) covers all of that
/// and starts now. It is one end time, so a slow connect leaves less time for the reply. Use
/// [`LOCK_NOW_TOTAL`] unless there's a reason not to.
///
/// * The request ID is new and random for every call. If Windows gives no random bytes, nothing
///   is sent. The caller can't choose the ID or the frame, or provide a connection or reply.
/// * [`NothingThisTime::NotSent`] only means that **no byte was written by this call**. From the
///   start of the first write on, every failure is [`LockNowResult::Unconfirmed`] (or
///   [`NothingThisTime::Refused`]). None of them means "not locked".
/// * It doesn't look at earlier calls or wait for them. So a new emergency lock is never held
///   up or refused because of one. (Windows limits how many stuck connection attempts there can
///   be: see [`ConnectError::TooManyAttempts`].)
/// * Opening the pipe and checking its owner are Windows calls that can block. They run on a
///   thread of their own, so the time limit works even then. If they finish later, that thread
///   closes the connection unused.
/// * **If the returned future is dropped** (a cancelled task, `select!`, the caller's own
///   timeout), there is no result. Treat that as [`LockNowResult::Unconfirmed`]: the request
///   may have been written. The connection is closed.
///
/// Make a new [`AdminTarget`] for every call. Call this inside a Tokio runtime that has I/O and
/// time enabled; Tokio panics otherwise, before anything is written.
///
/// The whole call:
/// ```no_run
/// use std::time::Duration;
/// use bridge_admin::proto::RequestId;
/// use bridge_admin::transport::{AdminTarget, LOCK_NOW_TOTAL, LockNowResult, lock_now};
/// async fn lock(target: &AdminTarget, id: RequestId) -> LockNowResult {
///     let _ = id; // a name that the failing examples below also use
///     lock_now(target, LOCK_NOW_TOTAL).await
/// }
/// fn same_type(total: Duration) -> Duration { total }
/// ```
/// The caller can't choose the request ID:
/// ```compile_fail,E0061
/// use bridge_admin::proto::RequestId;
/// use bridge_admin::transport::{AdminTarget, LOCK_NOW_TOTAL, LockNowResult, lock_now};
/// async fn lock(target: &AdminTarget, id: RequestId) -> LockNowResult {
///     lock_now(target, LOCK_NOW_TOTAL, id).await
/// }
/// ```
pub fn lock_now(
    target: &AdminTarget,
    total: Duration,
) -> impl Future<Output = LockNowResult> + Send {
    let end = end_of(total);
    let connect = connect(target, Lane::LockNow, end);
    run_lock_now(os_random, proto::encode_first_frame, connect, end)
}

async fn run_lock_now(
    random: Random,
    encode: fn(&FirstFrame) -> Result<Frame, ProtoError>,
    connect: impl Future<Output = Result<Conn, ConnectError>>,
    end: Instant,
) -> LockNowResult {
    let prepared = async {
        let request_id = new_request_id(random)?;
        let frame = encode(&FirstFrame::LockNow(LockNow {
            magic: Magic,
            request_id,
        }));
        let unsent = Unsent::new(frame, connect, end).await?;
        Ok::<_, NotSentReason>((request_id, unsent))
    };
    let (id, unsent) = match prepared.await {
        Ok(prepared) => prepared,
        Err(reason) => {
            return LockNowResult::NothingThisTime(NothingThisTime::NotSent(reason));
        }
    };
    let (_conn, reply) = unsent.exchange().await;
    match reply {
        Ok(reply) => judge_lock_reply(id, &reply),
        Err(e) => LockNowResult::Unconfirmed(e),
    }
}

/// What the reply to a LockNow says. It has no instance ID to compare: the request names none.
fn judge_lock_reply(id: RequestId, reply: &Frame) -> LockNowResult {
    let unconfirmed = match proto::decode_first_reply(reply.as_bytes()) {
        Ok(FirstReply::LockApplied(applied)) if applied.request_id == id => {
            return LockNowResult::Confirmed(applied);
        }
        Ok(FirstReply::LockApplied(_)) => Unconfirmed::OtherRequest,
        Ok(FirstReply::Refused(refused)) => match refused.code {
            code @ (RefusedCode::InvalidFrame | RefusedCode::Busy) => {
                return LockNowResult::NothingThisTime(NothingThisTime::Refused(code));
            }
            // A LockNow names no instance, so `instanceChanged` can't be about it.
            code @ (RefusedCode::InstanceChanged
            | RefusedCode::Internal
            | RefusedCode::Unrecognized) => Unconfirmed::UnclearRefusal(code),
        },
        Ok(FirstReply::HelloOk(_) | FirstReply::HelloMismatch(_) | FirstReply::StopAccepted(_)) => {
            Unconfirmed::OtherReply
        }
        Err(e) => Unconfirmed::Unreadable(e),
    };
    LockNowResult::Unconfirmed(unconfirmed)
}

/// Asks the daemon run `instance` to stop gracefully. Like [`lock_now`] in every other way: one
/// request on its own connection, one end time for everything, a new random ID, "not sent" only
/// if this call wrote nothing, and no tracking of earlier calls. It works even if the protocol
/// versions differ. Stopping the same run twice is harmless.
///
/// This can't force the daemon to stop. A dropped future is [`StopResult::Unconfirmed`].
pub fn stop_gracefully(
    target: &AdminTarget,
    instance: InstanceId,
    total: Duration,
) -> impl Future<Output = StopResult> + Send {
    let end = end_of(total);
    let connect = connect(target, Lane::Stop, end);
    run_stop(os_random, instance, connect, end)
}

async fn run_stop(
    random: Random,
    instance: InstanceId,
    connect: impl Future<Output = Result<Conn, ConnectError>>,
    end: Instant,
) -> StopResult {
    let prepared = async {
        let request_id = new_request_id(random)?;
        let frame = proto::encode_first_frame(&FirstFrame::StopGracefully(StopGracefully {
            magic: Magic,
            request_id,
            instance_id: instance,
        }));
        let unsent = Unsent::new(frame, connect, end).await?;
        Ok::<_, NotSentReason>((request_id, unsent))
    };
    let (id, unsent) = match prepared.await {
        Ok(prepared) => prepared,
        Err(reason) => return StopResult::NothingThisTime(NothingThisTime::NotSent(reason)),
    };
    let (_conn, reply) = unsent.exchange().await;
    match reply {
        Ok(reply) => judge_stop_reply(id, instance, &reply),
        Err(e) => StopResult::Unconfirmed(e),
    }
}

/// What the reply to a `stopGracefully` says.
fn judge_stop_reply(id: RequestId, instance: InstanceId, reply: &Frame) -> StopResult {
    let unconfirmed = match proto::decode_first_reply(reply.as_bytes()) {
        Ok(FirstReply::StopAccepted(accepted)) => {
            if accepted.request_id != id {
                Unconfirmed::OtherRequest
            } else if accepted.instance_id != instance {
                Unconfirmed::OtherInstance
            } else {
                return StopResult::Accepted(accepted);
            }
        }
        Ok(FirstReply::Refused(refused)) => match refused.code {
            code @ (RefusedCode::InvalidFrame
            | RefusedCode::Busy
            | RefusedCode::InstanceChanged) => {
                return StopResult::NothingThisTime(NothingThisTime::Refused(code));
            }
            code @ (RefusedCode::Internal | RefusedCode::Unrecognized) => {
                Unconfirmed::UnclearRefusal(code)
            }
        },
        Ok(FirstReply::HelloOk(_) | FirstReply::HelloMismatch(_) | FirstReply::LockApplied(_)) => {
            Unconfirmed::OtherReply
        }
        Err(e) => Unconfirmed::Unreadable(e),
    };
    StopResult::Unconfirmed(unconfirmed)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// Why no [`Session`] could be opened. Hello changes nothing in the daemon, so none of these
/// is about a command. The connection is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    NotSent(NotSentReason),
    /// Different protocol versions. Only [`lock_now`] and [`stop_gracefully`] may be used.
    Mismatch(HelloMismatch),
    Refused(RefusedCode),
    /// There was no usable reply to the Hello.
    NoReply(Unconfirmed),
}

/// Why a **read** has no reply. Changes have no such type: see [`ChangeResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// Nothing was written. The session can still be used, unless it was closed earlier.
    NotSent(NotSentReason),
    /// There is no reply that certainly belongs to it. **The session is closed.** Connect again
    /// and read again.
    Unconfirmed(Unconfirmed),
}

/// The reply to a **read**. It certainly belongs to its request: same ID, the session's
/// instance, and a newer `seq`. **What it says can only be read together with that request**,
/// with [`into_result`](Self::into_result). The fields below are only copies, for ordering and
/// diagnostics: changing them changes nothing.
///
/// ```
/// use bridge_admin::proto::{CommandResult, ReadResult};
/// use bridge_admin::transport::Reply;
/// fn read(reply: Reply) -> ReadResult { reply.into_result() }
/// # let _: Option<CommandResult> = None;
/// ```
/// Its result can't be read without the request:
/// ```compile_fail,E0616
/// use bridge_admin::proto::{CommandResult, ReadResult};
/// use bridge_admin::transport::Reply;
/// fn read(reply: Reply) -> CommandResult { reply.response.result }
/// # let _: Option<ReadResult> = None;
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "see `into_result`"]
pub struct Reply {
    pub id: RequestId,
    pub instance_id: InstanceId,
    /// Always higher than in the reply before it. Use it to ignore older state.
    pub seq: SafeU64,
    sent: SentRequest,
    response: Response,
    read_at: std::time::Instant,
}

impl Reply {
    /// What the request and this reply say together. There is no "not run" in here.
    pub fn into_result(self) -> ReadResult {
        self.into_attempt().into()
    }

    fn into_attempt(self) -> Attempt {
        proto::judge_reply(self.sent, self.response)
    }

    /// The warning that the owner must see before a forced shutdown, for the state in this
    /// reply to `snapshot`. (For `shutdown`, see [`ChangeAnswer`].) Only use a reply that the
    /// owner asked for or sees. **Never call this, and then confirm, because of a refusal or
    /// an error.** Whether it still applies is only ever checked against the shared
    /// [`StateLog`] ([`ShownWarning::check`](proto::ShownWarning::check)), never against one
    /// reply.
    pub fn force_warning(&self) -> Result<ForceWarning, NoWarning> {
        ForceWarning::new(&self.sent, &self.response, self.read_at)
    }

    /// The warning that the owner must see before abandoning a stuck shutdown (code 5), for
    /// the state in this reply to `snapshot`, or for its `internal` (the daemon can't read its
    /// own state). The same rules as for [`force_warning`](Self::force_warning).
    pub fn abandon_warning(&self) -> Result<AbandonWarning, NoAbandon> {
        AbandonWarning::new(&self.sent, &self.response, self.read_at)
    }
}

/// What **only the last transmission** of a change did. It is for diagnostics and for the
/// wording of a hint, next to the result for the whole action. **It never means that the action
/// didn't run.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastAttempt {
    /// No byte of it was written.
    NotSent(NotSentReason),
    /// It was refused before it started anything.
    Refused(Refusal),
    /// There is no reply that certainly belongs to it. It may have run. **The session is
    /// closed.**
    NoReply(Unconfirmed),
    /// The reply doesn't say what happened. It may have run.
    Unclear(AttemptProblem),
}

/// What a client may say about a change, **with every transmission of its [`Action`]**. Never
/// send it again automatically.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "only `NotSent` and `NotRun` mean that the action didn't run"]
pub enum ChangeResult {
    /// This wasn't sent, and **every** earlier transmission, if there was one, started nothing.
    NotSent(NotSent),
    /// This was refused, and **every** transmission started nothing.
    NotRun(proto::NotRun),
    /// The answer to this transmission. Say what it says and nothing more: `accepted` isn't
    /// done. Look at [`ChangeAnswer::earlier_unknown`] too.
    Answered(ChangeAnswer),
    /// **An earlier transmission has an answer**, such as `accepted`, and none is unknown. This
    /// one did nothing, but the action isn't "not run": see that answer and
    /// [`Action::operations`].
    AnsweredEarlier(LastAttempt),
    /// At least one transmission may have run and nobody knows, or the call was wrong
    /// ([`NotSentReason::WrongCall`] and [`NotSentReason::OtherAction`], which decide nothing
    /// about any action). Say "result not confirmed", never "failed" or "not run". Check the
    /// state, and ask about each of [`Action::operations`].
    Unconfirmed(LastAttempt),
}

/// The answer to one transmission of a change.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "see `into_answer`"]
pub struct ChangeAnswer {
    /// Its verdict is "answered".
    reply: Box<Reply>,
    earlier_unknown: bool,
}

impl ChangeAnswer {
    /// Whether the result of an **earlier** transmission isn't known. Both may have run then.
    /// Show this answer, and also that the earlier result isn't confirmed.
    pub fn earlier_unknown(&self) -> bool {
        self.earlier_unknown
    }

    pub fn instance_id(&self) -> InstanceId {
        self.reply.instance_id
    }

    /// Use it to ignore older state.
    pub fn seq(&self) -> SafeU64 {
        self.reply.seq
    }

    /// It is always a success that fits the command and its arguments. `None` can't happen.
    pub fn into_answer(self) -> Option<OkResult> {
        match self.reply.into_attempt() {
            Attempt::Answered(ok) => Some(ok),
            Attempt::NotRun(_) | Attempt::OperationLost | Attempt::Unconfirmed(_) => None,
        }
    }

    /// Like [`Reply::force_warning`], for `shutdown`.
    pub fn force_warning(&self) -> Result<ForceWarning, NoWarning> {
        self.reply.force_warning()
    }

    /// Like [`Reply::abandon_warning`], for the state in the answer to `shutdown`.
    pub fn abandon_warning(&self) -> Result<AbandonWarning, NoAbandon> {
        self.reply.abandon_warning()
    }
}

/// What a client may say about an abandoned shutdown, **with all earlier transmissions of the
/// same [`Action`]**, like [`ForceResult`]. Nothing here means that the daemon has exited.
/// **Never try again by itself.**
#[derive(Debug, PartialEq, Eq)]
#[must_use = "only the two committed results mean that the shutdown was abandoned"]
pub enum AbandonResult {
    /// Nothing of this was written, and every earlier one, if there was one, ended nothing.
    NotSent(NotSent),
    /// The daemon refused it and ended nothing, and neither did any earlier one. To try again,
    /// show the owner the new state and ask again.
    Refused(proto::NotRun),
    /// This one or an earlier one may have been committed, or not.
    Unconfirmed(LastAttempt),
    /// Exactly what the owner confirmed is committed: the daemon is about to exit with code 5.
    /// Say so, and that whether everything was saved isn't known. Not that it has exited.
    Committed(ShutdownAbandoned),
    /// **An earlier transmission committed it.** Nothing later takes that back.
    CommittedEarlier {
        abandoned: ShutdownAbandoned,
        last: LastAttempt,
    },
}

/// What a client may say about a forced shutdown, **with all earlier transmissions of the same
/// [`Action`]**, whatever their revisions. Nothing here means that the daemon has exited, that
/// anything was saved, or that there's an audit entry. The confirmation is used up in every
/// case. **Never try again by itself.**
#[derive(Debug, PartialEq, Eq)]
#[must_use = "only the two committed results mean that the shutdown was forced"]
pub enum ForceResult {
    /// Nothing of this was written, and every earlier one, if there was one, forced nothing.
    NotSent(NotSent),
    /// The daemon refused it and forced nothing, and neither did any earlier one. To try again,
    /// show the owner the new state and ask again.
    Refused(proto::NotRun),
    /// This one or an earlier one may have been forced, or not. Check whether the daemon still
    /// answers. A refusal in here is only about the last one. `shutdownFinished`, and a
    /// success whose values aren't exactly what the owner confirmed, are in here too. So are
    /// wrong calls, like in [`ChangeResult::Unconfirmed`].
    Unconfirmed(LastAttempt),
    /// Exactly what the owner confirmed is committed: the daemon is about to exit with code 3.
    /// Say so, but not that it has exited. The CLI must not return 0.
    Committed(ShutdownForced),
    /// **An earlier transmission committed a forced shutdown.** Nothing that happened later
    /// takes that back, whatever the last one did and whichever revision it was for. Say it
    /// like for [`Committed`](Self::Committed).
    CommittedEarlier {
        forced: ShutdownForced,
        last: LastAttempt,
    },
}

/// A control connection, after Hello. One request at a time: each one borrows the session until
/// its reply has arrived.
///
/// Each request has one end time for its write and its reply. If it fails, times out, panics
/// or is cancelled while a reply may be on its way, **the session closes**, so a late reply
/// can't be taken for the next request's. A reply with an unexpected ID, instance or `seq`
/// also closes it. A request that is dropped *before* it is sent has no effect at all, and the
/// session stays open.
///
/// ```no_run
/// use bridge_admin::proto::{ClientKind, Command, Empty, ReadResult, StateLog, Version};
/// use bridge_admin::transport::{AdminTarget, Session};
/// use std::time::Duration;
/// async fn snapshot(target: &AdminTarget, states: &StateLog, gui: ClientKind, version: Version) {
///     let total = Duration::from_secs(2);
///     let Ok(mut session) = Session::open(target, states, gui, version, total).await else {
///         return;
///     };
///     if let Ok(request) = session.request(Command::Snapshot(Empty {})) {
///         if let Ok(reply) = request.send(total).await {
///             match reply.into_result() {
///                 ReadResult::Answered(answer) => drop(answer),
///                 ReadResult::NoAnswer(problem) => drop(problem),
///             }
///         }
///     }
///     if let Ok(request) = session.request(Command::Snapshot(Empty {})) {
///         let _ = request.send(total).await;
///     }
/// }
/// ```
/// Two requests at once (the same names as above) don't compile:
/// ```compile_fail,E0499
/// use bridge_admin::proto::{Command, Empty};
/// use bridge_admin::transport::Session;
/// fn both(session: &mut Session) {
///     let first = session.request(Command::Snapshot(Empty {}));
///     let second = session.request(Command::Snapshot(Empty {}));
///     drop((first, second));
/// }
/// ```
/// Its control: the same two requests, one after the other:
/// ```
/// use bridge_admin::proto::{Command, Empty};
/// use bridge_admin::transport::Session;
/// fn both(session: &mut Session) {
///     let first = session.request(Command::Snapshot(Empty {}));
///     drop(first);
///     let second = session.request(Command::Snapshot(Empty {}));
///     drop(second);
/// }
/// ```
/// A first frame such as LockNow can't be sent in a session:
/// ```compile_fail,E0308
/// use bridge_admin::proto::{FirstFrame, LockNow, Magic, RequestId};
/// use bridge_admin::transport::Session;
/// fn first_frame(session: &mut Session, request_id: RequestId) {
///     let frame = FirstFrame::LockNow(LockNow { magic: Magic, request_id });
///     let _ = session.request(frame);
/// }
/// ```
/// Its control: the frame can be made, for decoding tests. It just can't be sent.
/// ```
/// use bridge_admin::proto::{Command, Empty, FirstFrame, LockNow, Magic, RequestId};
/// use bridge_admin::transport::Session;
/// fn first_frame(session: &mut Session, request_id: RequestId) {
///     let frame = FirstFrame::LockNow(LockNow { magic: Magic, request_id });
///     drop(frame);
///     let _ = session.request(Command::Snapshot(Empty {}));
/// }
/// ```
pub struct Session {
    conn: Conn,
    hello: HelloOk,
    /// Of the last reply, at first the Hello's.
    last_seq: SafeU64,
    /// The client's log, from `open`. A confirmation that a state in it replaces isn't sent.
    states: StateLog,
    random: Random,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("instance_id", &self.hello.instance_id)
            .field("open", &self.conn.is_open())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Connects, checks the pipe's owner and says Hello. `total` (at most [`MAX_TOTAL`])
    /// covers all of it and starts now. Call this inside a Tokio runtime, like [`lock_now`].
    ///
    /// `states` is the [`StateLog`] that **every** session of this client shares: make one for
    /// the whole client. The session records each state that it receives there, so a newer
    /// state that only this session received still replaces a warning that another session
    /// showed (appendices A25 and A27). A session can't be opened without it:
    /// ```compile_fail,E0061
    /// use bridge_admin::proto::{ClientKind, StateLog, Version};
    /// use bridge_admin::transport::{AdminTarget, Session};
    /// use std::time::Duration;
    /// async fn open(target: &AdminTarget, states: &StateLog, gui: ClientKind, v: Version) {
    ///     let _ = states;
    ///     let _ = Session::open(target, gui, v, Duration::from_secs(2)).await;
    /// }
    /// ```
    /// Its control:
    /// ```
    /// use bridge_admin::proto::{ClientKind, StateLog, Version};
    /// use bridge_admin::transport::{AdminTarget, Session};
    /// use std::time::Duration;
    /// async fn open(target: &AdminTarget, states: &StateLog, gui: ClientKind, v: Version) {
    ///     let _ = Session::open(target, states, gui, v, Duration::from_secs(2)).await;
    /// }
    /// ```
    pub fn open(
        target: &AdminTarget,
        states: &StateLog,
        client: ClientKind,
        client_version: Version,
        total: Duration,
    ) -> impl Future<Output = Result<Session, OpenError>> + Send {
        let end = end_of(total);
        let connect = connect(target, Lane::Session, end);
        let states = states.clone();
        Self::run_open(os_random, states, client, client_version, connect, end)
    }

    async fn run_open(
        random: Random,
        states: StateLog,
        client: ClientKind,
        client_version: Version,
        connect: impl Future<Output = Result<Conn, ConnectError>>,
        end: Instant,
    ) -> Result<Session, OpenError> {
        let ours = ProtocolVersion::V1;
        let frame = proto::encode_first_frame(&FirstFrame::Hello(Hello {
            magic: Magic,
            protocol: ours,
            client,
            client_version,
        }));
        let unsent = Unsent::new(frame, connect, end)
            .await
            .map_err(OpenError::NotSent)?;
        let (conn, reply) = unsent.exchange().await;
        let reply = reply.map_err(OpenError::NoReply)?;
        match proto::decode_first_reply(reply.as_bytes()) {
            Ok(FirstReply::HelloOk(hello)) if hello.protocol == ours => Ok(Session {
                conn,
                last_seq: hello.seq,
                states,
                hello,
                random,
            }),
            Ok(FirstReply::HelloMismatch(mismatch)) => Err(OpenError::Mismatch(mismatch)),
            Ok(FirstReply::Refused(refused)) => Err(OpenError::Refused(refused.code)),
            Ok(
                FirstReply::HelloOk(_) | FirstReply::LockApplied(_) | FirstReply::StopAccepted(_),
            ) => Err(OpenError::NoReply(Unconfirmed::OtherReply)),
            Err(e) => Err(OpenError::NoReply(Unconfirmed::Unreadable(e))),
        }
    }

    /// The daemon's reply to the Hello.
    pub fn hello(&self) -> &HelloOk {
        &self.hello
    }

    /// Whether another request can be sent. (The daemon may have closed its side.)
    pub fn is_open(&self) -> bool {
        self.conn.is_open()
    }

    /// Builds a **read** with a new random ID and this session's instance ID. **Nothing is sent
    /// yet**, and the session stays usable if this fails or if the request is dropped.
    ///
    /// Every command that can change anything is refused, also if it was decoded from text,
    /// and so is `operationGet`: see [`NotSentReason::WrongCall`]. That says nothing about any
    /// action.
    pub fn request(&mut self, cmd: Command) -> Result<PreparedRequest<'_>, NotSentReason> {
        match proto::effect(&cmd) {
            Effect::Read if !matches!(cmd, Command::OperationGet(_)) => {}
            Effect::Read | Effect::Change => return Err(NotSentReason::WrongCall),
        }
        let (request, sent) = self.build(cmd)?;
        self.prepare(request, sent)
    }

    /// Builds one transmission of `action`, for a command that can change something. **Nothing
    /// is sent yet.** Until it has been sent or dropped, `action` can't be used for anything
    /// else. Use the same [`Action`] for every attempt at the same action, also in other
    /// sessions and with other daemon runs.
    ///
    /// If it can't be built, the error is already the result **for the whole action**: after an
    /// unknown attempt, not even a closed session gives "not sent". `shutdownForce` needs
    /// [`force_shutdown`](Self::force_shutdown), and reads need [`request`](Self::request).
    ///
    /// ```no_run
    /// use bridge_admin::proto::{Action, Command};
    /// use bridge_admin::transport::{ChangeResult, Session};
    /// use std::time::Duration;
    /// async fn send(session: &mut Session, cmd: Command, action: &mut Action) -> ChangeResult {
    ///     match session.change(cmd, action) {
    ///         Ok(prepared) => prepared.send(Duration::from_secs(5)).await,
    ///         Err(result) => result,
    ///     }
    /// }
    /// ```
    /// It can't be sent without an action:
    /// ```compile_fail,E0061
    /// use bridge_admin::proto::{Action, Command};
    /// use bridge_admin::transport::{ChangeResult, Session};
    /// fn send(session: &mut Session, cmd: Command, _: &mut Action) {
    ///     let _ = session.change(cmd);
    /// }
    /// # let _: Option<ChangeResult> = None;
    /// ```
    /// Nor can one action have two transmissions at once, even in two sessions:
    /// ```compile_fail,E0499
    /// use bridge_admin::proto::{Action, Command};
    /// use bridge_admin::transport::{ChangeResult, Session};
    /// fn both(a: &mut Session, b: &mut Session, cmd: Command, action: &mut Action) {
    ///     let first = a.change(cmd.clone(), action);
    ///     let second = b.change(cmd, action);
    ///     drop((first, second));
    /// }
    /// # let _: Option<ChangeResult> = None;
    /// ```
    /// Its control: one after the other:
    /// ```
    /// use bridge_admin::proto::{Action, Command};
    /// use bridge_admin::transport::{ChangeResult, Session};
    /// fn both(a: &mut Session, b: &mut Session, cmd: Command, action: &mut Action) {
    ///     drop(a.change(cmd.clone(), action));
    ///     drop(b.change(cmd, action));
    /// }
    /// # let _: Option<ChangeResult> = None;
    /// ```
    /// And its result has nothing about this transmission alone that is "not run":
    /// ```
    /// use bridge_admin::proto::{NotRun, Refusal};
    /// use bridge_admin::transport::LastAttempt;
    /// fn refusal(last: LastAttempt) -> Option<Refusal> {
    ///     match last { LastAttempt::Refused(refusal) => Some(refusal), _ => None }
    /// }
    /// # let _: Option<NotRun> = None;
    /// ```
    /// ```compile_fail,E0308
    /// use bridge_admin::proto::{NotRun, Refusal};
    /// use bridge_admin::transport::LastAttempt;
    /// fn not_run(last: LastAttempt) -> Option<NotRun> {
    ///     match last { LastAttempt::Refused(refusal) => Some(refusal), _ => None }
    /// }
    /// # let _: Option<Refusal> = None;
    /// ```
    pub fn change<'s, 'a>(
        &'s mut self,
        cmd: Command,
        action: &'a mut Action,
    ) -> Result<PreparedChange<'s, 'a>, ChangeResult> {
        // First, or another problem could be reported with the state of the wrong action.
        let force = matches!(cmd, Command::ShutdownForce(_) | Command::ShutdownAbandon(_));
        let prepared = if proto::effect(&cmd) == Effect::Read || force {
            Err(NotSentReason::WrongCall)
        } else if !action.is_for(&cmd) {
            Err(NotSentReason::OtherAction)
        } else {
            self.build(cmd)
                .and_then(|(request, sent)| self.prepare(request, sent))
        };
        match prepared {
            Ok(request) => Ok(PreparedChange { request, action }),
            Err(reason) => Err(change_result(Sent::No(reason), action.state())),
        }
    }

    fn build(&self, cmd: Command) -> Result<(Request, SentRequest), NotSentReason> {
        let request = Request {
            id: self.new_id()?,
            instance_id: self.hello.instance_id,
            cmd,
        };
        let sent = SentRequest::of(&request);
        Ok((request, sent))
    }

    fn new_id(&self) -> Result<RequestId, NotSentReason> {
        if !self.conn.is_open() {
            return Err(NotSentReason::SessionClosed);
        }
        new_request_id(self.random)
    }

    fn prepare(
        &mut self,
        request: Request,
        sent: SentRequest,
    ) -> Result<PreparedRequest<'_>, NotSentReason> {
        let frame = proto::encode_request(&request)?;
        Ok(PreparedRequest {
            session: self,
            sent,
            frame,
        })
    }

    /// Asks what became of an operation. It is the only way to send `operationGet`. If the
    /// operation belongs to another daemon run, this sends nothing and returns
    /// [`OperationStatus::Lost`]. An outcome that the operation's command can't have is
    /// [`OperationStatus::NoAnswer`]. **Nothing here ever means "didn't run"**, and an error
    /// is only about this question, not about the operation.
    pub fn operation<'a>(
        &'a mut self,
        operation: &OperationHandle,
        total: Duration,
    ) -> impl Future<Output = Result<OperationStatus, RequestError>> + Send + use<'a> {
        let end = end_of(total);
        let operation = *operation;
        async move {
            if operation.instance_id() != self.hello.instance_id {
                return Ok(OperationStatus::Lost);
            }
            let id = self.new_id().map_err(RequestError::NotSent)?;
            let (request, sent) = operation.request(id);
            let prepared = self.prepare(request, sent).map_err(RequestError::NotSent)?;
            match prepared.send_by(end, None).await {
                Sent::Reply(reply) => Ok(reply.into_attempt().into()),
                Sent::NoReply(Unconfirmed::OperationLost) => Ok(OperationStatus::Lost),
                Sent::NoReply(why) => Err(RequestError::Unconfirmed(why)),
                Sent::No(reason) => Err(RequestError::NotSent(reason)),
            }
        }
    }

    /// Sends `shutdownForce` for exactly what the owner confirmed, **at most once**. This takes
    /// the confirmation when it is **called**. So the confirmation is gone even if nothing is
    /// sent, or if the future is dropped, also before its first poll. It's the only way to send
    /// this command. It sends nothing if the session is with another daemon run, or if a state
    /// in `states` has replaced the warning ([`NotSentReason::WarningChanged`]). It checks that
    /// when it is first polled, right before it writes. The daemon also checks, and only the
    /// daemon can do that in one step with the commit.
    ///
    /// `states` is the [`StateLog`] that every session of this client shares. If it isn't the
    /// one that this session was opened with, nothing is sent ([`NotSentReason::OtherStateLog`]).
    ///
    /// `action` must be made with [`Action::force_shutdown`]. Use the same one for every
    /// attempt, until the owner has seen that the result is unconfirmed, and starts again.
    ///
    /// If the returned future is dropped after its first poll, ask `action`.
    ///
    /// ```no_run
    /// use bridge_admin::proto::{Action, ForceConfirmation, StateLog};
    /// use bridge_admin::transport::{ForceResult, Session};
    /// use std::time::Duration;
    /// async fn force(
    ///     session: &mut Session,
    ///     confirmed: ForceConfirmation,
    ///     states: &StateLog,
    ///     action: &mut Action,
    /// ) {
    ///     let total = Duration::from_secs(5);
    ///     let _: ForceResult = session.force_shutdown(confirmed, states, action, total).await;
    /// }
    /// ```
    /// It can't be sent without the shared log:
    /// ```compile_fail,E0061
    /// use bridge_admin::proto::{Action, ForceConfirmation, StateLog};
    /// use bridge_admin::transport::{ForceResult, Session};
    /// use std::time::Duration;
    /// async fn force(
    ///     session: &mut Session,
    ///     confirmed: ForceConfirmation,
    ///     states: &StateLog,
    ///     action: &mut Action,
    /// ) {
    ///     let total = Duration::from_secs(5);
    ///     let _ = states;
    ///     let _: ForceResult = session.force_shutdown(confirmed, action, total).await;
    /// }
    /// ```
    /// A confirmation can't be used twice, also if the first future was dropped:
    /// ```compile_fail,E0382
    /// use bridge_admin::proto::{Action, ForceConfirmation, StateLog};
    /// use bridge_admin::transport::{ForceResult, Session};
    /// use std::time::Duration;
    /// async fn force(
    ///     session: &mut Session,
    ///     confirmed: ForceConfirmation,
    ///     states: &StateLog,
    ///     action: &mut Action,
    /// ) {
    ///     let total = Duration::from_secs(5);
    ///     drop(session.force_shutdown(confirmed, states, action, total));
    ///     let _: ForceResult = session.force_shutdown(confirmed, states, action, total).await;
    /// }
    /// ```
    pub fn force_shutdown<'a>(
        &'a mut self,
        confirmation: ForceConfirmation,
        states: &StateLog,
        action: &'a mut Action,
        total: Duration,
    ) -> impl Future<Output = ForceResult> + Send + use<'a> {
        let end = end_of(total);
        let other_log = !self.states.is_same(states);
        async move {
            // First, like in `change`.
            if !action.is_force_shutdown() {
                return force_result(Sent::No(NotSentReason::OtherAction), action);
            }
            if other_log {
                return force_result(Sent::No(NotSentReason::OtherStateLog), action);
            }
            let sent = match self.prepare_force(confirmation) {
                Ok(prepared) => prepared.send_by(end, Some(&mut *action)).await,
                Err(reason) => Sent::No(reason),
            };
            force_result(sent, action)
        }
    }

    /// Uses up the confirmation, whatever it returns.
    fn prepare_force(
        &mut self,
        confirmation: ForceConfirmation,
    ) -> Result<PreparedRequest<'_>, NotSentReason> {
        let other_run = confirmation.instance_id() != self.hello.instance_id;
        if other_run || confirmation.is_replaced(&self.states) {
            return Err(NotSentReason::WarningChanged);
        }
        let (request, sent) = confirmation.into_request(self.new_id()?);
        self.prepare(request, sent)
    }

    /// Sends `shutdownAbandon` for exactly what the owner confirmed, **at most once**, like
    /// [`force_shutdown`](Self::force_shutdown): the confirmation is used up when this is
    /// called, nothing is sent with another [`StateLog`] than the session's, or for a warning
    /// that a state in it has replaced, and `action` must be made with
    /// [`Action::abandon_shutdown`]. The daemon decides in one step with the commit.
    ///
    /// ```no_run
    /// use bridge_admin::proto::{AbandonConfirmation, Action, StateLog};
    /// use bridge_admin::transport::{AbandonResult, Session};
    /// use std::time::Duration;
    /// async fn abandon(
    ///     session: &mut Session,
    ///     confirmed: AbandonConfirmation,
    ///     states: &StateLog,
    ///     action: &mut Action,
    /// ) {
    ///     let total = Duration::from_secs(5);
    ///     let _: AbandonResult =
    ///         session.abandon_shutdown(confirmed, states, action, total).await;
    /// }
    /// ```
    pub fn abandon_shutdown<'a>(
        &'a mut self,
        confirmation: AbandonConfirmation,
        states: &StateLog,
        action: &'a mut Action,
        total: Duration,
    ) -> impl Future<Output = AbandonResult> + Send + use<'a> {
        let end = end_of(total);
        let other_log = !self.states.is_same(states);
        async move {
            if !action.is_abandon_shutdown() {
                return abandon_result(Sent::No(NotSentReason::OtherAction), action);
            }
            if other_log {
                return abandon_result(Sent::No(NotSentReason::OtherStateLog), action);
            }
            let sent = match self.prepare_abandon(confirmation) {
                Ok(prepared) => prepared.send_by(end, Some(&mut *action)).await,
                Err(reason) => Sent::No(reason),
            };
            abandon_result(sent, action)
        }
    }

    /// Uses up the confirmation, whatever it returns.
    fn prepare_abandon(
        &mut self,
        confirmation: AbandonConfirmation,
    ) -> Result<PreparedRequest<'_>, NotSentReason> {
        let other_run = confirmation.instance_id() != self.hello.instance_id;
        if other_run || confirmation.is_replaced(&self.states) {
            return Err(NotSentReason::WarningChanged);
        }
        let (request, sent) = confirmation.into_request(self.new_id()?);
        self.prepare(request, sent)
    }
}

/// What one transmission did. Never public: it isn't about a whole action.
#[allow(clippy::large_enum_variant)] // one value per request
enum Sent {
    /// No byte was written.
    No(NotSentReason),
    NoReply(Unconfirmed),
    Reply(Reply),
}

/// Whether the call itself was wrong. Then the action says nothing about the command.
fn is_wrong_call(reason: NotSentReason) -> bool {
    matches!(
        reason,
        NotSentReason::WrongCall | NotSentReason::OtherAction | NotSentReason::OtherStateLog
    )
}

/// The result of the whole action. `state` is the action's, **after** this transmission. Only
/// here does a "not sent" or "not run" of a change come out, and only if it's true for all of
/// its transmissions.
fn change_result(sent: Sent, state: ActionState) -> ChangeResult {
    let last = match sent {
        Sent::No(reason) if is_wrong_call(reason) => {
            return ChangeResult::Unconfirmed(LastAttempt::NotSent(reason));
        }
        Sent::No(reason) => match state {
            ActionState::NotSent | ActionState::NotRun => {
                return ChangeResult::NotSent(NotSent(reason));
            }
            ActionState::Answered | ActionState::Unconfirmed => LastAttempt::NotSent(reason),
        },
        Sent::NoReply(why) => return ChangeResult::Unconfirmed(LastAttempt::NoReply(why)),
        Sent::Reply(reply) if proto::is_answer(&reply.sent, &reply.response) => {
            return ChangeResult::Answered(ChangeAnswer {
                reply: Box::new(reply),
                earlier_unknown: state == ActionState::Unconfirmed,
            });
        }
        Sent::Reply(reply) => match reply.into_attempt() {
            Attempt::NotRun(not_run) => match state {
                ActionState::NotRun => return ChangeResult::NotRun(not_run),
                ActionState::NotSent | ActionState::Answered | ActionState::Unconfirmed => {
                    LastAttempt::Refused(not_run.refusal())
                }
            },
            Attempt::Unconfirmed(problem) => LastAttempt::Unclear(problem),
            Attempt::Answered(_) | Attempt::OperationLost => {
                LastAttempt::Unclear(AttemptProblem::WrongAnswer)
            }
        },
    };
    match state {
        ActionState::Answered => ChangeResult::AnsweredEarlier(last),
        ActionState::NotSent | ActionState::NotRun | ActionState::Unconfirmed => {
            ChangeResult::Unconfirmed(last)
        }
    }
}

/// Like [`change_result`], but a known commit always comes out, and nothing hides it.
fn force_result(sent: Sent, action: &Action) -> ForceResult {
    let last = match change_result(sent, action.state()) {
        ChangeResult::NotSent(not_sent) => return ForceResult::NotSent(not_sent),
        ChangeResult::NotRun(not_run) => return ForceResult::Refused(not_run),
        ChangeResult::Answered(answer) => match answer.into_answer() {
            Some(OkResult::ShutdownForced(forced)) => return ForceResult::Committed(forced),
            // Nothing else is an answer to `shutdownForce`.
            Some(_) | None => LastAttempt::Unclear(AttemptProblem::WrongAnswer),
        },
        ChangeResult::AnsweredEarlier(last) | ChangeResult::Unconfirmed(last) => last,
    };
    match action.committed() {
        Some(forced) => ForceResult::CommittedEarlier {
            forced: forced.clone(),
            last,
        },
        None => ForceResult::Unconfirmed(last),
    }
}

/// Like [`force_result`], for `shutdownAbandon`.
fn abandon_result(sent: Sent, action: &Action) -> AbandonResult {
    let last = match change_result(sent, action.state()) {
        ChangeResult::NotSent(not_sent) => return AbandonResult::NotSent(not_sent),
        ChangeResult::NotRun(not_run) => return AbandonResult::Refused(not_run),
        ChangeResult::Answered(answer) => match answer.into_answer() {
            Some(OkResult::ShutdownAbandoned(abandoned)) => {
                return AbandonResult::Committed(abandoned);
            }
            // Nothing else is an answer to `shutdownAbandon`.
            Some(_) | None => LastAttempt::Unclear(AttemptProblem::WrongAnswer),
        },
        ChangeResult::AnsweredEarlier(last) | ChangeResult::Unconfirmed(last) => last,
    };
    match action.abandoned() {
        Some(abandoned) => AbandonResult::CommittedEarlier {
            abandoned: *abandoned,
            last,
        },
        None => AbandonResult::Unconfirmed(last),
    }
}

/// A change that hasn't been sent. Dropping it sends nothing and changes nothing.
#[must_use = "nothing is sent until `send` is awaited"]
pub struct PreparedChange<'s, 'a> {
    request: PreparedRequest<'s>,
    action: &'a mut Action,
}

impl std::fmt::Debug for PreparedChange<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PreparedChange({})", self.request.id())
    }
}

impl<'s, 'a> PreparedChange<'s, 'a> {
    /// Also the ID of the operation it starts, if it starts one.
    pub fn id(&self) -> RequestId {
        self.request.id()
    }

    /// The operation that this starts if it is accepted, for [`Session::operation`]. `None` if
    /// this kind of command starts none. Once the first byte may have been written, it is also
    /// in [`Action::operations`].
    pub fn operation(&self) -> Option<OperationHandle> {
        OperationHandle::of(&self.request.sent)
    }

    /// Sends it and reads its reply, as one transmission of the action. `total` (at most
    /// [`MAX_TOTAL`]) covers both and starts now. The result is about **the whole action**.
    ///
    /// Dropping the future before its first poll sends nothing and changes nothing. From its
    /// first poll on, the write has started (unless the time was already up). So if it is
    /// dropped or panics then, the session closes and the **action** says "unconfirmed", now
    /// and after every later attempt.
    pub fn send(self, total: Duration) -> impl Future<Output = ChangeResult> + Send + use<'s, 'a> {
        let end = end_of(total);
        async move {
            let PreparedChange { request, action } = self;
            let sent = request.send_by(end, Some(&mut *action)).await;
            change_result(sent, action.state())
        }
    }
}

/// A read that hasn't been sent.
#[must_use = "nothing is sent until `send` is awaited"]
pub struct PreparedRequest<'a> {
    session: &'a mut Session,
    sent: SentRequest,
    frame: Frame,
}

impl std::fmt::Debug for PreparedRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PreparedRequest({})", self.sent.id())
    }
}

impl<'a> PreparedRequest<'a> {
    pub fn id(&self) -> RequestId {
        self.sent.id()
    }

    /// Sends the read and reads its reply. `total` (at most [`MAX_TOTAL`]) covers both and
    /// starts now. Only a read can be sent like this: a change needs [`Session::change`].
    ///
    /// Dropping the future before its first poll sends nothing and leaves the session open.
    /// From its first poll on, the write has started, so dropping it closes the session, and
    /// the result is [`RequestError::Unconfirmed`] (except if the time was already up then:
    /// nothing is written).
    pub fn send(
        self,
        total: Duration,
    ) -> impl Future<Output = Result<Reply, RequestError>> + Send + use<'a> {
        let end = end_of(total);
        async move {
            match self.send_by(end, None).await {
                Sent::Reply(reply) => Ok(reply),
                Sent::NoReply(why) => Err(RequestError::Unconfirmed(why)),
                Sent::No(reason) => Err(RequestError::NotSent(reason)),
            }
        }
    }

    /// One transmission. A change always has its action here: only `Session::change` and
    /// `Session::force_shutdown` build one, and both pass it.
    async fn send_by(self, end: Instant, action: Option<&mut Action>) -> Sent {
        if let Err(reason) = check_not_late(end) {
            return Sent::No(reason);
        }
        let PreparedRequest {
            session,
            sent,
            frame,
        } = self;
        // From here on, the action is unconfirmed until its reply has been judged. There's no
        // `.await` between here and the first write.
        let transmission = match action.map(|action| action.begin(&sent)) {
            None => None,
            Some(Ok(transmission)) => Some(transmission),
            Some(Err(_)) => return Sent::No(NotSentReason::OtherAction),
        };
        let mut waiting = AwaitingReply {
            conn: &mut session.conn,
            answered: false,
        };
        let reply = exchange(waiting.conn, &frame, end)
            .await
            .and_then(|frame| check_reply(sent, session.last_seq, &frame));
        let reply = match reply {
            Ok(reply) => reply,
            Err(why) => return Sent::NoReply(why),
        };
        waiting.answered = true;
        drop(waiting);
        session.last_seq = reply.seq;
        session
            .states
            .record(&reply.sent, &reply.response, reply.read_at);
        if let Some(transmission) = transmission {
            transmission.finish(&reply.sent, &reply.response);
        }
        Sent::Reply(reply)
    }
}

/// Closes the connection when dropped, unless the request's own reply has arrived.
struct AwaitingReply<'a> {
    conn: &'a mut Conn,
    answered: bool,
}

impl Drop for AwaitingReply<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.conn.close();
        }
    }
}

/// Whether this frame is the reply to `sent`. That names this session's instance.
fn check_reply(sent: SentRequest, last_seq: SafeU64, frame: &Frame) -> Result<Reply, Unconfirmed> {
    let response = proto::decode_response(frame.as_bytes()).map_err(Unconfirmed::Unreadable)?;
    if response.instance_id != sent.instance_id() {
        // `judge_reply` checks the ID first: only the reply to the question can say that.
        return Err(match proto::judge_reply(sent, response) {
            Attempt::OperationLost => Unconfirmed::OperationLost,
            _ => Unconfirmed::OtherInstance,
        });
    }
    match response.id {
        // Only `invalidRequest` has no ID (the decoder checks that). It could be about anything
        // that arrived on this connection, so it isn't matched to this request.
        None => Err(Unconfirmed::InvalidRequest),
        Some(other) if other != sent.id() => Err(Unconfirmed::OtherRequest),
        Some(_) if response.seq <= last_seq => Err(Unconfirmed::OldSeq),
        Some(id) => Ok(Reply {
            id,
            instance_id: response.instance_id,
            seq: response.seq,
            sent,
            response,
            read_at: std::time::Instant::now(),
        }),
    }
}

#[cfg(test)]
#[path = "typed_tests.rs"]
mod typed_tests;
