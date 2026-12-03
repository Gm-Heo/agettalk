//! What the admin server can do with a connection whose peer was checked. Design: appendices
//! A9, A12 and A15.
//!
//! The server never sees a frame. It gets a decoded first frame or request, and can only send
//! a reply that fits it. The request ID and instance ID of a reply come from here, and so do
//! all time limits. This module doesn't decide anything about a command.

use std::time::Duration;

use tokio::time::Instant;

use super::{CLOSE_WAIT, Conn, ConnError, PeerInfo};
use crate::frame::{
    AUDIT_REPLY_WRITE_TIMEOUT, Direction, Frame, REPLY_WRITE_TIMEOUT, ReadDeadline,
};
use crate::proto::{
    self, AbandonGate, AbandonRecord, AbandonReply, Command, CommandResult, ErrorCode, FirstFrame,
    FirstReply, ForceGate, ForceRecord, ForceRefusal, ForceRepeat, ForceReply, ForceState, HelloOk,
    InstanceId, OkResult, OperationDone, OperationHandle, Outcome, ProtoError, RefusedCode,
    Request, RequestId, Response, SafeU64, SentRequest, StoreErrorKind,
};

/// Why a reply wasn't sent completely. The connection is closed (except for `WrongReply` and
/// `NoRequest` in a session). **This never undoes what was
/// done**, such as a lock that has been applied: the client reports "not confirmed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    /// Writing failed, or took too long.
    #[error(transparent)]
    Conn(#[from] ConnError),
    /// Nothing that could be sent could be built.
    #[error("the reply couldn't be built: {0}")]
    Encode(#[from] ProtoError),
    /// **A bug in the server**: this first frame or request never gets this reply. Nothing was
    /// sent, and nothing else was sent instead. Report the bug. After a request, the session is
    /// still open: send `internal`, because the command may have run. (For another run's
    /// request, only `instanceChanged` is allowed.)
    #[error("the reply doesn't fit the request")]
    WrongReply,
    /// A bug in the server: there is no request to answer.
    #[error("there is no request to answer")]
    NoRequest,
}

/// Why there is no next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionReadError {
    /// Reading failed or took too long. The connection is closed.
    #[error(transparent)]
    Conn(#[from] ConnError),
    /// The request can't be understood, and nothing was run. Nothing else can be read.
    /// Call [`ServerSession::refuse_unreadable`].
    #[error("the request can't be read: {0}")]
    Unreadable(ProtoError),
    /// A bug in the server: the last request has no reply yet. Nothing was read.
    #[error("the last request has no reply yet")]
    ReplyPending,
}

async fn write_reply(conn: &mut Conn, frame: &Frame, limit: Duration) -> Result<(), ConnError> {
    let end = Instant::now() + limit;
    conn.write(frame, Direction::Response, end).await
}

/// The decoded first frame of a connection whose peer was checked. Nothing checks who sends
/// later frames. Only [`PendingConn::verify_after_first_read`](super::PendingConn) makes one.
///
/// Dropping it disconnects the client without a reply.
///
/// **LockNow:** apply the lock first. Then [`reply_as`](Self::reply_as), in this connection's
/// own task, never in the accept loop. If the reply fails, the lock stays.
///
/// ```no_run
/// use bridge_admin::proto::{FirstFrame, FirstReply, HelloOk};
/// use bridge_admin::transport::{FirstRequest, PendingConn, ReplyError, ServerSession};
/// async fn serve(
///     conn: PendingConn,
///     lock: impl FnOnce(FirstFrame) -> FirstReply, // LockNow and StopGracefully
///     hello: HelloOk,
/// ) -> Option<ServerSession> {
///     let request: FirstRequest = conn.verify_after_first_read().await.ok()?;
///     let run = hello.instance_id; // this daemon run's own ID
///     match request.frame() {
///         Ok(FirstFrame::Hello(_)) => request.start_session(hello).await.ok(),
///         Ok(frame) => {
///             let reply = lock(frame.clone()); // it has been applied now
///             let sent: Result<(), ReplyError> = request.reply_as(run, &reply).await;
///             let _ = sent;
///             None
///         }
///         Err(_) => {
///             let _ = request.refuse_unreadable().await;
///             None
///         }
///     }
/// }
/// ```
/// Nothing can be read from or written to the connection directly:
/// ```compile_fail,E0616
/// use bridge_admin::transport::FirstRequest;
/// fn raw(request: FirstRequest) {
///     let _ = request.conn;
/// }
/// ```
/// Its control:
/// ```
/// use bridge_admin::transport::FirstRequest;
/// fn raw(request: FirstRequest) {
///     let _ = request.frame();
/// }
/// ```
/// A first frame has exactly one reply:
/// ```compile_fail,E0382
/// use bridge_admin::proto::{FirstReply, InstanceId};
/// use bridge_admin::transport::FirstRequest;
/// async fn twice(request: FirstRequest, run: InstanceId, reply: &FirstReply) {
///     let _ = request.reply_as(run, reply).await;
///     let _ = request.reply_as(run, reply).await;
/// }
/// ```
/// Its control:
/// ```
/// use bridge_admin::proto::{FirstReply, InstanceId};
/// use bridge_admin::transport::FirstRequest;
/// async fn once(request: FirstRequest, run: InstanceId, reply: &FirstReply) {
///     let _ = request.reply_as(run, reply).await;
/// }
/// ```
#[must_use = "dropping it disconnects the client without a reply"]
pub struct FirstRequest {
    conn: Conn,
    frame: Result<FirstFrame, ProtoError>,
    peer: PeerInfo,
}

impl std::fmt::Debug for FirstRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstRequest")
            .field("frame", &self.frame)
            .finish_non_exhaustive()
    }
}

impl FirstRequest {
    /// Only after the peer check. `frame` is the frame that was checked.
    pub(super) fn new(conn: Conn, frame: &Frame, peer: PeerInfo) -> Self {
        FirstRequest {
            conn,
            frame: proto::decode_first_frame(frame.as_bytes()),
            peer,
        }
    }

    /// The first frame. If it's an error, nothing may run: call
    /// [`refuse_unreadable`](Self::refuse_unreadable).
    pub fn frame(&self) -> Result<&FirstFrame, ProtoError> {
        self.frame.as_ref().map_err(|e| *e)
    }

    /// For diagnostics only. Never use it to allow or refuse anything.
    pub fn peer(&self) -> PeerInfo {
        self.peer
    }

    /// Sends the only reply on this connection (within [`REPLY_WRITE_TIMEOUT`]), and checks
    /// every instance ID in it against `run`, **this daemon run's own ID**. Then gives the
    /// client up to [`CLOSE_WAIT`] to read it and close, and disconnects. Everything else the
    /// client sends is discarded.
    ///
    /// The reply must fit the frame. If it doesn't, this sends nothing, closes the connection,
    /// and returns [`ReplyError::WrongReply`]. Each frame can only get these (appendices A8,
    /// A15 and A25). A frame that was decoded never gets `invalidFrame`, and no frame gets a
    /// code that this version doesn't know:
    /// - hello: `helloMismatch` with `run`, or `refused` with `busy` (no place for a control
    ///   connection) or `internal`. For `helloOk`, use [`start_session`](Self::start_session).
    /// - lockNow: `lockApplied` with its request ID and `run`, or `refused` with `internal`.
    ///   Never `busy`, because the reserved instances are for it, and never `instanceChanged`,
    ///   because it names no run. **After something has started to run, don't refuse it**,
    ///   except with `internal`.
    /// - stopGracefully for `run`: `stopAccepted` with its request ID and `run`, or `refused`
    ///   with `busy` or `internal`. For another run: only `refused` with `instanceChanged`.
    ///
    /// It is the only way to answer a decoded first frame. There is no reply without this run's
    /// ID any more (appendix A27):
    /// ```compile_fail,E0599
    /// use bridge_admin::proto::{FirstReply, InstanceId};
    /// use bridge_admin::transport::FirstRequest;
    /// async fn without_run(request: FirstRequest, run: InstanceId, reply: &FirstReply) {
    ///     let _ = run;
    ///     let _ = request.reply(reply).await;
    /// }
    /// ```
    /// (Its control is the example above, with `reply_as`.)
    pub async fn reply_as(self, run: InstanceId, reply: &FirstReply) -> Result<(), ReplyError> {
        self.send_first_reply(Some(run), reply).await
    }

    async fn send_first_reply(
        self,
        run: Option<InstanceId>,
        reply: &FirstReply,
    ) -> Result<(), ReplyError> {
        if !first_reply_fits(&self.frame, run, reply) {
            return Err(ReplyError::WrongReply);
        }
        let frame = proto::encode_first_reply(reply)?;
        let mut conn = self.conn;
        write_reply(&mut conn, &frame, REPLY_WRITE_TIMEOUT).await?;
        conn.close_after_peer(CLOSE_WAIT).await;
        Ok(())
    }

    /// For a first frame that can't be read: sends `refused` with `invalidFrame`, like
    /// [`reply_as`](Self::reply_as). That reply names no run.
    pub async fn refuse_unreadable(self) -> Result<(), ReplyError> {
        if self.frame.is_ok() {
            return Err(ReplyError::WrongReply);
        }
        let code = RefusedCode::InvalidFrame;
        self.send_first_reply(None, &FirstReply::Refused(proto::Refused { code }))
            .await
    }

    /// Accepts a Hello. The server must have a free place for a control connection (see
    /// [`MAX_CONTROL_CONNECTIONS`](super::MAX_CONTROL_CONNECTIONS)) and speak the client's
    /// version. A Hello with another version is [`ReplyError::WrongReply`], so a session never
    /// starts then.
    pub async fn start_session(self, hello: HelloOk) -> Result<ServerSession, ReplyError> {
        match &self.frame {
            Ok(FirstFrame::Hello(request)) if request.protocol == hello.protocol => {}
            _ => return Err(ReplyError::WrongReply),
        }
        let instance_id = hello.instance_id;
        let frame = proto::encode_first_reply(&FirstReply::HelloOk(hello))?;
        let mut conn = self.conn;
        write_reply(&mut conn, &frame, REPLY_WRITE_TIMEOUT).await?;
        Ok(ServerSession {
            conn,
            instance_id,
            next_by: ReadDeadline::idle_from_now(),
            waiting: Waiting::ForRequest,
            forced: false,
        })
    }
}

/// Whether `reply` may answer `frame`, from the run `run` (if it's known). Every pair is decided,
/// and only the codes that the design allows for each frame are.
fn first_reply_fits(
    frame: &Result<FirstFrame, ProtoError>,
    run: Option<InstanceId>,
    reply: &FirstReply,
) -> bool {
    use RefusedCode::{Busy, InstanceChanged, Internal, InvalidFrame, Unrecognized};
    let is_run = |instance: InstanceId| run.is_none_or(|run| run == instance);
    let frame = match frame {
        // Nothing could be read, so nothing ran, and nothing else may be said.
        Err(_) => return matches!(reply, FirstReply::Refused(r) if r.code == InvalidFrame),
        Ok(frame) => frame,
    };
    let code = match reply {
        FirstReply::Refused(refused) => refused.code,
        FirstReply::HelloMismatch(mismatch) => {
            return matches!(frame, FirstFrame::Hello(_)) && is_run(mismatch.instance_id);
        }
        FirstReply::LockApplied(applied) => {
            return matches!(frame, FirstFrame::LockNow(lock)
                if lock.request_id == applied.request_id && is_run(applied.instance_id));
        }
        FirstReply::StopAccepted(accepted) => {
            return matches!(frame, FirstFrame::StopGracefully(stop)
                if stop.request_id == accepted.request_id
                    && stop.instance_id == accepted.instance_id
                    && is_run(accepted.instance_id));
        }
        // Only `start_session` sends it.
        FirstReply::HelloOk(_) => return false,
    };
    match (frame, code) {
        // It was decoded. Never sent by this version.
        (_, InvalidFrame | Unrecognized) => false,
        (FirstFrame::Hello(_), Busy | Internal) => true,
        (FirstFrame::Hello(_), InstanceChanged) => false,
        (FirstFrame::LockNow(_), Internal) => true,
        (FirstFrame::LockNow(_), Busy | InstanceChanged) => false,
        // Only a run that knows its own ID can tell, and then it says nothing else.
        (FirstFrame::StopGracefully(stop), code) => match run {
            Some(run) if run != stop.instance_id => code == InstanceChanged,
            Some(_) | None => matches!(code, Busy | Internal),
        },
    }
}

/// What a [`ServerSession`] expects next.
enum Waiting {
    ForRequest,
    ForReply {
        /// Without its secrets.
        request: SentRequest,
        audit: bool,
    },
    /// After a request that can't be read: only `invalidRequest` may be sent.
    ToRefuse,
    /// A forced shutdown was interrupted by a panic, so it may be committed. Or it was
    /// committed, and its reply wasn't sent completely. Nothing else may be sent then, and the
    /// connection is closed: the client reports "unconfirmed".
    Nothing,
}

/// A control connection, after Hello. **Nothing checks who sends its requests** (see the parent
/// module). Call [`next_request`](Self::next_request), then [`reply`](Self::reply), in turn.
///
/// Dropping it disconnects the client at once, which may discard the last reply. To let the
/// client read it, use [`finish`](Self::finish). An operation that has started goes on.
#[must_use = "dropping it disconnects the client"]
pub struct ServerSession {
    conn: Conn,
    instance_id: InstanceId,
    /// Set when the connection becomes idle: after Hello and after each reply. Not per read.
    next_by: ReadDeadline,
    waiting: Waiting,
    /// This session has committed a forced or abandoned shutdown, or replayed one. From then
    /// on, no `shutdownForce` or `shutdownAbandon` on it gets a refusal that says "not ended".
    forced: bool,
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSession")
            .field("instance_id", &self.instance_id)
            .field("open", &self.conn.is_open())
            .finish_non_exhaustive()
    }
}

impl ServerSession {
    /// Reads the next request. `Ok(None)` if the client closed. The server must check the
    /// request's instance ID, and everything else about it.
    ///
    /// The client has [`CONTROL_IDLE_TIMEOUT`](super::CONTROL_IDLE_TIMEOUT) to start a request,
    /// counted from the last reply (or the Hello), and then
    /// [`REST_OF_FRAME_TIMEOUT`](super::REST_OF_FRAME_TIMEOUT) to finish it.
    ///
    /// **Safe to cancel before the request's first byte**, for example in a `select!` loop:
    /// nothing is lost, and calling again keeps the same time limit. Cancelling it later, or
    /// during a panic, closes the connection.
    pub async fn next_request(&mut self) -> Result<Option<Request>, SessionReadError> {
        match self.waiting {
            Waiting::ForRequest => {}
            Waiting::ForReply { .. } => return Err(SessionReadError::ReplyPending),
            Waiting::ToRefuse | Waiting::Nothing => return Err(ConnError::Closed.into()),
        }
        let Some(frame) = self.conn.read(Direction::Request, self.next_by).await? else {
            return Ok(None);
        };
        match proto::decode_request(frame.as_bytes()) {
            Ok(request) => {
                self.waiting = Waiting::ForReply {
                    request: SentRequest::of(&request),
                    audit: matches!(request.cmd, Command::AuditList(_)),
                };
                Ok(Some(request))
            }
            Err(e) => {
                self.waiting = Waiting::ToRefuse;
                Err(SessionReadError::Unreadable(e))
            }
        }
    }

    /// Answers the last request, within [`REPLY_WRITE_TIMEOUT`] (for `auditList`,
    /// [`AUDIT_REPLY_WRITE_TIMEOUT`]). Pass the `seq` that was assigned when the state for
    /// `result` was read. It must be higher than in the reply before, or the client closes the
    /// connection.
    ///
    /// If `result` can't be encoded, a smaller one is sent (see the protocol docs). Cancelling
    /// this once it has been polled closes the connection. Cancelling it earlier does nothing.
    ///
    /// **Every result must be one that this command can have**, with its own arguments. There
    /// is one table for that, for each command and each success, error code and `notStarted`
    /// reason, and the client uses it too. Anything else, also a code that can't be sent, is
    /// [`ReplyError::WrongReply`]. A request for another run only gets `instanceChanged`, and
    /// this run's own requests never get it. `shutdownForced` needs
    /// [`prepare_force`](Self::prepare_force) or [`replay_forced`](Self::replay_forced), and
    /// `operationDone` needs [`reply_done`](Self::reply_done).
    ///
    /// Once this session has committed or replayed a forced shutdown, a later `shutdownForce`
    /// never gets `notShuttingDown`, `unsavedChanged` or `nothingUnsaved` here, which would say
    /// "not forced": use [`replay_forced`](Self::replay_forced), or `shutdownFinished`.
    ///
    /// **This can't prove that a refused command had no effect.** The daemon's tests must.
    pub async fn reply(&mut self, seq: SafeU64, result: CommandResult) -> Result<(), ReplyError> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return Err(ReplyError::NoRequest);
        };
        if !request.may_answer(self.instance_id, &result) {
            return Err(ReplyError::WrongReply);
        }
        let not_forced = matches!(&result, CommandResult::Error(e) if matches!(e.code,
            ErrorCode::NotShuttingDown | ErrorCode::UnsavedChanged | ErrorCode::NothingUnsaved
            | ErrorCode::NotStuck));
        if self.forced && not_forced && (request.is_force() || request.is_abandon()) {
            return Err(ReplyError::WrongReply);
        }
        self.send_result(seq, result).await
    }

    /// The only way to send `operationDone`, as the answer to an `operationGet`. `operation` is
    /// the stored request's ([`StoredRequest::operation`](proto::StoredRequest::operation)). The
    /// outcome must be one of **that** command's (for example, the device that was revoked).
    /// Otherwise, or if the question was about another operation, this is
    /// [`ReplyError::WrongReply`], and so is an outcome whose code can't be sent.
    ///
    /// `store_error` is separate from what is on disk. Never turn one into the other.
    pub async fn reply_done(
        &mut self,
        seq: SafeU64,
        operation: &OperationHandle,
        outcome: Outcome,
        store_error: StoreErrorKind,
    ) -> Result<(), ReplyError> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return Err(ReplyError::NoRequest);
        };
        if !request.may_answer_done(self.instance_id, operation, &outcome) {
            return Err(ReplyError::WrongReply);
        }
        let done = OperationDone {
            operation_id: operation.operation_id(),
            outcome,
            store_error,
        };
        if !done.is_valid() {
            return Err(ReplyError::WrongReply);
        }
        let result = CommandResult::Ok(OkResult::OperationDone(done));
        self.send_result(seq, result).await
    }

    /// Only after the result has been checked.
    async fn send_result(&mut self, seq: SafeU64, result: CommandResult) -> Result<(), ReplyError> {
        let Waiting::ForReply { request, audit } = &self.waiting else {
            return Err(ReplyError::NoRequest);
        };
        let (id, audit) = (request.id(), *audit);
        let frame = proto::encode_response_or_fallback(&self.response(id, seq, result))?;
        let limit = if audit {
            AUDIT_REPLY_WRITE_TIMEOUT
        } else {
            REPLY_WRITE_TIMEOUT
        };
        self.send(&frame, limit).await
    }

    fn response(&self, id: RequestId, seq: SafeU64, result: CommandResult) -> Response {
        Response {
            id: Some(id),
            instance_id: self.instance_id,
            seq,
            result,
        }
    }

    async fn send(&mut self, frame: &Frame, limit: Duration) -> Result<(), ReplyError> {
        write_reply(&mut self.conn, frame, limit).await?;
        self.waiting = Waiting::ForRequest;
        self.next_by = ReadDeadline::idle_from_now();
        Ok(())
    }

    /// The first step for a new `shutdownForce`, which must be the last request. **Commits and
    /// sends nothing.** It encodes the whole success reply for `state`, and copies what the
    /// commit will be checked against. Call it **without** the daemon's mutex. The reply gets
    /// `state.seq`, which the daemon assigned in the same critical section in which it read
    /// the rest of `state`. If that isn't possible, or the request has to be refused, it
    /// returns the refusal: send its [`into_result`](ForceRefusal::into_result) with
    /// [`reply`](Self::reply). A request for another daemon run is always
    /// [`ForceRefusal::InstanceChanged`]. Otherwise, after this session has committed or
    /// replayed a forced shutdown, it is always [`ForceRefusal::ShutdownFinished`].
    ///
    /// Check first whether the request is a repeat, with [`ForceRecord::compare`] and the
    /// operation table. `None` if the last request isn't a `shutdownForce`, or has its reply
    /// already: a bug in the server.
    ///
    /// Until the result is committed or dropped, it borrows the session. So this request can't
    /// get another reply, and the prepared one can't go to another request.
    pub fn prepare_force(
        &mut self,
        state: &ForceState<'_>,
    ) -> Option<Result<PreparedForce<'_>, ForceRefusal>> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return None;
        };
        let request = request.copy_for_force()?;
        // Another run's request is `instanceChanged`, also after this session's commit: nothing
        // that this run did is about it (appendix A27).
        if request.instance_id() != self.instance_id {
            return Some(Err(ForceRefusal::InstanceChanged));
        }
        if self.forced {
            return Some(Err(ForceRefusal::ShutdownFinished));
        }
        let reply = ForceReply::prepare(request, self.instance_id, state)?;
        Some(reply.map(|reply| PreparedForce {
            session: self,
            reply,
        }))
    }

    /// Sends the **committed** result again, with this request's ID and a new `seq`. Only if
    /// the last request is a [`ForceRepeat::Committed`] for `record`. Otherwise it is
    /// [`ReplyError::WrongReply`], and nothing is sent. It commits nothing.
    pub async fn replay_forced(
        &mut self,
        seq: SafeU64,
        record: &ForceRecord,
    ) -> Result<(), ReplyError> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return Err(ReplyError::NoRequest);
        };
        if record.compare_sent(request) != ForceRepeat::Committed {
            return Err(ReplyError::WrongReply);
        }
        // Not the fallback: the client must get exactly the committed result, or nothing.
        let response = self.response(request.id(), seq, record.result());
        let frame = proto::encode_response(&response)?;
        self.forced = true;
        self.send(&frame, REPLY_WRITE_TIMEOUT).await
    }

    /// Like [`prepare_force`](Self::prepare_force), for a new `shutdownAbandon`. **Commits and
    /// sends nothing.** It only encodes the success reply, which repeats what the request
    /// confirms, with `seq` (take it from the daemon right before). Nothing about the state is
    /// checked here: the gate decides all of it, in one step with the commit
    /// ([`AbandonExpectation::check`](proto::AbandonExpectation::check)). Check first whether the
    /// request is a repeat, with [`AbandonRecord::compare`] (and [`ForceRecord::compare`]).
    pub fn prepare_abandon(
        &mut self,
        seq: SafeU64,
    ) -> Option<Result<PreparedAbandon<'_>, ForceRefusal>> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return None;
        };
        let request = request.copy_for_abandon()?;
        if request.instance_id() != self.instance_id {
            return Some(Err(ForceRefusal::InstanceChanged));
        }
        if self.forced {
            return Some(Err(ForceRefusal::ShutdownFinished));
        }
        let reply = AbandonReply::prepare(request, self.instance_id, seq)?;
        Some(reply.map(|reply| PreparedAbandon {
            session: self,
            reply,
        }))
    }

    /// Like [`replay_forced`](Self::replay_forced), for a committed abandon.
    pub async fn replay_abandoned(
        &mut self,
        seq: SafeU64,
        record: &AbandonRecord,
    ) -> Result<(), ReplyError> {
        let Waiting::ForReply { request, .. } = &self.waiting else {
            return Err(ReplyError::NoRequest);
        };
        if record.compare_sent(request) != ForceRepeat::Committed {
            return Err(ReplyError::WrongReply);
        }
        let response = self.response(request.id(), seq, record.result());
        let frame = proto::encode_response(&response)?;
        self.forced = true;
        self.send(&frame, REPLY_WRITE_TIMEOUT).await
    }

    /// After [`SessionReadError::Unreadable`]: sends `invalidRequest`, which has no request ID,
    /// and then finishes like [`finish`](Self::finish).
    pub async fn refuse_unreadable(mut self, seq: SafeU64) -> Result<(), ReplyError> {
        if !matches!(self.waiting, Waiting::ToRefuse) {
            return Err(ReplyError::NoRequest);
        }
        let response = Response::invalid_request(self.instance_id, seq);
        let frame = proto::encode_response(&response)?;
        write_reply(&mut self.conn, &frame, REPLY_WRITE_TIMEOUT).await?;
        self.finish().await;
        Ok(())
    }

    /// Gives the client up to [`CLOSE_WAIT`] to read the last reply and close, then
    /// disconnects it. Anything it still sends is discarded.
    pub async fn finish(self) {
        self.conn.close_after_peer(CLOSE_WAIT).await;
    }

    #[cfg(test)]
    pub(super) fn conn_for_tests(&mut self) -> &mut Conn {
        &mut self.conn
    }
}

/// The whole success reply to a `shutdownForce`, encoded but **not committed**. It can't be
/// sent: only [`commit`](Self::commit) gives something that can. Dropping it commits nothing,
/// and the request can then get another reply.
///
/// ```
/// use bridge_admin::proto::{ForceGate, ForceRefusal};
/// use bridge_admin::transport::{CommittedForce, PreparedForce};
/// fn commit<'a, G: ForceGate>(
///     prepared: PreparedForce<'a>,
///     daemon: &G,
/// ) -> Result<CommittedForce<'a>, ForceRefusal> {
///     prepared.commit(daemon)
/// }
/// async fn send(committed: CommittedForce<'_>) { let _ = committed.send().await; }
/// ```
/// It can't be sent before the commit:
/// ```compile_fail,E0599
/// use bridge_admin::proto::{ForceGate, ForceRefusal};
/// use bridge_admin::transport::{CommittedForce, PreparedForce};
/// async fn send(prepared: PreparedForce<'_>) { let _ = prepared.send().await; }
/// # let _: Option<CommittedForce<'_>> = None;
/// ```
/// The commit itself can't fail:
/// ```
/// use bridge_admin::proto::{ForcePermit, ForceRecord, ForceRefusal};
/// struct Permit;
/// impl ForcePermit for Permit {
///     fn commit(self, _: ForceRecord) {}
/// }
/// # let _: Option<ForceRefusal> = None;
/// ```
/// ```compile_fail,E0053
/// use bridge_admin::proto::{ForcePermit, ForceRecord, ForceRefusal};
/// struct Permit;
/// impl ForcePermit for Permit {
///     fn commit(self, _: ForceRecord) -> Result<(), ForceRefusal> { Ok(()) }
/// }
/// ```
/// One prepared reply can't be committed twice:
/// ```compile_fail,E0382
/// use bridge_admin::proto::{ForceGate, ForceRefusal};
/// use bridge_admin::transport::{CommittedForce, PreparedForce};
/// fn commit<G: ForceGate>(prepared: PreparedForce<'_>, daemon: &G) {
///     let _ = prepared.commit(daemon);
///     let _ = prepared.commit(daemon);
/// }
/// ```
#[must_use = "nothing is committed"]
pub struct PreparedForce<'a> {
    session: &'a mut ServerSession,
    reply: ForceReply,
}

impl<'a> PreparedForce<'a> {
    /// **Don't hold the daemon's mutex when you call this.** The gate takes it in its check, and
    /// its permit holds it until the commit is done. This isn't async, and the permit never
    /// leaves it, so the mutex can't be held across an `.await`.
    ///
    /// 1. It makes the [`ForceRecord`], the only step here that allocates.
    /// 2. [`ForceGate::check`] compares the daemon's real state with everything the prepared
    ///    reply relies on. An error means that nothing was committed. Then the prepared reply
    ///    is dropped.
    /// 3. [`ForcePermit::commit`](proto::ForcePermit::commit) commits and stores the record.
    ///    From here on, nothing can return an error, and nothing has to be encoded.
    ///
    /// **If the gate panics**, also after the commit, the panic goes on, the prepared reply is
    /// gone and the connection closes. The session can't send anything any more. So the client
    /// gets no reply, and reports "unconfirmed". Don't take the panic for "not committed". The
    /// daemon's mutex is then poisoned, and no forced shutdown is ever committed again: see
    /// [`ForceGate`] for the only thing that may still be read.
    ///
    /// **After a commit, the session can only send that commit.** Nothing else can be sent for
    /// this request: not a refusal, not another success. Dropping the [`CommittedForce`]
    /// without sending it, or a send that fails, panics or is cancelled, closes the connection,
    /// so the client reports "unconfirmed". (Because of that drop, the whole result borrows the
    /// session until it is dropped. Take a refusal out of it before replying:
    /// `let refused = match prepared.commit(gate) { Ok(c) => { ...; None } Err(r) => Some(r) };`.)
    ///
    /// Types can't prove that the gate compares its real state, that its permit holds the same
    /// mutex, that the commit really stores the record, or that it doesn't panic. The daemon's
    /// tests must.
    ///
    /// After [`ForceRefusal::ShutdownFinished`], here or from
    /// [`prepare_force`](ServerSession::prepare_force), another connection may have committed.
    /// Look for its record again before replying. If this request is a repeat of it, use
    /// [`replay_forced`](ServerSession::replay_forced).
    pub fn commit<G: ForceGate + ?Sized>(
        self,
        gate: &G,
    ) -> Result<CommittedForce<'a>, ForceRefusal> {
        let PreparedForce { session, reply } = self;
        let mut in_gate = InGate {
            session: &mut *session,
            returned: false,
        };
        let result = reply.commit(gate);
        in_gate.returned = true;
        drop(in_gate);
        let frame = result?;
        session.forced = true;
        Ok(CommittedForce {
            session,
            frame,
            sent: false,
        })
    }
}

/// The whole success reply to a `shutdownAbandon`, encoded but **not committed**: the same as
/// [`PreparedForce`], with an [`AbandonGate`]. Its commit gives the same [`CommittedForce`],
/// which can only send that reply, and closes the connection if it isn't sent.
#[must_use = "nothing is committed"]
pub struct PreparedAbandon<'a> {
    session: &'a mut ServerSession,
    reply: AbandonReply,
}

impl<'a> PreparedAbandon<'a> {
    /// See [`PreparedForce::commit`]: don't hold the daemon's mutex, the gate takes it. After a
    /// refusal, nothing was committed. After [`ForceRefusal::ShutdownFinished`], look for a
    /// record again: another connection may have committed this same request.
    pub fn commit<G: AbandonGate + ?Sized>(
        self,
        gate: &G,
    ) -> Result<CommittedForce<'a>, ForceRefusal> {
        let PreparedAbandon { session, reply } = self;
        let mut in_gate = InGate {
            session: &mut *session,
            returned: false,
        };
        let result = reply.commit(gate);
        in_gate.returned = true;
        drop(in_gate);
        let frame = result?;
        session.forced = true;
        Ok(CommittedForce {
            session,
            frame,
            sent: false,
        })
    }
}

impl std::fmt::Debug for PreparedAbandon<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedAbandon")
    }
}

/// Makes the session unusable if the gate doesn't return, because nobody knows then whether it
/// has committed.
struct InGate<'a> {
    session: &'a mut ServerSession,
    returned: bool,
}

impl Drop for InGate<'_> {
    fn drop(&mut self) {
        if !self.returned {
            self.session.waiting = Waiting::Nothing;
            self.session.conn.close();
        }
    }
}

impl std::fmt::Debug for PreparedForce<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedForce")
    }
}

/// The forced (or abandoned) shutdown **is committed**, and this is its reply. Release the mutex
/// first, and then [`send`](Self::send) it. The exit must not depend on that, or wait for longer
/// than the send's own limit.
///
/// It is the only reply that this request can get. **Dropping it without sending it closes the
/// connection**, and so does a send that fails, panics or is cancelled. The client then reports
/// "unconfirmed", and the session can't send anything else, so a refusal that says "not forced"
/// can never follow a commit. Neither undoes the commit.
///
/// This crate never exits the process.
#[must_use = "dropping it closes the connection: the client gets no reply, but the commit stays"]
pub struct CommittedForce<'a> {
    session: &'a mut ServerSession,
    frame: Frame,
    /// Whether the whole reply was written.
    sent: bool,
}

impl CommittedForce<'_> {
    /// Sends exactly the bytes that were prepared, within [`REPLY_WRITE_TIMEOUT`]. If it fails,
    /// the client reports "not confirmed", and the connection is closed.
    pub async fn send(mut self) -> Result<(), ReplyError> {
        let sent = self.session.send(&self.frame, REPLY_WRITE_TIMEOUT).await;
        self.sent = sent.is_ok();
        sent
    }
}

impl Drop for CommittedForce<'_> {
    fn drop(&mut self) {
        if !self.sent {
            self.session.waiting = Waiting::Nothing;
            self.session.conn.close();
        }
    }
}

impl std::fmt::Debug for CommittedForce<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommittedForce")
    }
}
