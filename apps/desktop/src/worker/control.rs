//! The control worker (design sections 2 and 4): the sessions, the polling, and the owner's
//! changes, on a thread and a Tokio runtime of its own.
//!
//! # What it may send
//! - On its own, **only reads**: Hello (opening a session), `snapshot`, and `operationGet` for
//!   operations that an owner's action may have started. The timer, the reconnect pauses and a
//!   new daemon run never lead to anything else.
//! - A change only for a [`ControlCmd::Change`], which only the owner's click makes. Each one
//!   gets a new `Action` and **one** transmission. Nothing is ever sent again by this worker:
//!   not after a reconnect, not after an unconfirmed result, not after a new daemon run. Trying
//!   again is a new click and a new `Action` (design section 2).
//! - A change only goes to the daemon run that the owner saw it in.
//!
//! It never sends the emergency lock: that is the safety worker's job, so that a slow or stuck
//! session can't hold it up.
//!
//! # Polling (design section 4)
//! `snapshot` every 500 ms while the window is shown, every 2 s while it is minimised, each
//! with a 2 s limit. After each, `operationGet` for at most two unfinished operations. After a
//! session closes, it opens a new one after 0.5 s, 1 s, 2 s, then every 5 s at most.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use admin_view::actions::Link;
use admin_view::app::{POLL_ACTIVE, POLL_MINIMIZED, RECONNECT_STEPS};
use admin_view::config::ConfigList;
use admin_view::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome};
use admin_view::intent::{ChangeIntent, ReadIntent};
use admin_view::status::{LastState, StateKind};
use bridge_admin::proto::{
    AUDIT_PAGE_MAX, AbandonConfirmation, AbandonWarning, Action, ActionState, AuditList, Command,
    DEVICES_PAGE_MAX, DeviceId, DeviceRef, DevicesList, EmergencyUnlock, Empty, ForceConfirmation,
    ForceWarning, InstanceId, OkResult, OperationHandle, OperationStatus, PageLimit,
    PairingApprove, PairingReject, ReadResult, SessionId, SessionRef, StateLog,
};
use bridge_admin::transport::{ConnectError, NotSentReason, OpenError, RequestError, StopResult};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, sleep_until};

use super::port::{AdminPort, ReadReply, SessionPort};
use super::{ConnCounter, Event, EventSink};

/// A nudge from the view-model (`ReadIntent::Snapshot`) never polls more often than this.
pub const MIN_POLL_GAP: Duration = Duration::from_millis(250);
/// `operationGet` requests after each `snapshot`, at most (design section 4).
pub const OPERATIONS_PER_POLL: usize = 2;
/// Entries per page of the audit list.
pub const AUDIT_PAGE: usize = 50;

/// One owner action, as the UI numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActionId(pub u64);

/// What the UI thread asks the control worker to do.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "the devices and pairing screens of slices G4 and G5 send the reads"
)]
#[allow(clippy::large_enum_variant)] // one per owner action or read
pub enum ControlCmd {
    /// A read that the view-model asked for (`AppVm::tick`, or after a lock confirmed by
    /// another daemon run). `Snapshot` polls soon. `Reconnect` is ignored: this worker keeps its
    /// own reconnect pauses, which are the same.
    Read(ReadIntent),
    /// Whether the window is minimised: the polling interval.
    Minimized(bool),
    /// **One owner action.** Sent once, to the daemon run that the intent names.
    Change { id: ActionId, intent: ChangeIntent },
    /// `devicesList` (slice G4).
    DevicesPage { after: Option<DeviceId> },
    /// A list of the SSH/DB configuration screens (a read).
    ConfigList(ConfigList),
    /// `pairingQr`, once when the session enters `open` (slice G5).
    PairingQr { session_id: SessionId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadKind {
    Devices,
    PairingQr,
}

/// Why the worker sent nothing for an owner action. In each case **no byte of it was
/// written**, and since every action is sent at most once, nothing of it ever ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerRefusal {
    /// There is no session now.
    NoSession,
    /// The session is with another daemon run than the one the owner saw.
    OtherRun,
    /// The request couldn't be built.
    Unbuildable,
}

/// What became of one owner action.
#[derive(Debug)]
#[allow(dead_code, reason = "the screens of slices G4 and G5 show it")]
#[allow(clippy::large_enum_variant)] // one per owner action
pub enum ChangeReport {
    /// Show it as `ActionState::NotSent`.
    NotSent(WorkerRefusal),
    Change(ChangeOutcome, ActionState),
    Force(ForceOutcome, ActionState),
    /// "확인 후 종료".
    Abandon(AbandonOutcome, ActionState),
    /// The graceful stop with a version mismatch (`transport::stop_gracefully`).
    Stop(StopResult),
}

/// What the control worker reports to the UI thread.
#[derive(Debug)]
#[allow(dead_code, reason = "the screens of slices G4 and G5 read the results")]
#[allow(clippy::large_enum_variant)] // one per reply
pub enum ControlEvent {
    Link(Link),
    /// A Hello that opened no session, after its [`ControlEvent::Link`]. `endpoint_absent`:
    /// see [`endpoint_absent`]. The view-model uses it only after the owner's stop
    /// (`AppVm::on_connect_failed`).
    ConnectFailed {
        endpoint_absent: bool,
    },
    /// A state reply. The view-model decides whether it is old (`AppVm::on_state`).
    State {
        state: LastState,
        force_warning: Option<ForceWarning>,
        abandon_warning: Option<AbandonWarning>,
    },
    /// `internal` for a `snapshot`: the daemon can't read its own state. Only an abandon can be
    /// offered for it (A31); the state itself ages, which the view-model shows.
    Unreadable {
        instance_id: InstanceId,
        conn_no: u64,
        seq: u64,
        read_at: std::time::Instant,
        abandon_warning: AbandonWarning,
    },
    Read {
        kind: ReadKind,
        conn_no: u64,
        result: Result<ReadReply, RequestError>,
    },
    /// The answer to a [`ControlCmd::ConfigList`].
    Config {
        list: ConfigList,
        result: Result<ReadReply, RequestError>,
    },
    Change {
        id: ActionId,
        report: ChangeReport,
    },
    Operation {
        id: ActionId,
        status: OperationStatus,
    },
}

/// Whether a Hello that failed found no admin endpoint at all: Windows has no pipe of that name
/// (`ERROR_FILE_NOT_FOUND`), Unix has no socket (`ENOENT`) or nothing listens on it
/// (`ECONNREFUSED`). Code 0 (the target couldn't be built) and every other failure (busy, a
/// deadline, an untrusted server, a refused Hello) say nothing. The daemon keeps its listener
/// until its process ends, so this is the evidence the GUI has that a Bridge it can't reach has
/// ended, also one that it didn't start.
pub fn endpoint_absent(e: &OpenError) -> bool {
    let OpenError::NotSent(NotSentReason::Connect(ConnectError::Unreachable(code))) = e else {
        return false;
    };
    let Ok(code) = i32::try_from(*code) else {
        return false;
    };
    code != 0
        && matches!(
            std::io::Error::from_raw_os_error(code).kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        )
}

#[derive(Debug, Clone)]
pub struct ControlHandle {
    tx: UnboundedSender<ControlCmd>,
}

impl ControlHandle {
    /// Never blocks. If the worker has ended, the command is dropped: nothing is sent.
    pub fn send(&self, cmd: ControlCmd) {
        let _ = self.tx.send(cmd);
    }
}

/// Starts the worker on a thread and runtime of its own. It ends when the handle is dropped.
pub fn spawn<P: AdminPort>(
    port: Arc<P>,
    log: StateLog,
    conns: ConnCounter,
    sink: EventSink,
) -> std::io::Result<ControlHandle> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (tx, rx) = unbounded_channel();
    std::thread::Builder::new()
        .name("agettalk-control".into())
        .spawn(move || runtime.block_on(run(port, log, conns, rx, sink)))?;
    Ok(ControlHandle { tx })
}

struct Live<S> {
    session: S,
    conn_no: u64,
}

struct Control<P: AdminPort> {
    port: Arc<P>,
    log: StateLog,
    conns: ConnCounter,
    sink: EventSink,
    session: Option<Live<P::Session>>,
    link: Option<Link>,
    minimized: bool,
    next_poll: Instant,
    last_poll: Option<Instant>,
    reconnect_due: Instant,
    reconnect_step: usize,
    /// Operations that owner actions may have started, checked in turn.
    operations: VecDeque<(ActionId, OperationHandle)>,
}

/// The worker's loop. Public so that tests can run it on a runtime of their choice.
pub async fn run<P: AdminPort>(
    port: Arc<P>,
    log: StateLog,
    conns: ConnCounter,
    mut rx: UnboundedReceiver<ControlCmd>,
    sink: EventSink,
) {
    let now = Instant::now();
    let mut w = Control {
        port,
        log,
        conns,
        sink,
        session: None,
        link: None,
        minimized: false,
        next_poll: now,
        last_poll: None,
        reconnect_due: now,
        reconnect_step: 0,
        operations: VecDeque::new(),
    };
    loop {
        let now = Instant::now();
        match &w.session {
            None if now >= w.reconnect_due => {
                w.connect().await;
                continue;
            }
            Some(_) if now >= w.next_poll => {
                w.poll().await;
                continue;
            }
            None | Some(_) => {}
        }
        let due = match &w.session {
            Some(_) => w.next_poll,
            None => w.reconnect_due,
        };
        tokio::select! {
            biased;
            cmd = rx.recv() => match cmd {
                Some(cmd) => w.handle(cmd).await,
                // The UI has gone.
                None => return,
            },
            () = sleep_until(due) => {}
        }
    }
}

impl<P: AdminPort> Control<P> {
    fn interval(&self) -> Duration {
        if self.minimized {
            POLL_MINIMIZED
        } else {
            POLL_ACTIVE
        }
    }

    fn report(&self, event: ControlEvent) {
        self.sink.send(Event::Control(event));
    }

    fn set_link(&mut self, link: Link) {
        if self.link.as_ref() != Some(&link) {
            self.link = Some(link.clone());
            self.report(ControlEvent::Link(link));
        }
    }

    /// Hello. Changes nothing in the daemon.
    async fn connect(&mut self) {
        let conn_no = self.conns.next();
        match self.port.open(&self.log).await {
            Ok(session) => {
                let instance_id = session.instance_id();
                self.session = Some(Live { session, conn_no });
                self.reconnect_step = 0;
                self.next_poll = Instant::now();
                self.set_link(Link::Connected {
                    instance_id,
                    conn_no,
                });
            }
            Err(e) => {
                let absent = endpoint_absent(&e);
                let link = match e {
                    OpenError::Mismatch(m) => Link::VersionMismatch(m),
                    OpenError::NotSent(NotSentReason::Connect(ConnectError::UntrustedServer(
                        why,
                    ))) => Link::Untrusted(why),
                    OpenError::NotSent(_) | OpenError::Refused(_) | OpenError::NoReply(_) => {
                        Link::NotConnected
                    }
                };
                self.set_link(link);
                self.report(ControlEvent::ConnectFailed {
                    endpoint_absent: absent,
                });
                self.schedule_reconnect();
            }
        }
    }

    fn schedule_reconnect(&mut self) {
        let step = self.reconnect_step.min(RECONNECT_STEPS.len() - 1);
        self.reconnect_due = Instant::now() + RECONNECT_STEPS[step];
        self.reconnect_step = (step + 1).min(RECONNECT_STEPS.len() - 1);
    }

    /// After every request: a session whose reply was unconfirmed is closed. Only a new Hello
    /// follows, never a change.
    fn check_session(&mut self) {
        if self.session.as_ref().is_some_and(|l| !l.session.is_open()) {
            self.session = None;
            self.reconnect_step = 0;
            self.set_link(Link::NotConnected);
            self.schedule_reconnect();
        }
    }

    /// One polling round: `snapshot`, then a few `operationGet`. Only reads.
    async fn poll(&mut self) {
        let now = Instant::now();
        self.last_poll = Some(now);
        self.next_poll = now + self.interval();
        let Some(live) = &mut self.session else {
            return;
        };
        let conn_no = live.conn_no;
        if let Ok(reply) = live.session.read(Command::Snapshot(Empty {})).await
            && let Some(event) = state_event(reply, conn_no)
        {
            self.report(event);
        }
        self.check_session();
        self.check_operations().await;
    }

    async fn check_operations(&mut self) {
        for _ in 0..OPERATIONS_PER_POLL.min(self.operations.len()) {
            let Some(live) = &mut self.session else {
                return;
            };
            let Some((id, handle)) = self.operations.pop_front() else {
                return;
            };
            match live.session.operation(handle).await {
                Ok(status) => {
                    let finished = match &status {
                        OperationStatus::Running | OperationStatus::NoAnswer(_) => false,
                        OperationStatus::Done(_)
                        | OperationStatus::Unknown
                        | OperationStatus::Lost => true,
                    };
                    if !finished {
                        self.operations.push_back((id, handle));
                    }
                    self.report(ControlEvent::Operation { id, status });
                }
                // No answer to the question: ask again next round.
                Err(_) => self.operations.push_back((id, handle)),
            }
            self.check_session();
        }
    }

    async fn handle(&mut self, cmd: ControlCmd) {
        match cmd {
            ControlCmd::Read(ReadIntent::Snapshot) => {
                if self.session.is_some() {
                    let now = Instant::now();
                    let earliest = self.last_poll.map_or(now, |at| at + MIN_POLL_GAP);
                    self.next_poll = self.next_poll.min(earliest.max(now));
                }
            }
            ControlCmd::Read(ReadIntent::Reconnect) => {}
            ControlCmd::Minimized(minimized) => {
                self.minimized = minimized;
                let soonest = Instant::now() + self.interval();
                self.next_poll = self.next_poll.min(soonest);
            }
            ControlCmd::Change { id, intent } => {
                let report = self.change(id, intent).await;
                self.report(ControlEvent::Change { id, report });
                self.check_session();
            }
            ControlCmd::DevicesPage { after } => {
                let cmd = PageLimit::new(DEVICES_PAGE_MAX)
                    .map(|limit| Command::DevicesList(DevicesList { after, limit }));
                self.read(ReadKind::Devices, cmd.ok()).await;
            }
            ControlCmd::PairingQr { session_id } => {
                let cmd = Command::PairingQr(SessionRef { session_id });
                self.read(ReadKind::PairingQr, Some(cmd)).await;
            }
            ControlCmd::ConfigList(list) => {
                // A list read: harmless to send again, never a change.
                let result = match (&mut self.session, list.command()) {
                    (Some(live), Some(cmd)) => live.session.read(cmd).await,
                    (None, _) | (Some(_), None) => {
                        Err(RequestError::NotSent(NotSentReason::SessionClosed))
                    }
                };
                self.report(ControlEvent::Config { list, result });
                self.check_session();
            }
        }
    }

    async fn read(&mut self, kind: ReadKind, cmd: Option<Command>) {
        let (conn_no, result) = match (&mut self.session, cmd) {
            (Some(live), Some(cmd)) => (live.conn_no, live.session.read(cmd).await),
            (None, _) | (Some(_), None) => {
                (0, Err(RequestError::NotSent(NotSentReason::SessionClosed)))
            }
        };
        self.report(ControlEvent::Read {
            kind,
            conn_no,
            result,
        });
        self.check_session();
    }

    /// One transmission of one owner action, or nothing.
    async fn change(&mut self, id: ActionId, intent: ChangeIntent) -> ChangeReport {
        let (instance, cmd) = match plan(intent) {
            Plan::Force(confirmation) => {
                let Some(live) = &mut self.session else {
                    return ChangeReport::NotSent(WorkerRefusal::NoSession);
                };
                // Bound to the shown state and its daemon run by the shared log: the session
                // sends nothing if a newer state replaced it.
                let mut action = Action::force_shutdown();
                let outcome = live
                    .session
                    .force(confirmation, &self.log, &mut action)
                    .await;
                return ChangeReport::Force(outcome, action.state());
            }
            Plan::Abandon(confirmation) => {
                let Some(live) = &mut self.session else {
                    return ChangeReport::NotSent(WorkerRefusal::NoSession);
                };
                // Like the forced shutdown: bound to the shown state by the shared log.
                let mut action = Action::abandon_shutdown();
                let outcome = live
                    .session
                    .abandon(confirmation, &self.log, &mut action)
                    .await;
                return ChangeReport::Abandon(outcome, action.state());
            }
            Plan::Send(instance, cmd) => (instance, cmd),
            Plan::Unbuildable => return ChangeReport::NotSent(WorkerRefusal::Unbuildable),
        };
        // A graceful shutdown when the versions differ: there is no session to send it in.
        if let (None, Some(Link::VersionMismatch(m)), Command::Shutdown(_)) =
            (&self.session, &self.link, &cmd)
            && m.instance_id == instance
        {
            return ChangeReport::Stop(self.port.stop_gracefully(instance).await);
        }
        let Some(live) = &mut self.session else {
            return ChangeReport::NotSent(WorkerRefusal::NoSession);
        };
        if live.session.instance_id() != instance {
            return ChangeReport::NotSent(WorkerRefusal::OtherRun);
        }
        let mut action = Action::new(&cmd);
        let outcome = live.session.change(cmd, &mut action).await;
        let may_have_started = matches!(
            &outcome,
            ChangeOutcome::Answered {
                ok: OkResult::Accepted(_),
                ..
            } | ChangeOutcome::Unconfirmed(_)
        );
        if may_have_started {
            for handle in action.operations() {
                self.operations.push_back((id, handle));
            }
        }
        ChangeReport::Change(outcome, action.state())
    }
}

#[allow(clippy::large_enum_variant)] // one per owner action
enum Plan {
    Force(ForceConfirmation),
    Abandon(AbandonConfirmation),
    Send(InstanceId, Command),
    Unbuildable,
}

/// The command for an intent, with the daemon run that the owner saw it in.
fn plan(intent: ChangeIntent) -> Plan {
    let (instance, cmd) = match intent {
        ChangeIntent::ForceShutdown(confirmation) => return Plan::Force(confirmation),
        ChangeIntent::AbandonShutdown(confirmation) => return Plan::Abandon(confirmation),
        ChangeIntent::Unlock {
            instance_id,
            expected_epoch,
        } => (
            instance_id,
            Command::EmergencyUnlock(EmergencyUnlock {
                expected_lock_epoch: expected_epoch,
            }),
        ),
        ChangeIntent::PairingStart { instance_id } => {
            (instance_id, Command::PairingStart(Empty {}))
        }
        ChangeIntent::PairingApprove { instance_id, shown } => (
            instance_id,
            Command::PairingApprove(PairingApprove { shown }),
        ),
        ChangeIntent::PairingReject {
            instance_id,
            session_id,
            pairing_id,
        } => (
            instance_id,
            Command::PairingReject(PairingReject {
                session_id,
                pairing_id,
            }),
        ),
        ChangeIntent::PairingCancel {
            instance_id,
            session_id,
        } => (
            instance_id,
            Command::PairingCancel(SessionRef { session_id }),
        ),
        ChangeIntent::Revoke {
            instance_id,
            device_id,
        } => (instance_id, Command::DeviceRevoke(DeviceRef { device_id })),
        ChangeIntent::Shutdown { instance_id } => (instance_id, Command::Shutdown(Empty {})),
        // Like every change: a new `Action`, one transmission, to the run the owner saw.
        ChangeIntent::Config {
            instance_id,
            change,
        } => (instance_id, change.into_command()),
        ChangeIntent::AuditLoad { instance_id } => {
            match PageLimit::<AUDIT_PAGE_MAX>::new(AUDIT_PAGE) {
                Ok(limit) => (instance_id, Command::AuditList(AuditList { limit })),
                Err(_) => return Plan::Unbuildable,
            }
        }
    };
    Plan::Send(instance, cmd)
}

/// A state reply as the view-model takes it. Anything but a snapshot says nothing about the
/// state: it then ages, which the view-model shows.
fn state_event(reply: ReadReply, conn_no: u64) -> Option<ControlEvent> {
    let state = match reply.result {
        ReadResult::Answered(OkResult::Snapshot(s)) => StateKind::Full(Box::new(s)),
        ReadResult::Answered(OkResult::SnapshotMinimal(s)) => StateKind::Minimal(s),
        // Only `internal` for this `snapshot` has a warning here (`Reply::abandon_warning`).
        ReadResult::Answered(_) | ReadResult::NoAnswer(_) => {
            return reply
                .abandon_warning
                .map(|abandon_warning| ControlEvent::Unreadable {
                    instance_id: reply.instance_id,
                    conn_no,
                    seq: reply.seq,
                    read_at: reply.read_at,
                    abandon_warning,
                });
        }
    };
    Some(ControlEvent::State {
        state: LastState {
            instance_id: reply.instance_id,
            conn_no,
            seq: reply.seq,
            read_at: reply.read_at,
            state,
        },
        force_warning: reply.force_warning,
        abandon_warning: reply.abandon_warning,
    })
}
