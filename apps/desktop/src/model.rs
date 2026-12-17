//! The UI thread's state, without egui: the view-model, the shared `StateLog`, and what the
//! workers reported. It turns worker events into view-model calls, and the view-model's
//! intents into worker commands. **No I/O.**
//!
//! The owner's clicks arrive as [`UiAction`]s ([`Model::act`]). Only those can lead to a
//! change; [`Model::apply`], [`Model::tick`] and [`Model::reads`] send reads at most.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use admin_view::abandon::{AbandonOffer, abandon_digits};
use admin_view::app::AppVm;
use admin_view::config::{ConfigChange, ConfigList, ConfigLists, ConfigScreen, ConfigTarget};
use admin_view::convert::{AbandonOutcome, ForceOutcome};
use admin_view::convert::{ChangeOutcome, lock_outcome};
use admin_view::dialog::Dialog;
use admin_view::exit::{DaemonExit, daemon_exit};
use admin_view::intent::{ChangeIntent, Intent};
use admin_view::mcp::{self, TokenReveal};
use admin_view::text;
use bridge_admin::firewall::FirewallStep;
use bridge_admin::proto::{
    AbandonWarning, ActionState, AiRootReview, ConfigDone, ConfigSaved, Device, DeviceId,
    ErrorCode, ExecModelReview, ExecProfileReview, ForceWarning, InstanceId, McpReviewView,
    OkResult, OperationStatus, PairingPhase, ReadResult, Refusal, SessionId, ShutdownMeaning,
    StateLog,
};
use bridge_admin::transport::{RequestError, StopResult};

use crate::ui::UiAction;
use crate::worker::Event;
use crate::worker::control::{ActionId, ChangeReport, ControlCmd, ControlEvent, ReadKind};

/// Where intents go. [`crate::worker::Workers`] in the app; a recorder in tests.
pub trait Dispatch {
    fn press_lock(&self);
    fn send(&self, cmd: ControlCmd);
}

impl Dispatch for crate::worker::Workers {
    fn press_lock(&self) {
        crate::worker::Workers::press_lock(self);
    }

    fn send(&self, cmd: ControlCmd) {
        crate::worker::Workers::send(self, cmd);
    }
}

/// Which screen shows the result of an owner action. The newest of each kind is shown first;
/// earlier ones stay below it until their result has been drawn, and forever if it is
/// unconfirmed (see [`ActionRecord::can_go`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionKind {
    Unlock,
    Revoke,
    Pairing,
    Shutdown,
    Force,
    Abandon,
    Audit,
    /// An SSH/DB configuration change, shown on its screen.
    Config(ConfigScreen),
}

impl ActionKind {
    fn of(intent: &ChangeIntent) -> Self {
        match intent {
            ChangeIntent::Unlock { .. } => ActionKind::Unlock,
            ChangeIntent::Revoke { .. } => ActionKind::Revoke,
            ChangeIntent::PairingStart { .. }
            | ChangeIntent::PairingApprove { .. }
            | ChangeIntent::PairingReject { .. }
            | ChangeIntent::PairingCancel { .. } => ActionKind::Pairing,
            ChangeIntent::Shutdown { .. } => ActionKind::Shutdown,
            ChangeIntent::ForceShutdown(_) => ActionKind::Force,
            ChangeIntent::AbandonShutdown(_) => ActionKind::Abandon,
            ChangeIntent::AuditLoad { .. } => ActionKind::Audit,
            ChangeIntent::Config { change, .. } => ActionKind::Config(change.screen()),
        }
    }
}

/// One owner action and what became of it.
#[derive(Debug)]
pub struct ActionRecord {
    pub id: ActionId,
    /// `None`: sent to the worker, no result yet.
    pub report: Option<ChangeReport>,
    /// The newest `operationGet` answer for an operation that it may have started.
    pub operation: Option<OperationStatus>,
    /// A frame has drawn `report` and `operation` as they are now.
    pub drawn: bool,
}

impl ActionRecord {
    /// Whether a newer action of the same kind may replace this one in the list: its final
    /// result is known and has been drawn. Never while it has no result, while an operation it
    /// started is still unanswered, or when anything about it is unconfirmed.
    pub fn can_go(&self) -> bool {
        self.drawn && self.settled()
    }

    /// Its final result is known: it has a result, nothing about it is unconfirmed, and no
    /// operation it started is still open. A configuration screen takes no new change until
    /// its newest one is settled.
    pub fn settled(&self) -> bool {
        let Some(report) = &self.report else {
            return false;
        };
        let (unconfirmed, started) = match report {
            ChangeReport::NotSent(_) => (false, false),
            ChangeReport::Change(outcome, state) => (
                *state == ActionState::Unconfirmed
                    || matches!(outcome, ChangeOutcome::Unconfirmed(_)),
                matches!(
                    outcome,
                    ChangeOutcome::Answered {
                        ok: OkResult::Accepted(_),
                        ..
                    }
                ),
            ),
            ChangeReport::Force(outcome, state) => (
                *state == ActionState::Unconfirmed
                    || matches!(outcome, ForceOutcome::Unconfirmed(_)),
                false,
            ),
            ChangeReport::Abandon(outcome, state) => (
                *state == ActionState::Unconfirmed
                    || matches!(outcome, AbandonOutcome::Unconfirmed(_)),
                false,
            ),
            ChangeReport::Stop(result) => (matches!(result, StopResult::Unconfirmed(_)), false),
        };
        let operation_open = match &self.operation {
            None => started,
            Some(OperationStatus::Running | OperationStatus::NoAnswer(_)) => true,
            Some(OperationStatus::Done(_)) => false,
            // "결과 확인 안 됨": kept like an unconfirmed result.
            Some(OperationStatus::Unknown | OperationStatus::Lost) => true,
        };
        !unconfirmed && !operation_open
    }
}

/// The device list (design section 3.3): pages of 50, from the start again whenever
/// `devicesRevision` changes.
#[derive(Debug, Default)]
pub struct Devices {
    /// The revision of the pages in `items`. `None`: nothing read yet.
    pub revision: Option<u64>,
    /// The daemon run that the pages in `items` came from.
    pub instance: Option<InstanceId>,
    pub items: Vec<Device>,
    pub omitted: u32,
    pub next_after: Option<DeviceId>,
    /// A `devicesList` is on its way, with this cursor.
    pub waiting: Option<Option<DeviceId>>,
    pub error: Option<DevicesError>,
}

#[derive(Debug)]
pub enum DevicesError {
    Read(RequestError),
    NoAnswer,
    /// A page that doesn't follow its cursor: paging stopped.
    OutOfOrder,
}

/// How a Bridge that this window started ended, for the run it served. Set by the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildExit {
    /// The exit code as Windows reports it. `None`: not known.
    pub code: Option<u32>,
    /// The daemon run that the child served, as read while it ran.
    pub run: InstanceId,
    /// The last shutdown meaning read from that run.
    pub meaning: ShutdownMeaning,
}

impl ChildExit {
    /// What the help and shutdown screens say about the exit of `run`: the real code if this
    /// window started that run and saw it end, else `None`.
    pub fn known_for(this: Option<&ChildExit>, run: Option<InstanceId>) -> Option<DaemonExit> {
        let exit = this?;
        let code = exit.code?;
        (Some(exit.run) == run).then(|| daemon_exit(code, Some(exit.meaning)))
    }
}

pub struct Model {
    pub vm: AppVm,
    /// The exit of the last Bridge that this window started, if it served a run.
    pub child_exit: Option<ChildExit>,
    log: StateLog,
    /// From the newest accepted `snapshot`, for the forced shutdown screen. `Some` only when
    /// that reply can be forced (`Reply::force_warning`).
    pub force_warning: Option<ForceWarning>,
    /// From the newest `snapshot` reply that offered "확인 후 종료" (`Reply::abandon_warning`),
    /// also an `internal` one. The view-model has the same reply's [`AbandonOffer`]: the button
    /// follows that, never this crate's own view of the state.
    pub abandon_warning: Option<AbandonWarning>,
    /// Per kind, oldest first: the newest action and the earlier ones that can't go yet.
    pub actions: HashMap<ActionKind, Vec<ActionRecord>>,
    pub devices: Devices,
    /// The lists of the SSH/DB configuration screens.
    pub config: ConfigLists,
    /// Later profile pages to read (reads), sent with the next `config_reads`.
    pending_config: Vec<ConfigList>,
    /// How many profile creations and updates were answered `configSaved`: the profile form
    /// closes when this goes up.
    pub profiles_saved: u64,
    /// The session whose QR was asked for, so that it is asked for once.
    qr_asked: Option<SessionId>,
    /// State replies that the view-model dropped as old (design section 4, "순서").
    pub dropped: u64,
    next_action: u64,
    /// The network saves and permission changes sent, by action, with the run they went to.
    tracked: HashMap<ActionId, (Tracked, InstanceId)>,
    /// The AI CLI profile changes that a review can answer, by action, with the run they went
    /// to: what the review is a review of.
    exec_sent: HashMap<ActionId, (InstanceId, ConfigChange)>,
    /// How many AI CLI profile registrations and updates were answered `configSaved`: the form
    /// closes when this goes up.
    pub exec_saved: u64,
    /// How many folder-label saves were answered `configSaved`: the label form closes when this
    /// goes up.
    pub exec_labels_saved: u64,
    /// How many agent changes (handle, kind, icon, model) were answered `configSaved`: the
    /// agent forms close when this goes up.
    pub ai_agent_saved: u64,
    /// How many AI root changes were answered `configSaved`: the root field is emptied when this
    /// goes up.
    pub ai_root_saved: u64,
    /// Per run, the ones whose newest result is unclear (`configSaveUnknown`, or no answer):
    /// what is on disk may differ from what the run shows, until a later save of the same one
    /// is answered `configSaved`, or the run ends.
    unclear: HashSet<(Tracked, InstanceId)>,
    /// Network saves sent from a dialog whose confirmation also needs the firewall rule changed
    /// (`ConfigDialog::firewall_step`), by action.
    firewall_planned: HashMap<ActionId, FirewallStep>,
    /// A firewall step that a confirmed save (or the owner's retry) asks for. The app takes it
    /// and runs the elevated helper off the UI thread; the model itself does no I/O.
    pub firewall_due: Option<FirewallStep>,
    /// The newest firewall step's result line, set by the app. `None`: none yet.
    pub firewall_line: Option<String>,
    /// The app waits for the administrator prompt or the helper.
    pub firewall_busy: bool,
    /// A static read-only token just issued (`mcpStaticTokenIssued`), shown once in its own
    /// window until the owner closes it, then dropped (and wiped). The answer kept in the action
    /// list holds `mcp::TOKEN_PLACEHOLDER` instead: the value is nowhere else.
    pub mcp_token: Option<TokenReveal>,
}

/// The daemon's review of a change, **with nothing changed**.
#[allow(clippy::large_enum_variant)]
enum Review {
    Exec(ExecProfileReview),
    AiRoot(AiRootReview),
    Model(ExecModelReview),
    Mcp(McpReviewView),
}

/// A setting whose disk state the owner may have to make sure of again: the network settings,
/// or one device's `room.create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tracked {
    Network,
    Permission(DeviceId),
}

impl Model {
    pub fn new(log: StateLog) -> Self {
        Model {
            vm: AppVm::new(),
            log,
            force_warning: None,
            abandon_warning: None,
            actions: HashMap::new(),
            devices: Devices::default(),
            config: ConfigLists::default(),
            child_exit: None,
            pending_config: Vec::new(),
            profiles_saved: 0,
            qr_asked: None,
            dropped: 0,
            next_action: 0,
            tracked: HashMap::new(),
            exec_sent: HashMap::new(),
            exec_saved: 0,
            exec_labels_saved: 0,
            ai_agent_saved: 0,
            ai_root_saved: 0,
            unclear: HashSet::new(),
            firewall_planned: HashMap::new(),
            firewall_due: None,
            firewall_line: None,
            firewall_busy: false,
            mcp_token: None,
        }
    }

    #[cfg(test)]
    pub fn log(&self) -> &StateLog {
        &self.log
    }

    /// The newest action of `kind`.
    pub fn action(&self, kind: ActionKind) -> Option<&ActionRecord> {
        self.actions.get(&kind).and_then(|list| list.last())
    }

    /// The earlier actions of `kind` that are still kept, newest first.
    pub fn earlier(&self, kind: ActionKind) -> impl Iterator<Item = &ActionRecord> {
        let list = self.actions.get(&kind).map_or(&[][..], Vec::as_slice);
        list.iter().rev().skip(1)
    }

    fn record_mut(&mut self, id: ActionId) -> Option<&mut ActionRecord> {
        self.actions
            .values_mut()
            .flat_map(|list| list.iter_mut())
            .find(|r| r.id == id)
    }

    /// A frame drew the results of these kinds: what they have now has been shown.
    pub fn results_drawn(&mut self, kinds: &[ActionKind]) {
        for kind in kinds {
            for record in self.actions.get_mut(kind).into_iter().flatten() {
                if record.report.is_some() {
                    record.drawn = true;
                }
            }
        }
    }

    /// The `devicesRevision` of the newest full state.
    pub fn devices_revision(&self) -> Option<u64> {
        self.vm
            .last_state()
            .and_then(|l| l.state.full())
            .map(|s| s.devices_revision.get())
    }

    /// One worker event. Never sends anything.
    pub fn apply(&mut self, event: Event, now: Instant) {
        match event {
            Event::Lock(result) => {
                let current = self.vm.last_state().map(|l| l.instance_id);
                self.vm.on_lock_result(lock_outcome(result, current), now);
            }
            Event::Control(ControlEvent::Link(link)) => self.vm.on_link(link, now),
            Event::Control(ControlEvent::ConnectFailed { endpoint_absent }) => {
                self.vm.on_connect_failed(endpoint_absent);
            }
            Event::Control(ControlEvent::State {
                state,
                force_warning,
                abandon_warning,
            }) => {
                let (instance_id, conn_no, read_at) =
                    (state.instance_id, state.conn_no, state.read_at);
                // The phrase's digits from the same reply as the warning.
                let digits = abandon_digits(Some(state.state.unsaved().revision()), state.seq);
                match self.vm.on_state(state, &self.log, now) {
                    Ok(()) => {
                        self.force_warning = force_warning;
                        let offer = abandon_warning.is_some().then_some(AbandonOffer {
                            instance_id,
                            conn_no,
                            read_at,
                            digits,
                        });
                        self.abandon_warning = abandon_warning;
                        self.vm.on_abandon_offer(conn_no, offer, &self.log, now);
                    }
                    Err(_) => self.dropped += 1,
                }
            }
            Event::Control(ControlEvent::Unreadable {
                instance_id,
                conn_no,
                seq,
                read_at,
                abandon_warning,
            }) => {
                // No state: only the abandon of a stuck shutdown can be offered (A31).
                let offer = AbandonOffer {
                    instance_id,
                    conn_no,
                    read_at,
                    digits: abandon_digits(None, seq),
                };
                self.vm
                    .on_abandon_offer(conn_no, Some(offer), &self.log, now);
                if self.vm.abandon_offer() == Some(offer) {
                    self.abandon_warning = Some(abandon_warning);
                }
            }
            Event::Control(ControlEvent::Change { id, mut report }) => {
                // A static read-only token: out of the answer before it is kept anywhere, into
                // its one-time window.
                self.take_mcp_token(&mut report);
                // `pairingChanged`: clear the values and ask again from the beginning.
                if let ChangeReport::Change(
                    ChangeOutcome::NotRun(Refusal::Error(ErrorCode::PairingChanged)),
                    _,
                ) = &report
                {
                    self.vm.on_pairing_changed();
                }
                // "Bridge 종료(정상)" that surely did nothing: a session closing later isn't the
                // stop the owner asked for. An unconfirmed one may have stopped it.
                let not_run = matches!(
                    &report,
                    ChangeReport::NotSent(_)
                        | ChangeReport::Change(
                            ChangeOutcome::NotSent(_) | ChangeOutcome::NotRun(_),
                            _
                        )
                        | ChangeReport::Stop(StopResult::NothingThisTime(_))
                );
                let shutdown = self
                    .actions
                    .get(&ActionKind::Shutdown)
                    .is_some_and(|list| list.iter().any(|r| r.id == id));
                if not_run && shutdown {
                    self.vm.on_shutdown_not_run();
                }
                let saved = matches!(
                    &report,
                    ChangeReport::Change(
                        ChangeOutcome::Answered {
                            ok: OkResult::ConfigSaved(_),
                            ..
                        },
                        _
                    )
                );
                // Also for an action that a newer one of its kind followed: it is kept.
                let mut unsettled = false;
                if let Some(record) = self.record_mut(id) {
                    record.report = Some(report);
                    record.drawn = false;
                    unsettled = !record.settled();
                }
                // A network save or permission change: on disk as sent, or not known to be.
                // Refused ones (nothing written) change nothing.
                if let Some(key) = self.tracked.get(&id).copied() {
                    if saved {
                        self.unclear.remove(&key);
                    } else if unsettled {
                        self.unclear.insert(key);
                    }
                }
                // The firewall rule follows only a save confirmed on disk.
                if let Some(step) = self.firewall_planned.remove(&id)
                    && saved
                {
                    self.firewall_due = Some(step);
                }
                // A configuration change, whatever its answer: its screen's lists are read
                // again (reads only), so that they show what is in effect now.
                let screen = self.actions.iter().find_map(|(kind, list)| match kind {
                    ActionKind::Config(screen) if list.iter().any(|r| r.id == id) => Some(*screen),
                    _ => None,
                });
                let saved_profile = matches!(
                    self.record_mut(id).and_then(|r| r.report.as_ref()),
                    Some(ChangeReport::Change(
                        ChangeOutcome::Answered {
                            ok: OkResult::ConfigSaved(ConfigSaved {
                                change: ConfigDone::ProfileCreated(_)
                                    | ConfigDone::ProfileUpdated(_),
                                ..
                            }),
                            ..
                        },
                        _,
                    ))
                );
                if saved_profile {
                    self.profiles_saved += 1;
                }
                self.on_exec_change(id, now);
                if let Some(screen) = screen {
                    self.config.reload(screen);
                    if screen == ConfigScreen::SshKeys {
                        // Whether a key is in use shows on the profile form too.
                        self.config.reload(ConfigScreen::Profiles);
                    }
                }
                // After the reload, which dropped the old preview: an `mcpApply` answered with
                // a new preview (nothing written) shows that one.
                self.on_mcp_preview(id);
            }
            Event::Control(ControlEvent::Config { list, result }) => {
                let current = self.vm.last_state().map(|l| l.instance_id);
                let next = match result {
                    Ok(r) => self
                        .config
                        .on_reply(&list, current, Ok((r.instance_id, r.result))),
                    Err(e) => self.config.on_reply(&list, current, Err(&e)),
                };
                // The next page of profiles: a read.
                if let Some(next) = next {
                    self.pending_config.push(next);
                }
            }
            Event::Control(ControlEvent::Operation { id, status }) => {
                if let Some(record) = self.record_mut(id) {
                    record.operation = Some(status);
                    record.drawn = false;
                }
            }
            Event::Control(ControlEvent::Read {
                kind: ReadKind::Devices,
                result,
                ..
            }) => self.on_devices(result),
            Event::Control(ControlEvent::Read {
                kind: ReadKind::PairingQr,
                result,
                ..
            }) => {
                if let Ok(reply) = result
                    && Some(reply.instance_id) == self.vm.last_state().map(|l| l.instance_id)
                    && let ReadResult::Answered(OkResult::PairingQr(qr)) = reply.result
                {
                    // Kept only while the newest state has that session in `open`.
                    self.vm.on_pairing_qr(qr);
                }
            }
        }
    }

    /// The answer to an AI CLI profile change (or an AI group change): a registration or update
    /// that was saved closes the form; a **review** (nothing changed or saved) opens its dialog,
    /// which shows what the daemon measured and asks for the word. A review that comes after a
    /// confirmation says so.
    fn on_exec_change(&mut self, id: ActionId, now: Instant) {
        let sent = self.exec_sent.remove(&id);
        let report = self.record_mut(id).and_then(|r| r.report.as_ref());
        let mut done = false;
        let mut labels = false;
        let mut agent = false;
        let mut root = false;
        let mut review = None;
        match report {
            Some(ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::ConfigSaved(saved),
                    ..
                },
                _,
            )) => {
                done = matches!(
                    saved.change,
                    ConfigDone::ExecProfileCreated(_) | ConfigDone::ExecProfileUpdated(_)
                );
                labels = matches!(saved.change, ConfigDone::ExecProfileCwdLabelsSaved(_));
                agent = matches!(
                    saved.change,
                    ConfigDone::ExecProfileAgentSaved(_)
                        | ConfigDone::ExecProfileModelSaved(_)
                        | ConfigDone::ExecProfileModelSavedSwitchesOff(_)
                        | ConfigDone::AiAgentIconSaved(_)
                );
                root = matches!(saved.change, ConfigDone::AiSettingsSaved(_));
            }
            Some(ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::ExecProfileReview(r),
                    ..
                },
                _,
            )) => review = Some(Review::Exec(r.clone())),
            Some(ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::AiRootReview(r),
                    ..
                },
                _,
            )) => review = Some(Review::AiRoot(r.clone())),
            Some(ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::ExecModelReview(r),
                    ..
                },
                _,
            )) => review = Some(Review::Model(r.clone())),
            Some(ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::McpReview(r),
                    ..
                },
                _,
            )) => review = Some(Review::Mcp(r.clone())),
            _ => {}
        }
        if done {
            self.exec_saved += 1;
        }
        // The folder-label form closes once its labels are saved.
        if labels {
            self.exec_labels_saved += 1;
        }
        if agent {
            self.ai_agent_saved += 1;
        }
        if root {
            self.ai_root_saved += 1;
        }
        if let (Some((run, change)), Some(review)) = (sent, review) {
            let target = match review {
                Review::Exec(r) => ConfigTarget::exec_review(change, r, run),
                Review::AiRoot(r) => ConfigTarget::ai_root_review(change, r, run),
                Review::Model(r) => ConfigTarget::ai_model_review(change, r, run),
                Review::Mcp(r) => ConfigTarget::mcp_review(change, r, run),
            };
            // Not over another dialog: nothing was changed, the owner can send it again.
            if let Some(target) = target {
                self.vm.open_config(target, now);
            }
        }
    }

    /// `mcpStaticTokenIssued`: the token goes into [`Self::mcp_token`] (its one-time window)
    /// and the answer keeps a placeholder. A newer one replaces an older window that is still
    /// open (the older value is wiped; it can be revoked).
    fn take_mcp_token(&mut self, report: &mut ChangeReport) {
        let ChangeReport::Change(
            ChangeOutcome::Answered {
                ok, instance_id, ..
            },
            _,
        ) = report
        else {
            return;
        };
        let instance_id = *instance_id;
        let Some((profile_id, token)) = mcp::take_token(ok) else {
            return;
        };
        let name = self.config.mcp.page.as_ref().and_then(|s| {
            s.agents
                .as_slice()
                .iter()
                .find(|a| a.profile_id == profile_id)
                .map(|a| text::safe_name(a.name.as_str()))
        });
        self.mcp_token = Some(TokenReveal::new(profile_id, name, instance_id, token));
    }

    /// An `mcpApply` answered with a new preview (the word did not match, or the file changed
    /// since the preview): that preview is shown, so the next apply is for the file as it is.
    fn on_mcp_preview(&mut self, id: ActionId) {
        let Some(Some(ChangeReport::Change(
            ChangeOutcome::Answered {
                ok: OkResult::McpPreview(view),
                instance_id,
                ..
            },
            _,
        ))) = self
            .actions
            .values()
            .flatten()
            .find(|r| r.id == id)
            .map(|r| &r.report)
        else {
            return;
        };
        let (instance_id, view) = (*instance_id, view.clone());
        self.config.set_mcp_preview(instance_id, view);
    }

    fn on_devices(&mut self, result: Result<crate::worker::port::ReadReply, RequestError>) {
        let Some(after) = self.devices.waiting.take() else {
            return;
        };
        let reply = match result {
            Ok(reply) => reply,
            Err(e) => {
                self.devices.error = Some(DevicesError::Read(e));
                return;
            }
        };
        // A reply from another daemon run than the shown state's: dropped, and the list read
        // again from the start once the state and the session agree.
        let current = self.vm.last_state().map(|l| l.instance_id);
        if current.is_some_and(|run| run != reply.instance_id)
            || (after.is_some() && self.devices.instance != Some(reply.instance_id))
        {
            self.devices.revision = None;
            self.devices.instance = None;
            self.devices.next_after = None;
            return;
        }
        let ReadResult::Answered(OkResult::Devices(page)) = reply.result else {
            self.devices.error = Some(DevicesError::NoAnswer);
            return;
        };
        if page.check_follows(after).is_err() {
            self.devices.error = Some(DevicesError::OutOfOrder);
            self.devices.next_after = None;
            return;
        }
        let revision = page.devices_revision.get();
        // A later page of another revision: the list is read from the start again.
        if after.is_some() && self.devices.revision != Some(revision) {
            self.devices.revision = None;
            return;
        }
        if after.is_none() {
            self.devices.items.clear();
        }
        self.devices.instance = Some(reply.instance_id);
        self.devices.revision = Some(revision);
        self.devices.omitted = page.omitted;
        self.devices.next_after = page.next_after;
        self.devices.error = None;
        self.devices.items.extend(page.items.into_vec());
    }

    /// Sends an intent where it belongs: the lock to the safety worker, everything else to
    /// the control worker. Returns the number given to a change.
    pub fn dispatch(&mut self, intent: Intent, to: &impl Dispatch) -> Option<ActionId> {
        match intent {
            Intent::EmergencyLock => {
                to.press_lock();
                None
            }
            Intent::Read(read) => {
                to.send(ControlCmd::Read(read));
                None
            }
            Intent::Change(change) => {
                self.next_action += 1;
                let id = ActionId(self.next_action);
                if let ChangeIntent::Config {
                    instance_id,
                    change,
                } = &change
                {
                    if matches!(
                        change,
                        ConfigChange::ExecProfileCreate(_)
                            | ConfigChange::ExecProfileUpdate(_)
                            | ConfigChange::ExecProfileReapprove(_)
                            | ConfigChange::AiSettingsSet(_)
                            | ConfigChange::ExecProfileModelSet(_)
                            | ConfigChange::McpFeatureSet(_)
                            | ConfigChange::CliVerifiedSet(_)
                            | ConfigChange::McpRestore(_)
                            | ConfigChange::McpStaticTokenIssue(_)
                    ) {
                        self.exec_sent.insert(id, (*instance_id, change.clone()));
                    }
                    let tracked = match change {
                        ConfigChange::NetworkSet(_) => Some(Tracked::Network),
                        ConfigChange::DevicePermissionSet(p) => {
                            Some(Tracked::Permission(p.device_id))
                        }
                        _ => None,
                    };
                    if let Some(t) = tracked {
                        self.tracked.insert(id, (t, *instance_id));
                    }
                }
                // Earlier actions of this kind stay until they can go: no result yet, an
                // unconfirmed one, or one not drawn yet is never dropped.
                let list = self.actions.entry(ActionKind::of(&change)).or_default();
                list.retain(|r| !r.can_go());
                list.push(ActionRecord {
                    id,
                    report: None,
                    operation: None,
                    drawn: false,
                });
                to.send(ControlCmd::Change { id, intent: change });
                Some(id)
            }
        }
    }

    /// The lock button or Ctrl+Shift+L.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the app sends from inside the shell")
    )]
    pub fn press_lock(&mut self, now: Instant, to: &impl Dispatch) {
        let intent = self.vm.press_lock(now);
        self.dispatch(intent, to);
    }

    /// The shell has already sent the lock to the safety worker in this frame (`on_lock`):
    /// only the view-model learns of the press, for "차단 요청 중…".
    pub fn lock_sent(&mut self, now: Instant) {
        // `Intent::EmergencyLock`, already sent.
        let _ = self.vm.press_lock(now);
    }

    /// Once per frame: the reads that are due. Never a change.
    pub fn tick(&mut self, now: Instant, to: &impl Dispatch) {
        for intent in self.vm.tick(now) {
            self.dispatch(intent, to);
        }
    }

    /// The screens' reads (design section 4): the device list while its screen is open and
    /// its revision has changed, and the QR once per `open` session on the pairing screen.
    /// **Reads only.**
    pub fn reads(
        &mut self,
        devices_open: bool,
        pairing_open: bool,
        now: Instant,
        to: &impl Dispatch,
    ) {
        if devices_open && self.devices.waiting.is_none() && self.devices.error.is_none() {
            // Without a full state the revision is unknown: no reason to read again.
            let changed = match (self.devices_revision(), self.devices.revision) {
                (Some(current), Some(read)) => current != read,
                (_, None) => true,
                (None, Some(_)) => false,
            };
            // Pages of another daemon run than the shown state's: read again.
            let current = self.vm.last_state().map(|l| l.instance_id);
            let other_run = current.is_some() && self.devices.instance != current;
            let changed = changed || other_run;
            if changed {
                self.devices_page(None, to);
            }
        }
        let open_session = match self.vm.pairing(now).phase {
            Some((session, PairingPhase::Open)) => Some(session),
            Some(_) | None => None,
        };
        match open_session {
            Some(session)
                if pairing_open
                    && self.qr_asked != Some(session)
                    && self.vm.pairing(now).qr.is_none() =>
            {
                self.qr_asked = Some(session);
                to.send(ControlCmd::PairingQr {
                    session_id: session,
                });
            }
            Some(_) if pairing_open => {}
            // Another screen, or no session in `open`: ask again next time.
            Some(_) | None => self.qr_asked = None,
        }
    }

    /// Whether the newest change of `screen` is still on its way, unanswered or unconfirmed:
    /// no new change is offered there until it is settled.
    pub fn config_busy(&self, screen: ConfigScreen) -> bool {
        self.action(ActionKind::Config(screen))
            .is_some_and(|r| !r.settled())
    }

    /// Whether a change on `screen` that loosens (`loosens`) or only tightens is held back now.
    /// Like [`Self::config_busy`], with one exception: on the network and permission screens,
    /// once the newest change has its answer, even an unclear one, a change that only tightens
    /// (same-network access off, `room.create` taken) may be sent again. That is the only way
    /// to make sure it is on disk before the next start. A loosening is never let through.
    pub fn config_blocks(&self, screen: ConfigScreen, loosens: bool) -> bool {
        // Also when a newer change has been settled since: an unclear result of this run stays
        // until a save of the same setting or device is confirmed.
        let current = self.vm.last_state().map(|l| l.instance_id);
        let unclear = self.unclear.iter().any(|(key, run)| {
            Some(*run) == current
                && matches!(
                    (screen, key),
                    (ConfigScreen::Network, Tracked::Network)
                        | (ConfigScreen::DevicePermissions, Tracked::Permission(_))
                )
        });
        if loosens && unclear {
            return true;
        }
        let Some(r) = self.action(ActionKind::Config(screen)) else {
            return false;
        };
        let retightening = matches!(
            screen,
            ConfigScreen::Network | ConfigScreen::DevicePermissions
        ) && !loosens
            && r.report.is_some();
        !r.settled() && !retightening
    }

    /// The newest network save sent to `run` has an unclear result: the saved settings that
    /// `run` lists may not be what is on disk.
    pub fn network_unclear(&self, run: Option<InstanceId>) -> bool {
        run.is_some_and(|run| self.unclear.contains(&(Tracked::Network, run)))
    }

    /// The newest `room.create` change of `device` sent to `run` has an unclear result: after a
    /// restart, the device may have the permission.
    pub fn permission_unclear(&self, device: DeviceId, run: Option<InstanceId>) -> bool {
        run.is_some_and(|run| self.unclear.contains(&(Tracked::Permission(device), run)))
    }

    /// The SSH/DB configuration screen that is open, if any: its lists when they aren't read
    /// yet (or were read from another daemon run), and the profile pages still to come.
    /// **Reads only**, and only while connected.
    pub fn config_reads(&mut self, open: Option<ConfigScreen>, to: &impl Dispatch) {
        if !matches!(self.vm.link(), admin_view::actions::Link::Connected { .. }) {
            return;
        }
        for next in self.pending_config.drain(..) {
            to.send(ControlCmd::ConfigList(next));
        }
        if let Some(screen) = open {
            let current = self.vm.last_state().map(|l| l.instance_id);
            for list in self.config.due(screen, current) {
                to.send(ControlCmd::ConfigList(list));
            }
        }
    }

    fn devices_page(&mut self, after: Option<DeviceId>, to: &impl Dispatch) {
        if after.is_none() {
            self.devices.next_after = None;
        }
        self.devices.error = None;
        self.devices.waiting = Some(after);
        to.send(ControlCmd::DevicesPage { after });
    }

    /// The owner came to the device screen: read it from the start (design section 4).
    pub fn entered_devices(&mut self) {
        if self.devices.waiting.is_none() {
            self.devices.revision = None;
            self.devices.error = None;
        }
    }

    /// The owner left the pairing screen or minimised the window: the QR may be asked for
    /// again when they come back.
    pub fn forget_qr(&mut self) {
        self.qr_asked = None;
    }

    /// One owner action from the screens or dialogs. Each click is at most one intent.
    pub fn act(&mut self, action: UiAction, now: Instant, to: &impl Dispatch) {
        let vm = &mut self.vm;
        let intent = match action {
            UiAction::OpenUnlock => {
                vm.open_unlock(now);
                None
            }
            UiAction::SetUnlockChecked(on) => {
                vm.set_unlock_checked(on);
                None
            }
            UiAction::ConfirmUnlock => vm.confirm_unlock(now),
            UiAction::OpenRevoke {
                device_id,
                fingerprint,
            } => {
                vm.open_revoke(device_id, fingerprint, now);
                None
            }
            UiAction::ConfirmRevoke => vm.confirm_revoke(now),
            UiAction::CancelDialog => {
                vm.cancel_dialog();
                None
            }
            UiAction::LoadAudit => vm.load_audit(now),
            UiAction::DevicesMore => {
                if let (None, Some(after)) = (self.devices.waiting, self.devices.next_after) {
                    self.devices_page(Some(after), to);
                }
                None
            }
            UiAction::DevicesReload => {
                if self.devices.waiting.is_none() {
                    self.devices_page(None, to);
                }
                None
            }
            UiAction::QrAgain => {
                self.qr_asked = None;
                None
            }
            UiAction::StartPairing => vm.start_pairing(now),
            UiAction::CancelPairing => vm.cancel_pairing(now),
            UiAction::SetPairingChecked(on) => {
                vm.set_pairing_checked(on);
                None
            }
            UiAction::ApprovePairing => vm.approve_pairing(now),
            UiAction::RejectPairing => vm.reject_pairing(now),
            UiAction::Shutdown => vm.shutdown(now),
            UiAction::OpenForce => {
                // From the same reply as the newest state, so its revision fits.
                let revision = vm.last_state().map(|l| l.state.unsaved().revision());
                if let (Some(warning), Some(revision)) = (self.force_warning.take(), revision) {
                    vm.open_force(warning, revision, &self.log, now);
                }
                None
            }
            UiAction::SetForceTyped(text) => {
                vm.set_force_typed(&text);
                None
            }
            UiAction::ConfirmForce => vm.confirm_force(&self.log, now),
            UiAction::OpenAbandon => {
                // From the same reply as the view-model's offer.
                if let Some(warning) = self.abandon_warning.take() {
                    vm.open_abandon(warning, &self.log, now);
                }
                None
            }
            UiAction::SetAbandonTyped(text) => {
                vm.set_abandon_typed(&text);
                None
            }
            UiAction::ConfirmAbandon => vm.confirm_abandon(&self.log, now),
            UiAction::ConfigReload(screen) => {
                // Read again with the next frame's `config_reads`.
                self.config.reload(screen);
                None
            }
            UiAction::ConfigRead(list) => {
                // A read, sent with the next frame's `config_reads` (only while connected).
                if let Some(list) = self.config.ask(list) {
                    self.pending_config.push(list);
                }
                None
            }
            UiAction::McpTokenClose => {
                self.mcp_token = None;
                None
            }
            UiAction::OpenConfig(target) => {
                // Not while the screen's last change is in flight or unconfirmed (except a
                // tightening sent again: `config_blocks`).
                if !self.config_blocks(target.screen(), target.loosens()) {
                    self.vm.open_config(*target, now);
                }
                None
            }
            UiAction::SetConfigTyped(i, text) => {
                vm.set_config_typed(i, &text);
                None
            }
            UiAction::ConfirmConfig => {
                let (busy, firewall) = match self.vm.dialog() {
                    Some(Dialog::Config(d)) => (
                        self.config_blocks(d.screen(), d.loosens()),
                        d.firewall_step(),
                    ),
                    _ => (false, None),
                };
                if busy {
                    None
                } else {
                    let intent = self.vm.confirm_config(now);
                    match (intent, firewall) {
                        (Some(intent), Some(step)) => {
                            if let Some(id) = self.dispatch(intent, to) {
                                self.firewall_planned.insert(id, step);
                            }
                            return;
                        }
                        (intent, _) => intent,
                    }
                }
            }
            // The owner's retry on the network screen: the rule as the saved settings want it.
            UiAction::FirewallRetry => {
                if !self.firewall_busy
                    && let Some(view) = &self.config.network.page
                {
                    let s = &view.saved;
                    self.firewall_due = Some(if s.lan_access || s.external_access {
                        FirewallStep::Allow {
                            service_port: s.service_port,
                            pairing_port: s.pairing_port,
                        }
                    } else {
                        FirewallStep::Remove
                    });
                }
                None
            }
        };
        if let Some(intent) = intent {
            self.dispatch(intent, to);
        }
    }
}
