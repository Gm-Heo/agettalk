//! egui drawing. It only draws what `admin_view` decides, and reports the owner's input as
//! [`UiAction`]s, which [`crate::model::Model::act`] turns into view-model calls.

pub mod audit;
pub mod config;
pub mod config_dialog;
pub mod devices;
pub mod english;
pub mod grain;
pub mod help;
pub mod motion;
pub mod pairing;
pub mod qr;
pub mod revoke;
mod risky;
#[cfg(test)]
mod screen_tests;
pub mod shell;
pub mod shutdown;
pub mod status;
#[cfg(test)]
mod tests;
pub mod theme;
pub mod unlock;
pub mod warnings;

use std::collections::HashMap;
use std::time::Instant;

use admin_view::config::{ConfigScreen, ConfigTarget, Zeroizing};
use admin_view::dialog::Dialog;
use admin_view::text;
use bridge_admin::proto::{DeviceId, SessionId};
use eframe::egui::{Id, Rect, Response, Ui};

use crate::fonts::Lang;
use crate::model::{ActionKind, ActionRecord, Model};
use crate::worker::control::{ChangeReport, WorkerRefusal};
use shell::{Screen, ShellOutput, ShellState, ShellView};

/// One owner input. Only [`Model::act`] turns it into a view-model call, at most one intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    OpenUnlock,
    SetUnlockChecked(bool),
    ConfirmUnlock,
    /// Bound to this full ID, not to a row.
    OpenRevoke {
        device_id: DeviceId,
        fingerprint: Option<String>,
    },
    ConfirmRevoke,
    /// Cancel or Esc in a risky dialog.
    CancelDialog,
    LoadAudit,
    DevicesMore,
    DevicesReload,
    /// Ask for the QR of the `open` session again (a read).
    QrAgain,
    StartPairing,
    CancelPairing,
    SetPairingChecked(bool),
    ApprovePairing,
    RejectPairing,
    /// "Bridge 종료(정상)" or "저장 다시 시도": each click a new action.
    Shutdown,
    OpenForce,
    SetForceTyped(String),
    ConfirmForce,
    /// "확인 후 종료…": opens the dialog for the newest reply's offer.
    OpenAbandon,
    SetAbandonTyped(String),
    ConfirmAbandon,
    /// Read the lists of an SSH/DB configuration screen again (a read).
    ConfigReload(ConfigScreen),
    /// Opens the dialog of one configuration change. Sends nothing.
    OpenConfig(Box<ConfigTarget>),
    /// What the owner typed into field `n` of the configuration dialog. Wiped when dropped:
    /// one of them is the phone's approval code.
    SetConfigTyped(usize, Zeroizing<String>),
    /// The configuration dialog's button.
    ConfirmConfig,
}

/// Widgets that the frame tests look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Probe {
    UnlockOpen,
    UnlockCheck,
    UnlockConfirm,
    UnlockCancel,
    RevokeOpen,
    RevokeConfirm,
    RevokeCancel,
    PairingCheck,
    PairingApprove,
    PairingReject,
    ForceOpen,
    ForceInput,
    ForceConfirm,
    ForceCancel,
    /// The "확인 후 종료…" button.
    Abandon,
    AbandonInput,
    AbandonConfirm,
    AbandonCancel,
    /// The configuration dialog's first input, button and cancel.
    ConfigInput,
    ConfigConfirm,
    ConfigCancel,
    /// The first row's change button on a configuration screen (rooms: "지우기…").
    ConfigRow,
    /// The first AI CLI profile's "폴더 이름…" button.
    ExecLabels,
    AuditLoad,
    Shutdown,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code, reason = "read by the frame tests")]
pub struct Probed {
    pub id: Id,
    pub rect: Rect,
    pub enabled: bool,
}

/// What one frame of screens and dialogs reported.
#[derive(Debug, Default)]
pub struct Frame {
    pub actions: Vec<UiAction>,
    pub probes: HashMap<Probe, Probed>,
    /// This frame drew the six pairing values: the approval delay starts from the first one.
    pub pairing_drawn: bool,
    /// The kinds of action whose results this frame drew.
    pub results_drawn: Vec<ActionKind>,
    /// This frame drew the configuration dialog: one with nothing to type arms from the first.
    pub config_drawn: bool,
}

impl Frame {
    pub fn act(&mut self, action: UiAction) {
        self.actions.push(action);
    }

    pub fn probe(&mut self, probe: Probe, r: &Response) {
        self.probes.insert(
            probe,
            Probed {
                id: r.id,
                rect: r.rect,
                enabled: r.enabled(),
            },
        );
    }
}

/// The UI's own state across frames.
#[derive(Default)]
pub struct UiState {
    pub shell: ShellState,
    pub pairing: pairing::PairingUi,
    /// The profile form and the key import fields. Editing them changes nothing.
    pub config: config::ConfigUi,
}

/// One whole frame: the shell, the selected screen through `shell::content`, then the open
/// risky dialog through `shell::dialog` (never `egui::Modal`, so the lock stays usable).
/// `on_lock` sends the lock as soon as the shell knows of a press (see [`shell::draw`]).
pub fn draw(
    ui: &mut Ui,
    state: &mut UiState,
    model: &Model,
    view: &ShellView<'_>,
    now: Instant,
    on_lock: &mut dyn FnMut(),
) -> (ShellOutput, Frame) {
    let mut frame = Frame::default();
    let UiState {
        shell,
        pairing: pairing_ui,
        config: config_ui,
    } = state;
    let out = shell::draw(
        ui,
        shell,
        &model.vm,
        view,
        now,
        on_lock,
        &mut |ui, screen| match screen {
            Screen::Status => status::draw(ui, model, now, &mut frame),
            Screen::Devices => devices::draw(ui, model, now, &mut frame),
            Screen::Pairing => pairing::draw(ui, pairing_ui, model, now, &mut frame),
            Screen::Audit => audit::draw(ui, model, now, &mut frame),
            Screen::Shutdown => shutdown::draw(ui, model, now, &mut frame),
            Screen::Warnings => warnings::draw(ui, model, now),
            Screen::Help => help::draw(ui, model),
            Screen::Network => config::network(ui, config_ui, model, now, &mut frame),
            Screen::Profiles => config::profiles(ui, config_ui, model, now, &mut frame),
            Screen::ExecProfiles => config::exec_profiles(ui, config_ui, model, now, &mut frame),
            Screen::SshKeys => config::ssh_keys(ui, config_ui, model, now, &mut frame),
            Screen::HostKeys => config::host_keys(ui, model, now, &mut frame),
            Screen::ApprovalKeys => config::approval_keys(ui, model, now, &mut frame),
            Screen::Rooms => config::rooms(ui, model, now, &mut frame),
        },
    );
    if shell.screen != Screen::Pairing {
        pairing_ui.clear();
    }
    if view.lang == Lang::Korean {
        let ctx = ui.ctx().clone();
        match model.vm.dialog() {
            Some(Dialog::Unlock(d)) => {
                unlock::draw(&ctx, out.content_rect, &model.vm, d, now, &mut frame)
            }
            Some(Dialog::Revoke(d)) => {
                revoke::draw(&ctx, out.content_rect, &model.vm, d, now, &mut frame)
            }
            Some(Dialog::Force(d)) => shutdown::force_dialog(
                &ctx,
                out.content_rect,
                &shutdown::ForceParts::of(d, now),
                &mut frame,
            ),
            Some(Dialog::Abandon(d)) => shutdown::abandon_dialog(
                &ctx,
                out.content_rect,
                &shutdown::AbandonParts::of(d, now),
                &mut frame,
            ),
            Some(Dialog::Config(d)) => {
                config_dialog::draw(&ctx, out.content_rect, &model.vm, d, now, &mut frame)
            }
            None => {}
        }
    }
    // The fields of a configuration dialog that is gone: egui forgets them (undo included).
    let open = match model.vm.dialog() {
        Some(Dialog::Config(d)) => Some(d),
        _ => None,
    };
    config_dialog::forget_fields(ui.ctx(), &mut config_ui.drawn_fields, open);
    (out, frame)
}

/// The result of one owner action, as the screens show it.
pub fn result_lines(record: &ActionRecord) -> Vec<String> {
    let mut out = vec![match &record.report {
        None => text::SENDING.to_owned(),
        Some(ChangeReport::NotSent(why)) => text::worker_not_sent(match why {
            WorkerRefusal::NoSession => text::NO_SESSION,
            WorkerRefusal::OtherRun => text::OTHER_RUN,
            WorkerRefusal::Unbuildable => text::UNBUILDABLE,
        }),
        Some(ChangeReport::Change(outcome, _)) => text::change_outcome(outcome),
        Some(ChangeReport::Force(outcome, _)) => text::force_outcome(outcome),
        Some(ChangeReport::Abandon(outcome, _)) => text::abandon_outcome(outcome),
        Some(ChangeReport::Stop(result)) => text::stop_result(result),
    }];
    if let Some(status) = &record.operation {
        out.push(text::operation_status(status));
    }
    out
}

/// The earlier actions of `kind` that are still kept (no result yet, unconfirmed, or a result
/// not drawn yet), newest first, each line marked "이전 요청". Records that this frame drew
/// the results of `kind`.
pub fn earlier_results(ui: &mut Ui, model: &Model, kind: ActionKind, frame: &mut Frame) {
    frame.results_drawn.push(kind);
    for record in model.earlier(kind) {
        for line in result_lines(record) {
            ui.weak(text::earlier_request(&line));
        }
    }
}

/// A short session ID for a heading. The full one is shown with the approval.
pub fn short_session(id: SessionId) -> String {
    text::short_id(&id.to_string())
}
