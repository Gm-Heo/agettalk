//! egui drawing. It only draws what `admin_view` decides, and reports the owner's input as
//! [`UiAction`]s, which [`crate::model::Model::act`] turns into view-model calls.

pub mod agent_icon;
pub mod audit;
pub mod browser_sites;
pub mod config;
pub mod config_dialog;
pub mod desktop_vm;
pub mod devices;
pub mod english;
pub mod grain;
pub mod help;
pub mod mcp;
pub mod motion;
pub mod pairing;
pub mod pick;
pub mod qr;
pub mod revoke;
mod risky;
pub mod schedule;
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

use admin_view::config::{ConfigList, ConfigScreen, ConfigTarget, Zeroizing};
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
    /// The Bridge switch turned off, or "저장 다시 시도": each click a new action.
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
    /// "방화벽 규칙 다시 맞추기…" on the network screen (Windows): the rule as the saved settings
    /// want it, through the one administrator prompt.
    FirewallRetry,
    /// "감지" or "미리보기" of one agent (`mcpDetect`, `mcpPreview`). **A read**: the daemon runs
    /// and writes nothing.
    ConfigRead(ConfigList),
    /// The one-time token window's close button: the token is dropped (and wiped).
    McpTokenClose,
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
    /// The AI chat screen's root folder "변경…" button.
    AiRootChange,
    /// The first agent's "정보 수정…" and "모델·실행 위치 변경…" buttons.
    AiAgentEdit,
    AiModelEdit,
    /// The model form's "MCP 사용" box.
    AiMcpOn,
    /// The first agent's "MCP 연결과 모델 목록…" button, and that step's save button.
    AiModelList,
    AiModelListSave,
    /// The MCP screen's first agent: "감지", "미리보기", "적용…", "제거…", "읽기 토큰 발급…".
    McpDetect,
    McpPreview,
    McpApply,
    McpRemove,
    McpTokenIssue,
    /// The first feature's switch button, and "검증 버전 추가…".
    McpFeature,
    McpVerifiedAdd,
    /// The one-time token window's copy and close buttons.
    McpTokenCopy,
    McpTokenClose,
    /// The "AI 예약" screen's first schedule: "일시정지…", "다시 시작…", "삭제…".
    SchedulePause,
    ScheduleResume,
    ScheduleDelete,
    AuditLoad,
    /// The desktop VM screen's idle time "저장…" button.
    DesktopIdleSave,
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
    /// The "데스크톱 VM" screen: its form and its background work.
    pub desktop_vm: crate::desktop_vm::VmPanel,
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
        desktop_vm: vm_panel,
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
            Screen::Warnings => warnings::draw(ui, model, now),
            Screen::Help => help::draw(ui, model),
            Screen::Network => {
                config::network(ui, config_ui, model, now, &mut frame);
                config::server_keys(ui, model, now, &mut frame);
            }
            Screen::Profiles => config::profiles(ui, config_ui, model, now, &mut frame),
            Screen::ExecProfiles => config::exec_profiles(ui, config_ui, model, now, &mut frame),
            Screen::AiChat => config::ai_chat(ui, config_ui, model, now, &mut frame),
            Screen::Mcp => mcp::draw(ui, config_ui, model, now, &mut frame),
            Screen::Schedules => schedule::draw(ui, model, now, &mut frame),
            Screen::BrowserSites => {
                browser_sites::draw(ui, &mut config_ui.browser_site, model, now, &mut frame)
            }
            Screen::DesktopVm => desktop_vm::draw(ui, vm_panel, model, now, &mut frame),
            Screen::SshKeys => config::ssh_keys(ui, config_ui, model, now, &mut frame),
            Screen::HostKeys => config::host_keys(ui, model, now, &mut frame),
            Screen::ApprovalKeys => config::approval_keys(ui, model, now, &mut frame),
            Screen::Rooms => config::rooms(ui, model, now, &mut frame),
            Screen::Activity => config::activity(ui, config_ui, model, now, &mut frame),
            Screen::Backup => config::backup(ui, config_ui, model, now, &mut frame),
        },
    );
    if shell.screen != Screen::Pairing {
        pairing_ui.clear();
    }
    // The Bridge switch turned off: the graceful shutdown, like any other owner action.
    if out.stop_bridge {
        frame.act(UiAction::Shutdown);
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
    // The one-time token window: drawn whatever the language and over any screen, so that the
    // only display of the value is not missed.
    if let Some(reveal) = &model.mcp_token {
        mcp::token_window(ui.ctx(), out.content_rect, reveal, &mut frame);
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
