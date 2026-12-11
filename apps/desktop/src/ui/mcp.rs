//! The MCP connection screen (P3g2; design `admin-gui.md` §3.15): each agent's connection to the
//! Bridge's MCP endpoint through its CLI's own config file, the feature switches, the port and
//! the CLI versions that the owner checked. Only drawing: `mcpStatus` is read when the screen
//! opens ([`crate::model::Model::config_reads`]), "감지" and "미리보기" are reads on the owner's
//! click ([`UiAction::ConfigRead`]), and every change is a [`UiAction::OpenConfig`] whose dialog
//! asks for the daemon's word. Every text is `admin_view::text`'s.
//!
//! **The manual guide is always there**: with every preview and every `mcpManual` answer, its
//! snippets with a copy button each. "적용…" is enabled only when the daemon said `autoApply`.
//!
//! **A `laneConfig` agent** (its lanes get the server at their launch, 2026-12-11) has no
//! "감지", "미리보기" or "적용…": only "AI 방에서 자동 연결", and an old entry left in its file
//! ("제거…" for the Bridge's own, the removal command for one added by hand). Decided by the
//! flag the daemon sends, never by the CLI's name.
//!
//! **The one-time token** ([`token_window`]) is drawn from [`crate::model::Model::mcp_token`]
//! only; closing the window drops it.

use std::time::Instant;

use admin_view::config::{ConfigList, ConfigScreen, ConfigTarget};
use admin_view::convert::ChangeOutcome;
use admin_view::mcp::{self as rules, FeatureState, TokenReveal};
use admin_view::text;
use bridge_admin::proto::{
    McpAdapter, McpAgentView, McpChange, McpConnection, McpGuide, McpPreviewView, McpStatusView,
    OkResult,
};
use eframe::egui::{Context, Grid, Rect, RichText, TextEdit, Ui};

use super::config::{ConfigUi, can_change, list_head, not_read, notes, open, results, same_run};
use super::{Frame, Probe, UiAction, risky, shell, theme};
use crate::model::{ActionKind, Model};
use crate::worker::control::ChangeReport;

pub fn draw(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    let screen = ConfigScreen::Mcp;
    // Detection, preview, apply and the guide only serve a CLI that still uses its config file
    // (not `laneConfig`): with none listed, they are not shown.
    let writes = model
        .config
        .mcp
        .page
        .as_ref()
        .is_none_or(|s| s.agents.as_slice().iter().any(|a| !a.lane_config));
    let notes_shown = if writes { text::MCP_NOTES.len() } else { 1 };
    for &note in &text::MCP_NOTES[..notes_shown] {
        theme::caption(ui, note);
    }
    ui.add_space(4.0);
    results(ui, model, screen, frame);
    manual_answer(ui, model);
    let list = &model.config.mcp;
    let omitted = list.page.as_ref().map_or(0, |s| s.omitted);
    list_head(ui, list, 0, screen, frame);
    if let Some(line) = text::mcp_omitted(omitted) {
        ui.label(theme::attention(ui, line).strong());
    }
    let fresh = same_run(model, list);
    notes(ui, model, screen, fresh || list.page.is_none(), true);
    let Some(status) = &list.page else {
        not_read(ui, model, list);
        return;
    };
    if rules::server_off(status) {
        ui.label(theme::attention(ui, text::MCP_SERVER_OFF_NOTE).strong());
    }
    // Rows of another run: greyed out, no dialog (the view-model refuses it too).
    let change = fresh && can_change(model, now, screen);
    let locked = model.vm.config_locked();
    agents(ui, status, model, change, locked, frame);
    if writes {
        detected(ui, model);
        preview(ui, status, model, change, locked, frame);
    }
    features(ui, status, model, change, locked, frame);
    port(ui, state, status, model, change, locked, frame);
    verified(ui, state, status, model, change, locked, frame);
}

/// The newest change of the screen was answered `mcpManual`: its guide, under its result line.
fn manual_answer(ui: &mut Ui, model: &Model) {
    let Some(record) = model.action(ActionKind::Config(ConfigScreen::Mcp)) else {
        return;
    };
    if let Some(ChangeReport::Change(
        ChangeOutcome::Answered {
            ok: OkResult::McpManual(m),
            ..
        },
        _,
    )) = &record.report
    {
        theme::card(ui, |ui| guide(ui, &m.guide));
    }
}

fn agents(
    ui: &mut Ui,
    status: &McpStatusView,
    model: &Model,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let run = model.config.mcp.instance;
    let reading = model.config.mcp_detect.waiting || model.config.mcp_preview.waiting;
    theme::section(ui, text::MCP_AGENTS_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let items = status.agents.as_slice();
        if items.is_empty() {
            ui.weak(text::MCP_AGENTS_EMPTY);
            return;
        }
        // The table: data only, so that it stays narrow.
        Grid::new("mcp-agents")
            .num_columns(text::MCP_COLUMNS.len())
            .striped(true)
            .spacing([14.0, 8.0])
            .show(ui, |ui| {
                for head in text::MCP_COLUMNS {
                    theme::caption(ui, head);
                }
                ui.end_row();
                for agent in items {
                    for cell in text::mcp_agent_cells(agent) {
                        ui.label(cell);
                    }
                    ui.end_row();
                }
            });
        // Each agent's file and buttons, below the table (wrapped to the window's width).
        for (i, agent) in items.iter().enumerate() {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.label(RichText::new(text::mcp_agent_title(agent)).strong());
                ui.weak(text::safe_name(agent.target_file.as_str()));
                if agent.lane_config {
                    lane_agent(ui, agent, i == 0, run, change, locked, frame);
                } else {
                    ui.horizontal_wrapped(|ui| {
                        agent_buttons(ui, agent, i == 0, run, reading, change, locked, frame);
                    });
                }
            });
        }
    });
}

#[allow(clippy::too_many_arguments, reason = "one row's state, drawn in place")]
fn agent_buttons(
    ui: &mut Ui,
    agent: &McpAgentView,
    first: bool,
    run: Option<bridge_admin::proto::InstanceId>,
    reading: bool,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    // Reads: never a change, so not held back by the lock or an unsettled change.
    let detect = ui.add_enabled(!reading, theme::button(text::MCP_DETECT_BUTTON));
    let preview = ui.add_enabled(!reading, theme::button(text::MCP_PREVIEW_BUTTON));
    if detect.clicked() {
        frame.act(UiAction::ConfigRead(ConfigList::McpDetect {
            profile_id: agent.profile_id.clone(),
        }));
    }
    if preview.clicked() {
        frame.act(UiAction::ConfigRead(ConfigList::McpPreview {
            profile_id: agent.profile_id.clone(),
        }));
    }
    // Changes: each through its dialog. Removing, restoring and revoking only narrow.
    remove_button(ui, agent, first, run, change, frame);
    if ui
        .add_enabled(change, theme::button(text::MCP_RESTORE_BUTTON))
        .clicked()
    {
        open(frame, ConfigTarget::mcp_restore(agent, run));
    }
    token_button(ui, agent, first, run, change, locked, frame);
    if first {
        frame.probe(Probe::McpDetect, &detect);
        frame.probe(Probe::McpPreview, &preview);
    }
}

/// A CLI whose lanes get the server at their launch (`laneConfig`): nothing to detect, preview
/// or apply. Only its connection line, and an old `agettalk` entry left in its file: "제거…"
/// for the Bridge's own, the removal command for one added by hand.
fn lane_agent(
    ui: &mut Ui,
    agent: &McpAgentView,
    first: bool,
    run: Option<bridge_admin::proto::InstanceId>,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let leftover = matches!(
        agent.connection,
        McpConnection::Auto | McpConnection::Manual
    );
    ui.label(if leftover {
        text::MCP_LANE_CONNECTED
    } else {
        text::mcp_lane_connection(agent.connection)
    });
    if leftover {
        ui.label(theme::attention(ui, text::MCP_LANE_LEFTOVER).strong());
    }
    if agent.connection == McpConnection::Manual {
        ui.weak(text::MCP_LANE_REMOVE_BY_HAND);
        snippet(ui, text::mcp_lane_remove_command(agent.adapter));
    }
    ui.horizontal_wrapped(|ui| {
        if agent.connection == McpConnection::Auto {
            remove_button(ui, agent, first, run, change, frame);
        }
        // The read-only token is for a session outside the AI rooms, set by hand.
        token_button(ui, agent, first, run, change, locked, frame);
    });
}

/// "제거…": only the entry the Bridge wrote (only narrows: allowed during the lock).
fn remove_button(
    ui: &mut Ui,
    agent: &McpAgentView,
    first: bool,
    run: Option<bridge_admin::proto::InstanceId>,
    change: bool,
    frame: &mut Frame,
) {
    let remove = ConfigTarget::mcp_remove(agent, run);
    let r = ui.add_enabled(
        change && remove.is_ok(),
        theme::button(text::MCP_REMOVE_BUTTON),
    );
    let r = match &remove {
        Err(why) => r.on_disabled_hover_text(*why),
        Ok(_) => r,
    };
    if first {
        frame.probe(Probe::McpRemove, &r);
    }
    if r.clicked()
        && let Ok(target) = remove
    {
        open(frame, target);
    }
}

/// "읽기 토큰 발급…" (not during the lock), or "토큰 폐기…" when the agent has one.
fn token_button(
    ui: &mut Ui,
    agent: &McpAgentView,
    first: bool,
    run: Option<bridge_admin::proto::InstanceId>,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let token = if agent.static_token {
        let revoke = ConfigTarget::mcp_token_revoke(agent, run);
        let r = ui.add_enabled(
            change && revoke.is_ok(),
            theme::button(text::MCP_TOKEN_REVOKE_BUTTON),
        );
        if r.clicked()
            && let Ok(target) = revoke
        {
            open(frame, target);
        }
        r
    } else {
        let issue = ConfigTarget::mcp_token_issue(agent, run);
        let r = ui.add_enabled(
            change && !locked && issue.is_ok(),
            theme::button(text::MCP_TOKEN_ISSUE_BUTTON),
        );
        if r.clicked()
            && let Ok(target) = issue
        {
            open(frame, target);
        }
        r
    };
    if first {
        frame.probe(Probe::McpTokenIssue, &token);
    }
}

/// The newest detection (nothing was run).
fn detected(ui: &mut Ui, model: &Model) {
    let list = &model.config.mcp_detect;
    if list.page.is_none() && list.problem.is_none() && !list.waiting {
        return;
    }
    theme::section(ui, text::MCP_DETECT_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        if list.waiting {
            ui.weak(text::CONFIG_LOADING);
        }
        if let Some(d) = &list.page {
            ui.label(RichText::new(text::safe_name(d.profile_id.as_str())).monospace());
            for line in text::mcp_detected_lines(d) {
                if line.starts_with('▲') {
                    ui.label(theme::attention(ui, line));
                } else {
                    ui.weak(line);
                }
            }
        }
    });
}

/// The newest preview: what applying would write, "적용…" when the daemon allows it, and the
/// manual guide, always.
fn preview(
    ui: &mut Ui,
    status: &McpStatusView,
    model: &Model,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let list = &model.config.mcp_preview;
    theme::section(ui, text::MCP_PREVIEW_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::MCP_GUIDE_ALWAYS);
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        if list.waiting {
            ui.weak(text::CONFIG_LOADING);
        }
        let Some(p) = &list.page else {
            ui.weak(text::MCP_PREVIEW_NONE);
            return;
        };
        let agent = status
            .agents
            .as_slice()
            .iter()
            .find(|a| a.profile_id == p.profile_id);
        if let Some(agent) = agent {
            ui.label(theme::section_title(&text::mcp_agent_title(agent)));
        }
        for line in text::mcp_preview_lines(p) {
            ui.weak(line);
        }
        if let Some(plan) = &p.plan {
            ui.label(text::MCP_DIFF_LABEL);
            snippet(ui, plan.diff_text.as_str());
        }
        apply_button(ui, agent, p, list.instance, change, locked, frame);
        theme::card(ui, |ui| guide(ui, &p.guide));
    });
}

fn apply_button(
    ui: &mut Ui,
    agent: Option<&McpAgentView>,
    p: &McpPreviewView,
    run: Option<bridge_admin::proto::InstanceId>,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let target = match agent {
        Some(agent) => ConfigTarget::mcp_apply(agent, p, run),
        None => Err(text::MCP_PREVIEW_OTHER_AGENT),
    };
    let unchanged = p
        .plan
        .as_ref()
        .is_some_and(|plan| plan.change == McpChange::Unchanged);
    if !p.auto_apply {
        ui.label(theme::attention(ui, text::MCP_APPLY_OFF_WHY));
    } else if unchanged {
        ui.weak(text::MCP_APPLY_UNCHANGED);
    }
    let r = ui.add_enabled(
        change && !locked && target.is_ok(),
        theme::primary(ui, text::MCP_APPLY_BUTTON),
    );
    frame.probe(Probe::McpApply, &r);
    if r.clicked()
        && let Ok(target) = target
    {
        open(frame, target);
    }
}

/// The manual guide: its label, then each step's title and snippet with a copy button. Never
/// run by the Bridge.
fn guide(ui: &mut Ui, g: &McpGuide) {
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.label(theme::section_title(text::MCP_MANUAL_TITLE));
    ui.weak(text::mcp_guide_label(g));
    for (i, step) in g.steps.as_slice().iter().enumerate() {
        ui.label(format!(
            "{}. {}",
            i + 1,
            text::safe_name(step.title.as_str())
        ));
        snippet(ui, step.snippet.as_str());
    }
}

/// A snippet from the daemon, shown safe and copied as sent (it is the text to paste).
fn snippet(ui: &mut Ui, raw: &str) {
    theme::card(ui, |ui| {
        ui.label(RichText::new(text::safe_lines(raw)).monospace());
        if ui.add(theme::button(text::MCP_COPY_BUTTON)).clicked() {
            ui.ctx().copy_text(raw.to_owned());
        }
    });
}

fn features(
    ui: &mut Ui,
    status: &McpStatusView,
    model: &Model,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let run = model.config.mcp.instance;
    theme::section(ui, text::MCP_FEATURES_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::MCP_FEATURES_NOTE);
        for (i, v) in status.features.as_slice().iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                let state = rules::feature_state(v);
                let line = text::mcp_feature_line(v);
                match state {
                    FeatureState::NotBuilt => {
                        ui.weak(line);
                        ui.weak(text::MCP_FEATURE_NOT_BUILT);
                    }
                    _ => {
                        ui.label(line);
                    }
                }
                let on = !v.owner_on;
                let target = ConfigTarget::mcp_feature_set(status, v.feature, on, run);
                let label = if on {
                    text::MCP_FEATURE_ON_BUTTON
                } else {
                    text::MCP_FEATURE_OFF_BUTTON
                };
                // Turning on loosens: not during the lock. Not built: never on.
                let enabled = change && target.is_ok() && !(on && locked);
                let r = ui.add_enabled(enabled, theme::button(label));
                if i == 0 {
                    frame.probe(Probe::McpFeature, &r);
                }
                if r.clicked()
                    && let Ok(target) = target
                {
                    open(frame, target);
                }
            });
        }
    });
}

fn port(
    ui: &mut Ui,
    state: &mut ConfigUi,
    status: &McpStatusView,
    model: &Model,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let run = model.config.mcp.instance;
    theme::section(ui, text::MCP_PORT_SECTION, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.label(text::mcp_port_current(
            rules::port_shown(status),
            status.port_saved,
        ));
        ui.weak(text::MCP_PORT_NOTE);
        theme::row(ui, text::MCP_PORT_LABEL, |ui| {
            ui.add(
                TextEdit::singleline(&mut state.mcp_port)
                    .hint_text(bridge_admin::proto::MCP_DEFAULT_PORT.to_string())
                    .desired_width(100.0),
            );
        });
        let checked = ConfigTarget::mcp_port_set(&state.mcp_port, status, run);
        if let (Err(problem), false) = (&checked, state.mcp_port.trim().is_empty()) {
            ui.label(theme::attention(ui, format!("▲ {problem}")));
        }
        if ui
            .add_enabled(
                change && !locked && checked.is_ok(),
                theme::button(text::MCP_PORT_BUTTON),
            )
            .clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
    });
}

fn verified(
    ui: &mut Ui,
    state: &mut ConfigUi,
    status: &McpStatusView,
    model: &Model,
    change: bool,
    locked: bool,
    frame: &mut Frame,
) {
    let run = model.config.mcp.instance;
    theme::section(ui, text::MCP_VERIFIED_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        // Said where a version is marked, every time.
        ui.label(theme::attention(ui, text::MCP_VERIFIED_ONLY_TRIED).strong());
        let items = status.verified.as_slice();
        if items.is_empty() {
            ui.weak(text::MCP_VERIFIED_EMPTY);
        }
        for v in items {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        text::mcp_adapter_name(v.adapter),
                        text::safe_name(v.version.as_str())
                    ))
                    .monospace(),
                );
                // Removing only narrows: allowed during the lock.
                if ui
                    .add_enabled(change, theme::button(text::MCP_VERIFIED_REMOVE_BUTTON))
                    .clicked()
                {
                    open(frame, ConfigTarget::mcp_verified_remove(v, status, run));
                }
            });
        }
        ui.add_space(4.0);
        let adapter = state.mcp_adapter.unwrap_or(McpAdapter::ALL[0]);
        theme::row(ui, text::MCP_ADAPTER_LABEL, |ui| {
            ui.horizontal_wrapped(|ui| {
                for a in McpAdapter::ALL {
                    if ui
                        .radio(adapter == *a, text::mcp_adapter_name(*a))
                        .clicked()
                    {
                        state.mcp_adapter = Some(*a);
                    }
                }
            });
        });
        theme::row(ui, text::MCP_VERSION_LABEL, |ui| {
            ui.add(
                TextEdit::singleline(&mut state.mcp_version)
                    .hint_text("1.0.50")
                    .desired_width(160.0),
            );
        });
        let checked = ConfigTarget::mcp_verified_add(adapter, &state.mcp_version, status, run);
        if let (Err(problem), false) = (&checked, state.mcp_version.trim().is_empty()) {
            ui.label(theme::attention(ui, format!("▲ {problem}")));
        }
        let r = ui.add_enabled(
            change && !locked && checked.is_ok(),
            theme::primary(ui, text::MCP_VERIFIED_ADD_BUTTON),
        );
        frame.probe(Probe::McpVerifiedAdd, &r);
        if r.clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
    });
}

/// The one-time window of a static read-only token: the value, a copy button and the close
/// button. Nothing else draws the value; closing drops it.
pub fn token_window(ctx: &Context, content: Rect, reveal: &TokenReveal, frame: &mut Frame) {
    shell::dialog(
        ctx,
        content,
        "mcp-token",
        text::MCP_TOKEN_WINDOW_TITLE,
        |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.label(theme::section_title(&reveal.agent()));
            for line in text::MCP_TOKEN_WINDOW_LINES {
                ui.label(theme::attention(ui, line).strong());
            }
            ui.add(egui_value(reveal.value()));
            theme::caption(ui, text::MCP_COPY_NOTE);
            ui.horizontal(|ui| {
                let copy = ui.add(theme::button(text::MCP_TOKEN_COPY));
                frame.probe(Probe::McpTokenCopy, &copy);
                if risky::clicked(ui, &copy) {
                    ui.ctx().copy_text(reveal.value().to_owned());
                }
                ui.add_space(40.0);
                let close = ui.add(theme::primary(ui, text::MCP_TOKEN_CLOSE));
                frame.probe(Probe::McpTokenClose, &close);
                if risky::clicked(ui, &close) {
                    frame.act(UiAction::McpTokenClose);
                }
            });
        },
    );
}

/// The value as selectable monospace text (no text field: nothing keeps an undo copy of it).
fn egui_value(value: &str) -> eframe::egui::Label {
    eframe::egui::Label::new(RichText::new(value).monospace().size(15.0)).selectable(true)
}
