//! Shutdown (design section 3.6): the graceful shutdown and "저장 다시 시도" (each click a new
//! action), the forced shutdown dialog, and "확인 후 종료" (`shutdownAbandon`, slice G7).
//!
//! The forced shutdown dialog shows all seven parts that `ForceScreenRecorder` took, asks for
//! `FORCE <4 digits>`, and its button follows `admin_view::force::confirm_allowed`. The
//! view-model checks the shown state against the shared log for every state and once more at
//! the click, and closes the dialog when it has changed.
//!
//! "확인 후 종료" is only offered when the newest `snapshot` reply's `abandon_warning()` was `Ok`
//! (`AppVm::abandon_allowed`): never with anything unsaved. Its dialog shows the three risks,
//! why the shutdown is stuck (or that the state can't be read) and what was observed, asks for
//! `ABANDON <4 digits>`, and follows `admin_view::abandon::confirm_allowed`. Each click is one
//! action, sent once.

use std::time::Instant;

use admin_view::abandon::{AbandonDialog, AbandonScreenRecorder};
use admin_view::actions::{ConnState, UserAction};
use admin_view::convert::AbandonOutcome;
use admin_view::exit::ExitKnowledge;
use admin_view::force::{ForceDialog, ForceScreenRecorder, confirm_allowed};
use admin_view::status::{RunningLine, UnsavedLine};
use admin_view::text;
use bridge_admin::proto::{SavingStopped, ShutdownMeaning};
use eframe::egui::{Context, Rect, ScrollArea, TextEdit, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines, risky, shell, theme};
use crate::model::{ActionKind, ChildExit, Model};
use crate::worker::control::ChangeReport;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let vm = &model.vm;
    let status = vm.status(now);
    let conn = vm.conn_state(now);
    let no_dialog = vm.dialog().is_none();

    theme::card(ui, |ui| {
        let r = ui.add_enabled(
            vm.allowed(UserAction::ShutdownGraceful, now),
            theme::button(text::SHUTDOWN_BUTTON),
        );
        frame.probe(Probe::Shutdown, &r);
        if r.clicked() {
            frame.act(UiAction::Shutdown);
        }
        ui.label(format!("→ {}", text::SHUTDOWN_NOTE));
        theme::caption(ui, text::LOGOFF_NOTE);
    });

    theme::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 10.0;
        ui.label(format!(
            "단계: {}",
            status
                .shutdown
                .map_or(text::UNKNOWN, text::shutdown_meaning)
        ));
        ui.label(format!(
            "저장 안 된 차단·폐기: {}",
            text::unsaved_line(&status.unsaved)
        ));
        ui.label(text::blockers(status.blockers.as_deref()));
        match &status.running {
            Some(list) if !list.is_empty() => {
                let names: Vec<String> = list
                    .iter()
                    .map(|RunningLine { kind, count }| {
                        format!(
                            "{} {}",
                            text::operation_kind(*kind),
                            text::running_count(*count)
                        )
                    })
                    .collect();
                ui.label(format!("실행 중인 작업: {}", names.join(", ")))
            }
            Some(_) => ui.label("실행 중인 작업: 보고된 것 없음"),
            None => ui.label(format!("실행 중인 작업: {}", text::UNKNOWN)),
        };
        let unsaved_left = match status.unsaved {
            UnsavedLine::Known {
                locks, revocations, ..
            } => locks + revocations > 0,
            UnsavedLine::Unknown | UnsavedLine::NoDetails { .. } => false,
        };
        if conn == ConnState::ShuttingDown && unsaved_left {
            ui.label(theme::attention(ui, text::STOP_BLOCKED).strong());
        }
    });

    let retry = conn == ConnState::ShuttingDown;
    let force = model.force_warning.is_some();
    let abandon = vm.abandon_allowed(now);
    let wait = vm.abandon_wait(now);
    if retry || force || abandon || wait.is_some() {
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if retry {
                    if vm.retry_shown(UserAction::ShutdownRetry) {
                        if ui
                            .add_enabled(
                                vm.allowed(UserAction::ShutdownRetry, now),
                                theme::button(text::RETRY_BUTTON),
                            )
                            .clicked()
                        {
                            frame.act(UiAction::Shutdown);
                        }
                    } else {
                        ui.label(text::RETRY_USELESS);
                    }
                }
                // Only for a reply whose state can be forced.
                if force {
                    let r = ui.add_enabled(
                        vm.allowed(UserAction::ForceShutdown, now) && no_dialog,
                        theme::danger(ui, text::FORCE_BUTTON),
                    );
                    frame.probe(Probe::ForceOpen, &r);
                    if r.clicked() {
                        frame.act(UiAction::OpenForce);
                    }
                }
                // Only for a reply that offers it (`Reply::abandon_warning`): nothing unsaved, a
                // shutdown that can't finish by itself, or a daemon that can't read its own state.
                if abandon {
                    let r = ui.add_enabled(no_dialog, theme::danger(ui, text::ABANDON_BUTTON));
                    frame.probe(Probe::Abandon, &r);
                    if r.clicked() {
                        frame.act(UiAction::OpenAbandon);
                    }
                }
            });
            // A33: the store's close counts as stuck only after 30 s. Until then, say how long is
            // left (the same rule as the offer above).
            if let Some(left) = wait {
                ui.weak(text::abandon_wait(left));
            }
        });
    }

    for (kind, title) in [
        (ActionKind::Shutdown, "마지막 종료 요청"),
        (ActionKind::Force, "마지막 강제 종료 요청"),
        (ActionKind::Abandon, "마지막 확인 후 종료 요청"),
    ] {
        if let Some(record) = model.action(kind) {
            theme::section(ui, title, |ui| {
                for line in result_lines(record) {
                    ui.label(line);
                }
                earlier_results(ui, model, kind, frame);
                if matches!(kind, ActionKind::Force | ActionKind::Abandon) {
                    // The real code when this window started that run and saw it end. Otherwise
                    // the code it expects; a committed abandon is 5 even when the state can't be
                    // read.
                    let committed_abandon = matches!(
                        &record.report,
                        Some(ChangeReport::Abandon(AbandonOutcome::Committed { .. }, _))
                    );
                    let expected = if committed_abandon {
                        ShutdownMeaning::Abandoned.daemon_exit_code()
                    } else {
                        vm.last_state()
                            .and_then(|l| l.state.shutdown_meaning().daemon_exit_code())
                    };
                    let knowledge = match ChildExit::known_for(
                        model.child_exit.as_ref(),
                        vm.last_state().map(|l| l.instance_id),
                    ) {
                        Some(exit) => ExitKnowledge::Known(exit),
                        None => ExitKnowledge::NotLaunched { expected },
                    };
                    ui.strong(format!("종료 코드: {}", text::exit_knowledge(knowledge)));
                }
            });
        }
    }
}

/// What the forced shutdown dialog draws. From the view-model's dialog in the app; built by
/// hand in the frame tests, because only a session's reply can make a `ForceWarning`.
pub struct ForceParts<'a> {
    pub screen: &'a ForceScreenRecorder,
    pub phrase: &'a str,
    pub typed: &'a str,
    pub open: bool,
    /// How old the "참고" part is.
    pub observed_age: u64,
}

impl<'a> ForceParts<'a> {
    pub fn of(d: &'a ForceDialog, now: Instant) -> Self {
        ForceParts {
            screen: d.screen(),
            phrase: d.phrase(),
            typed: d.typed(),
            open: d.is_open(),
            observed_age: d
                .screen()
                .observed
                .as_ref()
                .map_or(0, |(_, at)| now.saturating_duration_since(*at).as_secs()),
        }
    }
}

pub fn force_dialog(ctx: &Context, content: Rect, parts: &ForceParts<'_>, frame: &mut Frame) {
    shell::dialog(ctx, content, "force", text::FORCE_TITLE, |ui| {
        if risky::escape(ui) {
            frame.act(UiAction::CancelDialog);
        }
        ScrollArea::vertical()
            .max_height((content.height() - 240.0).max(48.0))
            .show(ui, |ui| force_parts(ui, parts.screen, parts.observed_age));
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(format!("{} {}", text::FORCE_TYPE, parts.phrase));
            let mut typed = parts.typed.to_owned();
            let r = ui.add(TextEdit::singleline(&mut typed).desired_width(140.0));
            frame.probe(Probe::ForceInput, &r);
            if typed != parts.typed {
                frame.act(UiAction::SetForceTyped(typed));
            }
        });
        theme::caption(ui, text::DIALOG_KEYS);
        ui.horizontal(|ui| {
            let cancel = ui.add(theme::button(text::CANCEL));
            frame.probe(Probe::ForceCancel, &cancel);
            if risky::clicked(ui, &cancel) {
                frame.act(UiAction::CancelDialog);
            }
            ui.add_space(40.0);
            let enabled = confirm_allowed(parts.open, parts.screen, parts.phrase, parts.typed);
            let confirm = ui.add_enabled(enabled, theme::danger(ui, text::FORCE_CONFIRM));
            frame.probe(Probe::ForceConfirm, &confirm);
            if risky::clicked(ui, &confirm) {
                frame.act(UiAction::ConfirmForce);
            }
        });
    });
}

/// The seven parts, each also when it is empty or unknown.
fn force_parts(ui: &mut Ui, s: &ForceScreenRecorder, observed_age: u64) {
    // 1. The risks.
    for risk in &s.risks {
        ui.label(theme::risk(ui, text::force_risk(*risk)).strong());
    }
    // 2. Counts.
    let omitted = s.items.as_ref().map_or(0, |(_, n)| *n);
    ui.label(match &s.counts {
        Some(c) => text::unsaved_line(&UnsavedLine::Known {
            locks: c.locks(),
            revocations: c.revocations(),
            pending: c.pending(),
            not_saved: c.not_saved(),
            unknown: c.unknown(),
            omitted,
        }),
        None => text::UNKNOWN.to_owned(),
    });
    // 3. Items (at most 50, and how many more).
    match &s.items {
        Some((items, omitted)) => {
            for item in items {
                let device = item.device_id().map_or(String::new(), |d| format!(" {d}"));
                ui.label(format!(
                    "• {}{device} · {}",
                    text::unsaved_kind(item.kind()),
                    text::unsaved_state(item.state())
                ));
            }
            if let Some(more) = text::force_items_omitted(*omitted) {
                ui.label(more);
            }
        }
        None => {
            ui.label(format!("항목: {}", text::UNKNOWN));
        }
    }
    // 4. Running operations.
    match &s.running {
        Some(list) if !list.is_empty() => {
            for r in list {
                ui.label(format!(
                    "실행 중: {} {}",
                    text::operation_kind(r.kind()),
                    text::running_count(r.count())
                ));
            }
        }
        Some(_) => {
            ui.label("실행 중인 작업: 보고된 것 없음");
        }
        None => {
            ui.label(format!("실행 중인 작업: {}", text::UNKNOWN));
        }
    }
    // 5. Saving.
    ui.label(text::saving_stopped(
        s.saving.unwrap_or(SavingStopped::Unknown),
    ));
    // 6. What the owner confirms.
    if let Some(c) = &s.concerns {
        ui.label(format!(
            "{} {}",
            text::FORCE_CONFIRMED_PARTS,
            text::concerns(c).join(" · ")
        ));
    }
    // 7. Apart, not confirmed: what was observed, and when.
    if let Some((observed, _)) = &s.observed {
        for line in text::force_observed(observed.as_ref(), observed_age) {
            ui.weak(line);
        }
    }
}

/// What the "확인 후 종료" dialog draws. From the view-model's dialog in the app; built by hand in
/// the frame tests, because only a session's reply can make an `AbandonWarning`.
pub struct AbandonParts<'a> {
    pub screen: &'a AbandonScreenRecorder,
    pub phrase: &'a str,
    pub typed: &'a str,
    pub open: bool,
    /// How old the "참고" part is.
    pub observed_age: u64,
}

impl<'a> AbandonParts<'a> {
    pub fn of(d: &'a AbandonDialog, now: Instant) -> Self {
        AbandonParts {
            screen: d.screen(),
            phrase: d.phrase(),
            typed: d.typed(),
            open: d.is_open(),
            observed_age: d
                .screen()
                .observed
                .as_ref()
                .map_or(0, |(_, at)| now.saturating_duration_since(*at).as_secs()),
        }
    }
}

/// Like the forced shutdown dialog: drawn with `shell::dialog`, never a modal, so the lock stays
/// usable. Esc cancels, Enter does nothing, and only the exact phrase enables the button.
pub fn abandon_dialog(ctx: &Context, content: Rect, parts: &AbandonParts<'_>, frame: &mut Frame) {
    shell::dialog(ctx, content, "abandon", text::ABANDON_TITLE, |ui| {
        if risky::escape(ui) {
            frame.act(UiAction::CancelDialog);
        }
        ScrollArea::vertical()
            .max_height((content.height() - 240.0).max(48.0))
            .show(ui, |ui| abandon_parts(ui, parts.screen, parts.observed_age));
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(format!("{} {}", text::FORCE_TYPE, parts.phrase));
            let mut typed = parts.typed.to_owned();
            let r = ui.add(TextEdit::singleline(&mut typed).desired_width(160.0));
            frame.probe(Probe::AbandonInput, &r);
            if typed != parts.typed {
                frame.act(UiAction::SetAbandonTyped(typed));
            }
        });
        theme::caption(ui, text::DIALOG_KEYS);
        ui.horizontal(|ui| {
            let cancel = ui.add(theme::button(text::CANCEL));
            frame.probe(Probe::AbandonCancel, &cancel);
            if risky::clicked(ui, &cancel) {
                frame.act(UiAction::CancelDialog);
            }
            ui.add_space(40.0);
            let enabled = admin_view::abandon::confirm_allowed(
                parts.open,
                parts.screen,
                parts.phrase,
                parts.typed,
            );
            let confirm = ui.add_enabled(enabled, theme::danger(ui, text::ABANDON_CONFIRM));
            frame.probe(Probe::AbandonConfirm, &confirm);
            if risky::clicked(ui, &confirm) {
                frame.act(UiAction::ConfirmAbandon);
            }
        });
    });
}

/// The risks, why the shutdown is stuck (or that the state can't be read), and apart, what was
/// observed. Each also when it is empty or unknown.
fn abandon_parts(ui: &mut Ui, s: &AbandonScreenRecorder, observed_age: u64) {
    for risk in &s.risks {
        ui.label(theme::risk(ui, text::abandon_risk(*risk)).strong());
    }
    match &s.why {
        Some(why) => {
            for line in text::abandon_why(why) {
                ui.label(line);
            }
        }
        None => {
            ui.label(format!("멈춘 이유: {}", text::UNKNOWN));
        }
    }
    if let Some((observed, _)) = &s.observed {
        for line in text::force_observed(observed.as_ref(), observed_age) {
            ui.weak(line);
        }
    }
}
