//! The "AI 예약" screen (P4e): which action fits which state, the dialogs (delete needs the exact
//! word, the others none), the PC never approves, the list read and the dialogs that send the
//! three changes (P4e wiring), and every text.

use bridge_admin::proto::{
    AgentHandle, AiProjectName, DisplayName, ExecProfileId, SCHEDULE_DELETE_WORD,
    ScheduleAdminView, ScheduleId, ScheduleLastRun, ScheduleLine, ScheduleMode, ScheduleRefusal,
    ScheduleRunState, ScheduleState, UnixTime,
};

use crate::schedule::{self, ADMIN_COMMANDS_WIRED, ScheduleAction};
use crate::text;

fn view(state: ScheduleState) -> ScheduleAdminView {
    ScheduleAdminView {
        schedule_id: ScheduleId::new("sch-0123456789abcdef0123456789abcdef").unwrap(),
        profile_id: ExecProfileId::new(format!("exec-{}", "1".repeat(32))).unwrap(),
        agent_name: DisplayName::new("코드 도우미").unwrap(),
        handle: Some(AgentHandle::new("coder").unwrap()),
        project: AiProjectName::new("web").unwrap(),
        mode: ScheduleMode::Ro,
        rule_text: ScheduleLine::new("매주 월요일 09:00").unwrap(),
        tz: ScheduleLine::new("Asia/Seoul").unwrap(),
        next_run: Some(ScheduleLine::new("2026-12-14 09:00").unwrap()),
        state,
        reason: None,
        fired_count: 3,
        last_run: Some(ScheduleLastRun {
            state: ScheduleRunState::Done,
            due_at: UnixTime::from_seconds(1_767_225_600),
            reason: None,
        }),
    }
}

// A compile-time check: `ADMIN_COMMANDS_WIRED` is a const.
const _: () = assert!(ADMIN_COMMANDS_WIRED);

#[test]
fn the_commands_are_wired_and_the_pc_never_approves() {
    assert!(text::SCHEDULE_NOT_WIRED.contains("휴대폰"));
    assert!(
        text::SCHEDULE_NOTES
            .iter()
            .any(|n| n.contains("PC는 승인할 수 없습니다"))
    );
}

#[test]
fn each_action_fits_only_its_states() {
    use ScheduleState::*;
    let ok = |s, a| schedule::allowed(&view(s), a).is_ok();
    assert!(ok(Active, ScheduleAction::Pause));
    assert!(!ok(Paused, ScheduleAction::Pause));
    assert!(!ok(NeedsReapproval, ScheduleAction::Pause));
    assert!(ok(Paused, ScheduleAction::Resume));
    assert!(!ok(Active, ScheduleAction::Resume));
    assert!(!ok(Ended, ScheduleAction::Resume));
    // Approving again is the phone's (a signed approval), never a PC resume.
    assert_eq!(
        schedule::allowed(&view(NeedsReapproval), ScheduleAction::Resume),
        Err(text::SCHEDULE_REAPPROVE_ON_PHONE)
    );
    for s in [Active, Paused, NeedsReapproval] {
        assert!(ok(s, ScheduleAction::Delete), "{s:?}");
    }
    for s in [Ended, Draft] {
        assert!(!ok(s, ScheduleAction::Delete), "{s:?}");
    }
    assert!(ScheduleAction::Resume.loosens());
    assert!(!ScheduleAction::Pause.loosens());
    assert!(!ScheduleAction::Delete.loosens());
}

#[test]
fn delete_needs_the_exact_word_and_the_others_none() {
    let v = view(ScheduleState::Active);
    let d = schedule::dialog(&v, ScheduleAction::Delete).unwrap();
    assert_eq!(d.word, Some(SCHEDULE_DELETE_WORD));
    assert!(!d.warnings.is_empty());
    assert_eq!(schedule::request(&v, ScheduleAction::Delete, ""), None);
    assert_eq!(
        schedule::request(&v, ScheduleAction::Delete, " 예약 삭제"),
        None
    );
    assert_eq!(
        schedule::request(&v, ScheduleAction::Delete, "예약 삭제 "),
        None
    );
    assert_eq!(
        schedule::request(&v, ScheduleAction::Delete, SCHEDULE_DELETE_WORD).map(|r| r.schedule_id),
        Some(v.schedule_id.clone())
    );

    let p = schedule::dialog(&v, ScheduleAction::Pause).unwrap();
    assert_eq!(p.word, None);
    assert!(p.warnings.is_empty());
    assert!(schedule::request(&v, ScheduleAction::Pause, "").is_some());
    // An action that doesn't fit sends nothing, whatever is typed.
    assert!(schedule::request(&v, ScheduleAction::Resume, "").is_none());

    let paused = view(ScheduleState::Paused);
    let r = schedule::dialog(&paused, ScheduleAction::Resume).unwrap();
    assert_eq!(r.word, None);
    assert_eq!(r.warnings, vec![text::SCHEDULE_RESUME_WARNING.to_owned()]);
}

#[test]
fn the_row_shows_every_column() {
    let cells = text::schedule_cells(&view(ScheduleState::Active));
    assert_eq!(cells.len(), text::SCHEDULE_COLUMNS.len());
    assert!(cells[0].contains("@coder"), "{cells:?}");
    assert!(cells[0].contains("코드 도우미"));
    assert_eq!(cells[1], "web (읽기 전용)");
    assert_eq!(cells[2], "매주 월요일 09:00");
    assert_eq!(cells[3], "Asia/Seoul");
    assert_eq!(cells[4], "2026-12-14 09:00");
    assert_eq!(cells[5], "활성");
    assert!(cells[6].starts_with("끝남 · "), "{cells:?}");

    let mut v = view(ScheduleState::NeedsReapproval);
    v.next_run = None;
    v.last_run = None;
    v.reason = Some(ScheduleLine::new("프로필 변경").unwrap());
    let cells = text::schedule_cells(&v);
    assert_eq!(cells[4], "없음");
    assert_eq!(cells[5], "다시 승인 필요(휴대폰) (프로필 변경)");
    assert_eq!(cells[6], "없음");
    assert_eq!(text::schedule_omitted(0), None);
    assert!(text::schedule_omitted(2).unwrap().contains('2'));
}

/// Every text of the screen, for the wording scan.
pub(super) fn schedule_texts() -> Vec<String> {
    let mut out: Vec<String> = text::SCHEDULE_NOTES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    out.extend(text::SCHEDULE_COLUMNS.iter().map(|s| (*s).to_owned()));
    out.extend(
        [
            text::SCHEDULE_TITLE,
            text::SCHEDULE_NOT_WIRED,
            text::SCHEDULE_SCHEDULER_OFF,
            text::SCHEDULE_EMPTY,
            text::SCHEDULE_PAUSE_BUTTON,
            text::SCHEDULE_RESUME_BUTTON,
            text::SCHEDULE_DELETE_BUTTON,
            text::SCHEDULE_PAUSE_ONLY_ACTIVE,
            text::SCHEDULE_RESUME_ONLY_PAUSED,
            text::SCHEDULE_REAPPROVE_ON_PHONE,
            text::SCHEDULE_DELETE_NOT_LISTED,
            text::SCHEDULE_WORD_PROMPT,
        ]
        .map(str::to_owned),
    );
    for s in ScheduleState::ALL {
        out.push(text::schedule_state(*s).to_owned());
        let v = view(*s);
        out.extend(text::schedule_cells(&v));
        for a in ScheduleAction::ALL {
            if let Ok(d) = schedule::dialog(&v, a) {
                out.push(d.title.to_owned());
                out.push(d.confirm_label.to_owned());
                out.extend(d.lines);
                out.extend(d.warnings);
            }
        }
    }
    for m in ScheduleMode::ALL {
        out.push(text::schedule_mode(*m).to_owned());
    }
    for r in ScheduleRunState::ALL {
        out.push(text::schedule_run_state(*r).to_owned());
    }
    for r in ScheduleRefusal::ALL {
        out.push(text::schedule_refusal(*r).to_owned());
    }
    out.extend(text::schedule_omitted(5));
    out
}

#[test]
fn every_state_and_action_has_a_distinct_text() {
    let states: Vec<_> = ScheduleState::ALL
        .iter()
        .map(|s| text::schedule_state(*s))
        .collect();
    let mut unique = states.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), states.len());
    for a in ScheduleAction::ALL {
        assert!(!text::schedule_action_title(a).is_empty());
    }
    assert!(schedule_texts().len() > 40);
}

// ------------------------------------------------------------------ wiring (P4e)

fn open_dialog(
    target: crate::config::ConfigTarget,
    now: std::time::Instant,
) -> crate::config::ConfigDialog {
    crate::config::ConfigDialog::open(
        &super::last(super::Spec::default().kind(), 1, 1, 1, now),
        target,
    )
    .expect("same run")
}

/// The screen reads `scheduleList` when it opens, and keeps the answer; it is a read.
#[test]
fn the_list_is_read_when_the_screen_opens() {
    use bridge_admin::proto::{Bounded, Command, OkResult, ReadResult, ScheduleListView};

    use crate::config::{ConfigList, ConfigLists, ConfigScreen};

    let run = super::inst(1);
    let mut lists = ConfigLists::default();
    assert_eq!(
        lists.due(ConfigScreen::Schedules, Some(run)),
        vec![ConfigList::Schedules]
    );
    assert!(matches!(
        ConfigList::Schedules.command(),
        Some(Command::ScheduleList(_))
    ));
    assert_eq!(ConfigList::Schedules.screen(), ConfigScreen::Schedules);
    assert!(
        lists.due(ConfigScreen::Schedules, Some(run)).is_empty(),
        "on its way"
    );
    let page = ScheduleListView {
        schedules: Bounded::new(vec![view(ScheduleState::Active)]).unwrap(),
        scheduler_on: false,
        omitted: 0,
    };
    assert!(
        lists
            .on_reply(
                &ConfigList::Schedules,
                Some(run),
                Ok((
                    run,
                    ReadResult::Answered(OkResult::ScheduleList(page.clone()))
                )),
            )
            .is_none()
    );
    assert_eq!(lists.schedules.page.as_ref(), Some(&page));
    assert_eq!(
        text::config_list_name(ConfigScreen::Schedules),
        "AI 예약 목록"
    );
}

/// Each button opens a dialog; only the dialog's button makes the change, delete only with the
/// exact word. Resume loosens (refused during the lock); pause and delete don't.
#[test]
fn the_dialogs_send_the_three_changes() {
    use bridge_admin::proto::Command;

    use crate::config::{ConfigChange, ConfigScreen, ConfigTarget};

    let t0 = std::time::Instant::now();
    let run = Some(super::inst(1));
    let active = view(ScheduleState::Active);
    let paused = view(ScheduleState::Paused);
    // An action that doesn't fit gets no dialog.
    assert_eq!(
        ConfigTarget::schedule(&active, ScheduleAction::Resume, run).unwrap_err(),
        text::SCHEDULE_RESUME_ONLY_PAUSED
    );
    assert_eq!(
        ConfigTarget::schedule(
            &view(ScheduleState::NeedsReapproval),
            ScheduleAction::Resume,
            run
        )
        .unwrap_err(),
        text::SCHEDULE_REAPPROVE_ON_PHONE
    );

    let pause = ConfigTarget::schedule(&active, ScheduleAction::Pause, run).unwrap();
    assert!(!pause.loosens());
    assert_eq!(pause.screen(), ConfigScreen::Schedules);
    let d = open_dialog(pause, t0);
    assert!(d.prompts().is_empty(), "the button is the confirmation");
    let change = d.confirm().unwrap();
    assert!(
        matches!(&change, ConfigChange::SchedulePause(r) if r.schedule_id == active.schedule_id)
    );
    assert_eq!(change.screen(), ConfigScreen::Schedules);
    assert!(matches!(change.into_command(), Command::SchedulePause(_)));

    let resume = ConfigTarget::schedule(&paused, ScheduleAction::Resume, run).unwrap();
    assert!(resume.loosens());
    let d = open_dialog(resume, t0);
    assert_eq!(d.warnings(), vec![text::SCHEDULE_RESUME_WARNING.to_owned()]);
    assert!(matches!(
        d.confirm().map(ConfigChange::into_command),
        Some(Command::ScheduleResume(_))
    ));

    let delete = ConfigTarget::schedule(&active, ScheduleAction::Delete, run).unwrap();
    assert!(!delete.loosens());
    let mut d = open_dialog(delete, t0);
    assert_eq!(d.prompts().len(), 1);
    assert_eq!(d.prompts()[0].label, text::SCHEDULE_WORD_PROMPT);
    assert!(d.confirm().is_none(), "nothing typed");
    d.set_typed(0, "예약삭제");
    assert!(d.confirm().is_none(), "a wrong word sends nothing");
    d.set_typed(0, SCHEDULE_DELETE_WORD);
    assert!(matches!(
        d.confirm().map(ConfigChange::into_command),
        Some(Command::ScheduleDelete(r)) if r.schedule_id == active.schedule_id
    ));
}

/// The answers read as what happened; a refusal says nothing changed.
#[test]
fn the_answers_have_their_own_lines() {
    use bridge_admin::proto::{
        ConfigDone, ConfigSave, ConfigSaved, OkResult, ScheduleChanged, ScheduleRefusedView,
    };

    let id = ScheduleId::new("sch-0123456789abcdef0123456789abcdef").unwrap();
    let changed = |state| ScheduleChanged {
        schedule_id: id.clone(),
        state,
    };
    for (done, word) in [
        (
            ConfigDone::SchedulePaused(changed(ScheduleState::Paused)),
            "일시정지",
        ),
        (
            ConfigDone::ScheduleResumed(changed(ScheduleState::Active)),
            "다시 시작",
        ),
        (
            ConfigDone::ScheduleDeleted(changed(ScheduleState::Ended)),
            "삭제",
        ),
    ] {
        let line = text::ok_result(&OkResult::ConfigSaved(ConfigSaved {
            change: done,
            save: ConfigSave::Saved,
        }));
        assert!(line.contains(word), "{line}");
        assert!(line.contains(id.as_str()), "{line}");
    }
    for reason in ScheduleRefusal::ALL {
        let line = text::ok_result(&OkResult::ScheduleRefused(ScheduleRefusedView {
            schedule_id: id.clone(),
            reason: *reason,
        }));
        assert!(line.contains("바뀐 것 없음"), "{line}");
        assert!(line.contains(text::schedule_refusal(*reason)), "{line}");
    }
    assert_eq!(
        text::audit_event(&bridge_admin::proto::Label::from_stored("scheduleChanged")),
        "예약 작업 변경(일시정지·재개·삭제)"
    );
}
