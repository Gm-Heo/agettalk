//! The AI CLI profile screen (S5b): the list's texts, the form with the daemon's rules, the
//! dialogs and the review flow (`execProfileReview`, then `confirm{word, review}`).

use std::time::Instant;

use bridge_admin::proto::{
    Bounded, DisplayName, EXEC_ACCESS_LABEL, EXEC_REAPPROVE_WORD, EXEC_SHELL_LABEL,
    EXEC_SHELL_WORD, EnvName, EnvValue, ErrorCode, ExecAccess, ExecApproval, ExecArg, ExecClass,
    ExecCwdLabel, ExecDetectors, ExecEntryFileView, ExecEnvVar, ExecLooseningCode, ExecPath,
    ExecProfileId, ExecProfileReview, ExecProfileView, ExecPty, ExecReadiness, ExecReviewAction,
    ExecState, HashPrefix, OkResult, ReadResult, ReapprovalCode, SafeU64, Sha256Hex,
};
use bridge_admin::proto::{ConfirmText, ExecProfilesPage};

use super::{Spec, inst, last};
use crate::config::{
    ConfigChange, ConfigDialog, ConfigList, ConfigLists, ConfigScreen, ConfigTarget,
};
use crate::exec_profile::{ExecField, ExecForm, ExecLabelsForm};
use crate::text;

const FORBIDDEN: [&str; 5] = ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"];

fn id(c: char) -> ExecProfileId {
    ExecProfileId::new(format!("exec-{}", c.to_string().repeat(32))).unwrap()
}

fn sha(c: char) -> Sha256Hex {
    Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap()
}

fn view(state: ExecState, reasons: &[ReapprovalCode], class: ExecClass) -> ExecProfileView {
    ExecProfileView {
        profile_id: id('1'),
        name: DisplayName::new("코드 도우미").unwrap(),
        class,
        requested_path: ExecPath::new(r"C:\Tools\ai.exe").unwrap(),
        canonical_path: ExecPath::new(r"C:\Real\ai.exe").unwrap(),
        file_sha256_prefix: HashPrefix::new("0123456789ab").unwrap(),
        file_size: SafeU64::new(4096).unwrap(),
        state,
        reapproval_reasons: Bounded::new(reasons.to_vec()).unwrap(),
        partial_check: false,
        entry_files: Bounded::new(vec![]).unwrap(),
        args: Bounded::new(vec![ExecArg::new("--resume").unwrap()]).unwrap(),
        resume_args: None,
        cwd_choices: Bounded::new(vec![ExecPath::new(r"C:\Work").unwrap()]).unwrap(),
        cwd_labels: Bounded::new(vec![]).unwrap(),
        env_set: Bounded::new(vec![ExecEnvVar {
            name: EnvName::new("MODE").unwrap(),
            value: EnvValue::new("fast").unwrap(),
        }])
        .unwrap(),
        env_pass: Bounded::new(vec![EnvName::new("API_KEY").unwrap()]).unwrap(),
        access: ExecAccess::Workdir,
        approval: ExecApproval {
            sign_allow: true,
            detectors: ExecDetectors::Basic,
            interaction_ttl_sec: 300,
        },
        readiness: ExecReadiness::UserConfirm,
        pty_default: ExecPty {
            rows: 40,
            cols: 100,
        },
        digest: sha('d'),
    }
}

fn approved() -> ExecProfileView {
    view(ExecState::Approved, &[], ExecClass::Cli)
}

fn form() -> ExecForm {
    let mut f = ExecForm::new();
    f.name = "코드 도우미".into();
    f.path = r"C:\Tools\ai.exe".into();
    f.cwd_choices = r"C:\Work".into();
    f
}

fn problems(f: &ExecForm) -> Vec<(ExecField, String)> {
    f.validate()
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.field, p.text))
        .collect()
}

fn review(
    action: ExecReviewAction,
    word: &str,
    loosenings: &[ExecLooseningCode],
) -> ExecProfileReview {
    let create = action == ExecReviewAction::Create;
    ExecProfileReview {
        action,
        profile_id: (!create).then(|| id('1')),
        name: DisplayName::new("코드 도우미").unwrap(),
        class: if word == EXEC_SHELL_WORD {
            ExecClass::Shell
        } else {
            ExecClass::Cli
        },
        partial_check: false,
        requested_path: ExecPath::new(r"C:\Tools\ai.exe").unwrap(),
        canonical_path: ExecPath::new(r"C:\Real\ai.exe").unwrap(),
        file_sha256: sha('b'),
        file_size: SafeU64::new(4096).unwrap(),
        old_canonical_path: (!create).then(|| ExecPath::new(r"C:\Old\ai.exe").unwrap()),
        old_file_sha256: (!create).then(|| sha('a')),
        cwd_choices: Bounded::new(vec![ExecPath::new(r"C:\Work").unwrap()]).unwrap(),
        entry_files: Bounded::new(vec![ExecEntryFileView {
            path: ExecPath::new(r"C:\Real\main.py").unwrap(),
            sha256_prefix: HashPrefix::new("fedcba987654").unwrap(),
        }])
        .unwrap(),
        loosenings: Bounded::new(loosenings.to_vec()).unwrap(),
        args: Bounded::new(vec![
            ExecArg::new("--model").unwrap(),
            ExecArg::new("fast mode").unwrap(),
        ])
        .unwrap(),
        resume_args: Some(Bounded::new(vec![ExecArg::new("--resume").unwrap()]).unwrap()),
        env_set: Bounded::new(vec![ExecEnvVar {
            name: EnvName::new("LANG_MODE").unwrap(),
            value: EnvValue::new("ko").unwrap(),
        }])
        .unwrap(),
        env_pass: Bounded::new(vec![EnvName::new("API_KEY").unwrap()]).unwrap(),
        approval: ExecApproval {
            sign_allow: false,
            detectors: ExecDetectors::Off,
            interaction_ttl_sec: 123,
        },
        readiness: ExecReadiness::FirstOutput,
        pty_default: ExecPty {
            rows: 33,
            cols: 111,
        },
        truncated: false,

        reapproval_reasons: Bounded::new(vec![]).unwrap(),
        word: ConfirmText::new(word).unwrap(),
        review: sha('e'),
    }
}

fn open(target: ConfigTarget, now: Instant) -> ConfigDialog {
    ConfigDialog::open(&last(Spec::default().kind(), 1, 1, 1, now), target).expect("same run")
}

// ------------------------------------------------------------------ SEC-ISO-LABEL

/// SEC-ISO-LABEL: no text of the screens says that a profile is isolated, restricted, a
/// workspace or a sandbox. It says what is true (`EXEC_ACCESS_LABEL`). The whole of `text.rs` and
/// of the files that make this screen's texts are searched, not only what the tests render.
#[test]
fn no_text_calls_an_ai_cli_profile_isolated() {
    for (file, source) in [
        ("text.rs", include_str!("../text.rs")),
        ("exec_profile.rs", include_str!("../exec_profile.rs")),
        ("config.rs", include_str!("../config.rs")),
    ] {
        let lower = source.to_lowercase();
        for word in FORBIDDEN {
            assert!(!lower.contains(word), "{file} has {word:?}");
        }
    }
    // And everything rendered for each value.
    let mut shown = vec![EXEC_ACCESS_LABEL.to_owned(), EXEC_SHELL_LABEL.to_owned()];
    for s in [
        ExecState::Approved,
        ExecState::NeedsReapproval,
        ExecState::Disabled,
    ] {
        shown.push(text::exec_state(s).to_owned());
    }
    for r in ReapprovalCode::ALL {
        shown.push(text::reapproval_reason(*r).to_owned());
    }
    for l in ExecLooseningCode::ALL {
        shown.push(text::exec_loosening(*l).to_owned());
    }
    for code in [
        ErrorCode::ConfigLocked,
        ErrorCode::FileUnreadable,
        ErrorCode::ForbiddenTarget,
        ErrorCode::InvalidProfile,
        ErrorCode::ItemNotFound,
    ] {
        shown.push(text::exec_error(code).unwrap().to_owned());
    }
    shown.extend(text::exec_profile_lines(&approved()));
    shown.extend(text::exec_review_lines(&review(
        ExecReviewAction::Update,
        EXEC_REAPPROVE_WORD,
        ExecLooseningCode::ALL,
    )));
    for line in shown {
        let lower = line.to_lowercase();
        for word in FORBIDDEN {
            assert!(!lower.contains(word), "{line}");
        }
    }
}

// ------------------------------------------------------------------ the review shows all

/// The word asks the owner to have read everything: every value that is stored is in the table,
/// and a review that left some out says so.
#[test]
fn the_review_shows_every_stored_value() {
    let mut r = review(ExecReviewAction::Reapprove, EXEC_REAPPROVE_WORD, &[]);
    let table = text::exec_review_lines(&r).join(
        "
",
    );
    for needed in [
        "\"--model\" \"fast mode\"",
        "이어서 시작 인자 \"--resume\"",
        "LANG_MODE=ko",
        "넘겨받는 변수    API_KEY",
        "허용 답 서명 불필요 · 감지기 끔 · 승인 요청 만료 없음(유효 123초 설정은 쓰지 않음)",
        "첫 출력이 나오면",
        "33행 × 111열",
    ] {
        assert!(table.contains(needed), "{needed}: {table}");
    }
    assert!(!table.contains(text::EXEC_REVIEW_TRUNCATED));
    r.truncated = true;
    r.resume_args = None;
    let table = text::exec_review_lines(&r).join(
        "
",
    );
    assert!(table.contains(text::EXEC_REVIEW_TRUNCATED));
    assert!(table.contains("이어서 시작 인자 쓰지 않음"));
}

// ------------------------------------------------------------------ the list

#[test]
fn every_state_reason_and_loosening_has_its_own_text() {
    assert_eq!(text::exec_state(ExecState::Approved), "승인됨");
    assert_eq!(text::exec_state(ExecState::NeedsReapproval), "재승인 필요");
    assert_eq!(text::exec_state(ExecState::Disabled), "비활성");
    let reasons: Vec<&str> = ReapprovalCode::ALL
        .iter()
        .map(|r| text::reapproval_reason(*r))
        .collect();
    assert_eq!(reasons.len(), 6);
    assert!(text::reapproval_reason(ReapprovalCode::FileHash).contains("실행 파일 내용이 바뀜"));
    assert!(text::reapproval_reason(ReapprovalCode::CanonicalPath).contains("경로가 바뀜"));
    let mut seen = std::collections::BTreeSet::new();
    for l in ExecLooseningCode::ALL {
        let line = text::exec_loosening(*l);
        assert!(!line.is_empty() && !line.contains('\n'), "{l:?}");
        assert!(seen.insert(line), "two loosenings read the same: {line}");
    }
    assert_eq!(seen.len(), 19);
    for r in &reasons {
        assert!(!r.is_empty());
    }
}

#[test]
fn a_card_shows_state_hash_prefix_access_and_environment() {
    let approved = text::exec_profile_lines(&approved()).join("\n");
    assert!(approved.contains("승인됨"));
    assert!(approved.contains(EXEC_ACCESS_LABEL), "{approved}");
    assert!(!approved.contains(EXEC_SHELL_LABEL), "not a shell");
    assert!(
        approved.contains("0123456789ab"),
        "12 hex digits of the hash"
    );
    assert!(approved.contains("MODE=fast"), "an envSet value is shown");
    assert!(approved.contains("API_KEY"), "an envPass name is shown");
    assert!(approved.contains(r"C:\Real\ai.exe") && approved.contains(r"C:\Tools\ai.exe"));
    assert!(!approved.contains("부분 확인"));

    let mut shell = view(
        ExecState::NeedsReapproval,
        &[ReapprovalCode::FileHash, ReapprovalCode::SetidBit],
        ExecClass::Shell,
    );
    shell.partial_check = true;
    shell.entry_files = Bounded::new(vec![ExecEntryFileView {
        path: ExecPath::new(r"C:\Real\main.py").unwrap(),
        sha256_prefix: HashPrefix::new("fedcba987654").unwrap(),
    }])
    .unwrap();
    let card = text::exec_profile_lines(&shell).join("\n");
    assert!(card.contains(EXEC_SHELL_LABEL), "{card}");
    assert!(card.contains(EXEC_ACCESS_LABEL), "every profile has it");
    assert!(
        card.contains(bridge_admin::proto::EXEC_APPROVAL_LIMIT_LABEL),
        "S9: the limit of answering prompts is said with it"
    );
    assert!(card.contains("재승인 필요"));
    assert!(card.contains("실행 파일 내용이 바뀜") && card.contains("setuid"));
    assert!(card.contains("부분 확인"));
    assert!(card.contains("fedcba987654"));
    let disabled = view(ExecState::Disabled, &[], ExecClass::Cli);
    assert!(text::exec_profile_lines(&disabled)[0].contains("비활성"));
    assert_eq!(text::exec_omitted(0), None);
    assert!(text::exec_omitted(2).unwrap().contains('2'));
}

#[test]
fn pages_are_read_one_after_the_other_and_a_reload_starts_again() {
    let run = inst(1);
    let mut lists = ConfigLists::default();
    let first = lists.due(ConfigScreen::ExecProfiles, Some(run));
    // The agent list and the model catalogs of the same screen come after it.
    assert_eq!(first[0], ConfigList::ExecProfiles { after: None });
    let page = |next: Option<ExecProfileId>, omitted| {
        Ok((
            run,
            ReadResult::Answered(OkResult::ExecProfiles(ExecProfilesPage {
                items: Bounded::new(vec![approved()]).unwrap(),
                omitted,
                next_after: next,
            })),
        ))
    };
    let next = lists
        .on_reply(&first[0], Some(run), page(Some(id('2')), 1))
        .expect("a second page");
    assert_eq!(
        next,
        ConfigList::ExecProfiles {
            after: Some(id('2'))
        }
    );
    assert!(lists.on_reply(&next, Some(run), page(None, 2)).is_none());
    let got = lists.exec_profiles.page.as_ref().unwrap();
    assert_eq!(
        (got.items.len(), got.omitted, got.more.is_none()),
        (2, 3, true)
    );
    // A page that doesn't follow starts again.
    assert!(
        lists
            .on_reply(
                &ConfigList::ExecProfiles {
                    after: Some(id('9'))
                },
                Some(run),
                page(None, 0)
            )
            .is_none()
    );
    assert!(lists.exec_profiles.page.is_none());
}

// ------------------------------------------------------------------ the form

#[test]
fn the_form_follows_the_daemons_rules() {
    let spec = form().validate().expect("a plain CLI");
    assert!(!crate::exec_profile::spec_is_shell(&spec));
    assert_eq!(spec.approval.interaction_ttl_sec, 300);
    assert_eq!(
        spec.pty_default,
        ExecPty {
            rows: 40,
            cols: 100
        }
    );
    assert!(spec.approval.sign_allow);

    let field_of = |f: &ExecForm| problems(f).first().map(|p| p.0);
    let mut f = form();
    f.name.clear();
    assert_eq!(field_of(&f), Some(ExecField::Name));
    for (bad, cwd) in [
        (r"ai.exe", r"C:\Work"),
        (r"C:\Tools\ai.cmd", r"C:\Work"),
        (r"C:\Tools\run.bat", r"C:\Work"),
        (r"C:\Tools\ai", r"C:\Work"),
        ("/usr/bin/sudo", "/home/work"),
        (r"C:\x\CON.exe", r"C:\Work"),
    ] {
        let mut f = form();
        f.path = bad.into();
        f.cwd_choices = cwd.into();
        let found = problems(&f);
        assert!(
            found
                .iter()
                .any(|p| p.0 == ExecField::Path || p.0 == ExecField::Profile),
            "{bad}: {found:?}"
        );
    }
    let mut f = form();
    f.path = r"C:\Windows\runas.exe".into();
    assert!(!problems(&f).is_empty(), "an elevation tool");

    // No working folder: valid (the group chat needs none). An older profile's folders still
    // follow the rules.
    let mut f = form();
    f.cwd_choices.clear();
    let bare = f.validate().unwrap();
    assert!(bare.cwd_choices.as_slice().is_empty());
    f.cwd_choices = (0..17)
        .map(|i| format!(r"C:\Work{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(problems(&f).iter().any(|p| p.0 == ExecField::Cwd));
    f.cwd_choices = format!("{}\n{}", r"C:\Work", r"c:\work");
    assert!(
        problems(&f).iter().any(|p| p.1.contains("두 번")),
        "no case: one folder once"
    );
    f.cwd_choices = "relative".into();
    assert!(problems(&f).iter().any(|p| p.0 == ExecField::Cwd));
    f.cwd_choices = "/home/work".into();
    assert!(
        problems(&f).iter().any(|p| p.0 == ExecField::Cwd),
        "another path form"
    );

    // The environment: the daemon's name rules, one name once.
    for line in [
        "NODE_OPTIONS=--x",
        "PATH=x",
        "LD_PRELOAD=x",
        "AGETTALK_X=1",
        "1BAD=x",
        "NOEQUALS",
    ] {
        let mut f = form();
        f.env_set = line.into();
        assert!(
            problems(&f).iter().any(|p| p.0 == ExecField::EnvSet),
            "{line}"
        );
    }
    let mut f = form();
    f.env_set = "A=1".into();
    f.env_pass = "a".into();
    assert!(
        problems(&f).iter().any(|p| p.0 == ExecField::EnvPass),
        "set and pass share names"
    );
    f.env_pass = "TOKEN".into();
    assert!(f.validate().is_ok());

    for (ttl, ok) in [
        ("29", false),
        ("30", true),
        ("3600", true),
        ("3601", false),
        ("x", false),
    ] {
        let mut f = form();
        f.ttl = ttl.into();
        assert_eq!(f.validate().is_ok(), ok, "ttl {ttl}");
    }
    for (rows, cols, ok) in [
        ("9", "100", false),
        ("10", "40", true),
        ("60", "200", true),
        ("40", "201", false),
    ] {
        let mut f = form();
        f.pty_rows = rows.into();
        f.pty_cols = cols.into();
        assert_eq!(f.validate().is_ok(), ok, "{rows}x{cols}");
    }
}

#[test]
fn a_shell_is_known_by_name_and_by_its_arguments() {
    let mut f = form();
    f.path = r"C:\Windows\System32\cmd.exe".into();
    assert_eq!(f.runs_as_shell(), Some(true), "by name");
    let mut f = form();
    f.shell = true;
    assert_eq!(f.runs_as_shell(), Some(true), "marked");
    // An interpreter with its entry file as the first argument is not a shell; a REPL is.
    let mut f = form();
    f.path = r"C:\Python\python.exe".into();
    assert_eq!(f.runs_as_shell(), Some(true), "a REPL");
    f.entry_files = r"C:\App\main.py".into();
    f.args = r"C:\App\main.py".into();
    assert_eq!(f.runs_as_shell(), Some(false));
    f.args = "-c\nprint(1)".into();
    assert_eq!(
        f.runs_as_shell(),
        Some(true),
        "an option before the entry file"
    );
    // Entry files on a program that is no interpreter: refused.
    let mut f = form();
    f.entry_files = r"C:\App\main.py".into();
    assert!(problems(&f).iter().any(|p| p.0 == ExecField::Profile));
}

#[test]
fn an_edit_form_sends_back_what_it_shows() {
    let mut v = approved();
    v.resume_args = Some(Bounded::new(vec![ExecArg::new("--continue").unwrap()]).unwrap());
    v.requested_path = ExecPath::new(r"C:\Real\ai.exe").unwrap();
    let f = ExecForm::edit(&v, Some(inst(1)));
    let spec = f.validate().unwrap();
    assert_eq!(f.update, Some(id('1')));
    assert_eq!(spec.name.as_str(), "코드 도우미");
    assert_eq!(spec.args.as_slice()[0].as_str(), "--resume");
    assert_eq!(
        spec.resume_args.unwrap().as_slice()[0].as_str(),
        "--continue"
    );
    assert_eq!(spec.env_set.as_slice()[0].value.as_str(), "fast");
    assert_eq!(spec.env_pass.as_slice()[0].as_str(), "API_KEY");
    assert_eq!(spec.cwd_choices.as_slice()[0].as_str(), r"C:\Work");
}

// ------------------------------------------------------------------ the dialogs

#[test]
fn a_registration_asks_yes_and_sends_no_confirmation_first() {
    let t0 = Instant::now();
    let target = ConfigTarget::exec_save(&form()).unwrap();
    assert!(target.loosens());
    let mut d = open(target, t0);
    assert_eq!(d.prompts().len(), 1);
    assert!(d.confirm().is_none(), "nothing typed");
    d.set_typed(0, "YES");
    assert!(d.confirm().is_none());
    d.set_typed(0, "yes");
    match d.confirm() {
        Some(ConfigChange::ExecProfileCreate(c)) => {
            assert!(c.confirm.is_none(), "the first send has no confirmation");
            assert_eq!(c.spec.path.as_str(), r"C:\Tools\ai.exe");
        }
        other => panic!("{other:?}"),
    }
    let lines = d.lines().join("\n");
    assert!(
        lines.contains(EXEC_ACCESS_LABEL) && lines.contains(r"C:\Work"),
        "{lines}"
    );
    assert_eq!(
        ConfigChange::ExecProfileCreate(match d.confirm() {
            Some(ConfigChange::ExecProfileCreate(c)) => c,
            _ => unreachable!(),
        })
        .screen(),
        ConfigScreen::ExecProfiles
    );
    // A shell says so before the owner types yes.
    let mut shell = form();
    shell.shell = true;
    let d = open(ConfigTarget::exec_save(&shell).unwrap(), t0);
    assert!(d.warnings().iter().any(|w| w.contains("명령으로 실행")));
}

#[test]
fn an_update_shows_what_changes_and_a_reapproval_asks_nothing_first() {
    let t0 = Instant::now();
    let v = approved();
    let mut f = ExecForm::edit(&v, Some(inst(1)));
    f.args = "--resume\n--verbose".into();
    f.ttl = "600".into();
    let d = open(ConfigTarget::exec_save(&f).unwrap(), t0);
    let lines = d.lines().join("\n");
    assert!(lines.contains("인자:") && lines.contains("→"), "{lines}");
    assert!(lines.contains("승인 정책"), "{lines}");
    assert!(lines.contains("그대로인 항목"), "{lines}");
    assert!(
        !lines.contains("이름:"),
        "unchanged fields are only counted"
    );
    // A form filled from another run's list opens nothing.
    let other = ConfigTarget::exec_save(&ExecForm::edit(&v, Some(inst(2)))).unwrap();
    assert!(ConfigDialog::open(&last(Spec::default().kind(), 1, 1, 1, t0), other).is_none());

    let mut r = open(ConfigTarget::exec_reapprove(&v, Some(inst(1))).unwrap(), t0);
    assert!(r.prompts().is_empty());
    assert!(!r.armed(t0), "armed only after it was drawn for a moment");
    r.on_drawn(t0);
    assert!(r.armed(t0 + crate::config::ARM_DELAY));
    match r.confirm() {
        Some(ConfigChange::ExecProfileReapprove(c)) => {
            assert_eq!(c.profile_id, id('1'));
            assert!(c.confirm.is_none());
        }
        other => panic!("{other:?}"),
    }
    let disabled = view(ExecState::Disabled, &[], ExecClass::Cli);
    assert!(ConfigTarget::exec_reapprove(&disabled, Some(inst(1))).is_none());
    assert!(ConfigTarget::exec_disable(&disabled, Some(inst(1))).is_none());
}

#[test]
fn disabling_says_it_cannot_be_undone_and_needs_the_whole_id() {
    let t0 = Instant::now();
    let v = approved();
    let target = ConfigTarget::exec_disable(&v, Some(inst(1))).unwrap();
    assert!(!target.loosens(), "allowed during the emergency lock");
    let mut d = open(target, t0);
    assert!(d.warnings().iter().any(|w| w.contains("되돌릴 수 없")));
    d.set_typed(0, "exec-1");
    assert!(d.confirm().is_none());
    d.set_typed(0, id('1').as_str());
    match d.confirm() {
        Some(ConfigChange::ExecProfileDisable(r)) => assert_eq!(r.profile_id, id('1')),
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------------ the review

/// The same command is sent again with the typed word and the review's digest; only the exact
/// word counts, and a review that doesn't answer the command opens nothing.
#[test]
fn a_review_is_confirmed_with_its_word_and_digest() {
    let t0 = Instant::now();
    let spec = form().validate().unwrap();
    let sent = ConfigChange::ExecProfileCreate(bridge_admin::proto::ExecProfileCreate {
        spec: spec.clone(),
        confirm: None,
    });
    let shell_review = review(ExecReviewAction::Create, EXEC_SHELL_WORD, &[]);
    let target = ConfigTarget::exec_review(sent.clone(), shell_review.clone(), inst(1)).unwrap();
    let mut d = open(target, t0);
    assert_eq!(d.title(), "AI CLI 프로필 등록 확인");
    let lines = d.lines().join("\n");
    assert!(
        lines.contains(&sha('b').as_str().to_owned()),
        "the whole measured hash"
    );
    assert!(
        lines.contains(&sha('e').as_str().to_owned()),
        "the review number"
    );
    assert!(lines.contains(r"C:\Real\ai.exe") && lines.contains(r"C:\Tools\ai.exe"));
    assert!(lines.contains("4096 바이트"));
    assert!(lines.contains("fedcba987654"));
    assert!(
        d.warnings().iter().any(|w| w.contains("명령으로 실행")),
        "a shell says what it is"
    );
    assert!(
        !d.warnings()
            .iter()
            .any(|w| w.contains("내용이 바뀌었습니다"))
    );
    assert!(d.confirm().is_none());
    for wrong in ["셸실행", "셸 실행 ", "재승인", "yes"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, EXEC_SHELL_WORD);
    match d.confirm() {
        Some(ConfigChange::ExecProfileCreate(c)) => {
            assert_eq!(c.spec, spec, "the same command");
            let confirm = c.confirm.expect("the confirmation");
            assert_eq!(confirm.word.as_str(), EXEC_SHELL_WORD);
            assert_eq!(confirm.review, sha('e'), "this review's digest");
        }
        other => panic!("{other:?}"),
    }

    // It must answer this command: another action or another profile opens nothing.
    let update = review(
        ExecReviewAction::Update,
        EXEC_REAPPROVE_WORD,
        &[ExecLooseningCode::ArgsChanged],
    );
    assert!(ConfigTarget::exec_review(sent.clone(), update, inst(1)).is_none());
    let reapprove = ConfigChange::ExecProfileReapprove(bridge_admin::proto::ExecProfileReapprove {
        profile_id: id('2'),
        confirm: None,
    });
    let for_1 = review(ExecReviewAction::Reapprove, EXEC_REAPPROVE_WORD, &[]);
    assert!(ConfigTarget::exec_review(reapprove, for_1.clone(), inst(1)).is_none());
    let reapprove = ConfigChange::ExecProfileReapprove(bridge_admin::proto::ExecProfileReapprove {
        profile_id: id('1'),
        confirm: None,
    });
    assert!(ConfigTarget::exec_review(reapprove, for_1, inst(1)).is_some());
}

/// A review that comes back after a confirmation says that the content changed.
#[test]
fn a_second_review_says_the_content_changed() {
    let t0 = Instant::now();
    let sent = ConfigChange::ExecProfileReapprove(bridge_admin::proto::ExecProfileReapprove {
        profile_id: id('1'),
        confirm: None,
    });
    let r = review(
        ExecReviewAction::Reapprove,
        EXEC_REAPPROVE_WORD,
        &[
            ExecLooseningCode::FileChanged,
            ExecLooseningCode::PathChanged,
        ],
    );
    let first = open(
        ConfigTarget::exec_review(sent.clone(), r.clone(), inst(1)).unwrap(),
        t0,
    );
    assert!(
        !first
            .warnings()
            .iter()
            .any(|w| w.contains("내용이 바뀌었습니다. 다시 확인하세요"))
    );
    let confirmed = sent
        .with_confirm(bridge_admin::proto::ExecConfirm {
            word: ConfirmText::new(EXEC_REAPPROVE_WORD).unwrap(),
            review: sha('f'),
        })
        .unwrap();
    assert!(confirmed.confirmed() && !sent.confirmed());
    let again = open(
        ConfigTarget::exec_review(confirmed, r, inst(1)).unwrap(),
        t0,
    );
    assert!(
        again
            .warnings()
            .iter()
            .any(|w| w.contains("내용이 바뀌었습니다. 다시 확인하세요")),
        "{:?}",
        again.warnings()
    );
    let lines = again.lines().join("\n");
    // Each loosening, and the old and new values side by side.
    assert!(lines.contains("바뀌는 항목 2개"));
    assert!(lines.contains(text::exec_loosening(ExecLooseningCode::FileChanged)));
    assert!(lines.contains(&sha('a').as_str().to_owned()) && lines.contains(r"C:\Old\ai.exe"));
    assert!(lines.contains("(바뀜)"));
    assert!(again.prompts()[0].label.contains("재승인"));
}

#[test]
fn the_lock_refuses_what_loosens_but_not_a_disable() {
    use crate::actions::Link;
    use crate::app::AppVm;
    use bridge_admin::proto::{SaveState, StateLog};
    let t0 = Instant::now();
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    let locked = Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    vm.on_state(last(locked.kind(), 1, 1, 1, t0), &StateLog::new(), t0)
        .unwrap();
    assert!(vm.config_locked());
    assert!(!vm.open_config(ConfigTarget::exec_save(&form()).unwrap(), t0));
    assert!(!vm.open_config(
        ConfigTarget::exec_reapprove(&approved(), Some(inst(1))).unwrap(),
        t0
    ));
    let sent = ConfigChange::ExecProfileCreate(bridge_admin::proto::ExecProfileCreate {
        spec: form().validate().unwrap(),
        confirm: None,
    });
    let r = review(ExecReviewAction::Create, EXEC_SHELL_WORD, &[]);
    assert!(!vm.open_config(ConfigTarget::exec_review(sent, r, inst(1)).unwrap(), t0));
    assert!(vm.open_config(
        ConfigTarget::exec_disable(&approved(), Some(inst(1))).unwrap(),
        t0
    ));
    let refused = text::config_outcome(
        ConfigScreen::ExecProfiles,
        &crate::convert::ChangeOutcome::NotRun(bridge_admin::proto::Refusal::Error(
            ErrorCode::ConfigLocked,
        )),
    );
    assert!(
        refused.contains("긴급 차단") && refused.contains("AI CLI"),
        "{refused}"
    );
}

#[test]
fn the_errors_of_this_screen_say_what_they_mean_for_a_profile() {
    use crate::convert::ChangeOutcome;
    use bridge_admin::proto::Refusal;
    for code in [
        ErrorCode::ConfigLocked,
        ErrorCode::FileUnreadable,
        ErrorCode::ForbiddenTarget,
        ErrorCode::InvalidProfile,
        ErrorCode::ItemNotFound,
    ] {
        let line = text::config_outcome(
            ConfigScreen::ExecProfiles,
            &ChangeOutcome::NotRun(Refusal::Error(code)),
        );
        assert!(
            line.starts_with("Bridge가 이 작업을 실행하지 않았습니다"),
            "{line}"
        );
        assert_ne!(
            line,
            text::config_outcome(
                ConfigScreen::Profiles,
                &ChangeOutcome::NotRun(Refusal::Error(code))
            ),
            "{code:?} is worded for this screen"
        );
    }
    let forbidden = text::exec_error(ErrorCode::ForbiddenTarget).unwrap();
    assert!(forbidden.contains(".exe") && !forbidden.contains("메타데이터"));
    assert!(
        text::exec_error(ErrorCode::Busy).is_none(),
        "the others keep their texts"
    );
    // The review's answer is not "done".
    let answered = text::ok_result(&OkResult::ExecProfileReview(review(
        ExecReviewAction::Create,
        EXEC_SHELL_WORD,
        &[],
    )));
    assert!(answered.contains("아직 바뀐 것은 없습니다"), "{answered}");
}

// ------------------------------------------------------------------ folder labels

fn two_folders() -> ExecProfileView {
    let mut v = approved();
    v.cwd_choices = Bounded::new(vec![
        ExecPath::new(r"C:\Work").unwrap(),
        ExecPath::new(r"D:\Clients\acme").unwrap(),
    ])
    .unwrap();
    v.cwd_labels = Bounded::new(vec![ExecCwdLabel::new("회사").unwrap()]).unwrap();
    v
}

/// The label form: one input per folder, filled from the list; each label checked by the rule;
/// trailing empty ones not sent. The dialog warns that the phone sees them, asks nothing to type
/// (no approval), is refused during the lock, and sends only the labels.
#[test]
fn folder_labels_are_typed_per_folder_and_need_no_approval() {
    let t0 = Instant::now();
    let v = two_folders();
    let mut f = ExecLabelsForm::new(&v, Some(inst(1)));
    assert_eq!(f.labels, vec!["회사".to_owned(), String::new()]);

    for bad in [
        "a/b",
        r"a\b",
        "C:",
        "a\nb",
        "a\u{202E}b",
        "😀",
        &"a".repeat(65),
    ] {
        f.labels[1] = bad.to_owned();
        let problems = f.validate().unwrap_err();
        assert_eq!(problems.len(), 1, "{bad:?}");
        assert_eq!(problems[0].0, 1);
        assert!(
            problems[0].1.starts_with("폴더 2 이름"),
            "{}",
            problems[0].1
        );
        assert!(ConfigTarget::exec_labels(&f).is_err());
    }
    // Spaces around are dropped; an empty last label is not sent.
    f.labels = vec!["  개인 ".into(), "   ".into()];
    let set = f.validate().unwrap();
    assert_eq!(set.profile_id, id('1'));
    // The digest of the profile as listed goes with it (the daemon refuses a changed profile).
    assert_eq!(set.expected_digest, v.digest);
    // One label on two folders: refused here already (the second one is marked).
    f.labels = vec!["같음".into(), " 같음 ".into()];
    let problems = f.validate().unwrap_err();
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].0, 1);
    assert!(
        problems[0].1.contains("폴더 2 이름이 폴더 1과 같습니다"),
        "{}",
        problems[0].1
    );
    f.labels = vec![String::new(), String::new()];
    assert!(f.validate().is_ok(), "several folders without a label");
    // Look-alikes of a path are allowed as typed (the rule is not widened).
    f.labels = vec!["a／b".into(), "..".into()];
    assert!(f.validate().is_ok());
    assert!(
        text::exec_error(ErrorCode::ItemNotFound)
            .unwrap()
            .contains("다시 읽")
    );
    assert_eq!(
        set.cwd_labels.as_slice(),
        &[ExecCwdLabel::new("개인").unwrap()]
    );
    f.labels = vec![String::new(), "고객".into()];
    let target = ConfigTarget::exec_labels(&f).unwrap();
    assert!(target.loosens(), "refused during the emergency lock");
    let d = open(target, t0);
    assert_eq!(d.title(), "작업 폴더 이름 저장");
    assert!(d.prompts().is_empty(), "no word: no approval");
    assert!(
        d.warnings()
            .iter()
            .any(|w| w.contains("휴대폰에 그대로") && w.contains("비밀"))
    );
    let lines = d.lines().join("\n");
    assert!(lines.contains("폴더 1"), "{lines}");
    assert!(lines.contains("\"회사\" → 폴더 1(이름 없음)"), "{lines}");
    assert!(lines.contains("폴더 2(이름 없음) → \"고객\""), "{lines}");
    assert!(lines.contains("재승인이 필요 없"), "{lines}");
    // Nothing to type: armed only once drawn and a moment later.
    assert!(!d.armed(t0));
    match d.confirm() {
        Some(ConfigChange::ExecProfileCwdLabelsSet(s)) => {
            assert_eq!(s.profile_id, id('1'));
            let labels: Vec<&str> = s.cwd_labels.as_slice().iter().map(|l| l.as_str()).collect();
            assert_eq!(labels, ["", "고객"]);
            let cmd = ConfigChange::ExecProfileCwdLabelsSet(s).into_command();
            assert!(matches!(
                cmd,
                bridge_admin::proto::Command::ExecProfileCwdLabelsSet(_)
            ));
        }
        other => panic!("{other:?}"),
    }
    // Not for a disabled profile.
    let mut off = two_folders();
    off.state = ExecState::Disabled;
    assert!(ConfigTarget::exec_labels(&ExecLabelsForm::new(&off, Some(inst(1)))).is_err());

    // The card shows what the phone sees; without labels the line is left out.
    let card = text::exec_profile_detail(&v).join("\n");
    assert!(
        card.contains("휴대폰에 보이는 폴더 이름: \"회사\" · 폴더 2(이름 없음)"),
        "{card}"
    );
    assert!(
        !text::exec_profile_detail(&approved())
            .join("\n")
            .contains("휴대폰에 보이는")
    );
    // The saved answer says no reapproval was needed.
    let saved = text::config_saved(&bridge_admin::proto::ConfigSaved {
        change: bridge_admin::proto::ConfigDone::ExecProfileCwdLabelsSaved(
            bridge_admin::proto::ExecProfileRef {
                profile_id: id('1'),
            },
        ),
        save: bridge_admin::proto::ConfigSave::Saved,
    });
    assert!(saved.contains("재승인은 필요 없"), "{saved}");
    // No text of it says "isolated".
    for line in [text::EXEC_LABELS_NOTE, text::EXEC_LABELS_WARNING] {
        let lower = line.to_lowercase();
        assert!(FORBIDDEN.iter().all(|w| !lower.contains(w)), "{line}");
    }
}

// ------------------------------------------------------------------ found AI CLIs fill the form

fn found(entry: bool) -> crate::exec_profile::DetectedCli {
    use crate::exec_profile::{CliKind, DetectedCli};
    if entry {
        DetectedCli {
            kind: CliKind::ClaudeCode,
            version: Some("1.0.100".into()),
            executable: r"C:\Program Files\nodejs\node.exe".into(),
            entry: Some(
                r"C:\Users\me\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"
                    .into(),
            ),
        }
    } else {
        DetectedCli {
            kind: CliKind::Codex,
            version: None,
            executable: r"C:\Users\me\.local\bin\codex.exe".into(),
            entry: None,
        }
    }
}

/// An npm install fills node plus its script as the entry file and the first argument: the
/// daemon's `classify` takes that as a CLI, not a shell. No working folder is filled or needed.
#[test]
fn a_found_npm_cli_fills_a_form_that_is_not_a_shell() {
    let mut f = ExecForm::new();
    assert!(f.cwd_choices.is_empty());
    f.args = "--old".into();
    f.resume = true;
    f.resume_args = "--continue".into();
    f.shell = true;
    f.fill_detected(&found(true));
    assert_eq!(f.name, "Claude Code");
    assert_eq!(f.path, r"C:\Program Files\nodejs\node.exe");
    let script = found(true).entry.unwrap();
    assert_eq!(f.entry_files, script);
    assert_eq!(f.args, script);
    assert!(!f.resume && f.resume_args.is_empty() && !f.shell);
    assert!(f.cwd_choices.is_empty(), "no folder is filled in");
    let spec = f.validate().expect("valid");
    assert!(spec.cwd_choices.as_slice().is_empty());
    assert!(!crate::exec_profile::spec_is_shell(&spec));
    assert_eq!(f.runs_as_shell(), Some(false));
    // The policy keeps the daemon's defaults (signature asked).
    assert!(spec.approval.sign_allow);
}

/// A native program: no entry file, no argument, and no folder: the name and the executable are
/// all a new profile needs. An older profile's folders (edited) are kept as they were.
#[test]
fn a_found_native_cli_needs_nothing_more() {
    let mut f = ExecForm::new();
    f.entry_files = "x".into();
    f.fill_detected(&found(false));
    assert_eq!(f.name, "Codex");
    assert!(f.entry_files.is_empty() && f.args.is_empty());
    assert!(f.cwd_choices.is_empty());
    f.validate().expect("valid");
    f.cwd_choices = r"D:\ai".into();
    f.fill_detected(&found(false));
    assert_eq!(f.cwd_choices, r"D:\ai", "a folder already there is kept");
    f.validate().expect("valid");
}

/// Name and executable are always shown; a folder problem (an older profile only) is listed but
/// does not open "고급 설정" (no folder input there); any other problem opens it.
#[test]
fn problems_outside_the_simple_part_are_advanced() {
    use crate::exec_profile::is_advanced;
    for f in [ExecField::Name, ExecField::Path, ExecField::Cwd] {
        assert!(!is_advanced(f), "{f:?}");
    }
    for f in [
        ExecField::Entry,
        ExecField::Args,
        ExecField::ResumeArgs,
        ExecField::EnvSet,
        ExecField::EnvPass,
        ExecField::Ttl,
        ExecField::Pty,
        ExecField::Profile,
    ] {
        assert!(is_advanced(f), "{f:?}");
    }
    let mut f = form();
    f.ttl = "x".into();
    assert!(problems(&f).iter().all(|p| is_advanced(p.0)));
}

/// The form's new texts: no word that would call a profile isolated, no "실패", no "정상", and
/// a found CLI's line goes through `safe_name`.
#[test]
fn the_simple_form_texts_say_what_each_input_is() {
    let mut lines: Vec<String> = [
        text::EXEC_DETECT_TITLE,
        text::EXEC_DETECT_NOTE,
        text::EXEC_DETECT_RUNNING,
        text::EXEC_DETECT_NONE,
        text::EXEC_DETECT_FILL,
        text::EXEC_DETECT_AGAIN,
        text::EXEC_PATH_NOTE,
        text::EXEC_ADVANCED_SHOW,
        text::EXEC_ADVANCED_HIDE,
        text::EXEC_ADVANCED_NOTE,
        text::EXEC_ADVANCED_OPENED,
        text::EXEC_HELP_ENTRY,
        text::EXEC_HELP_ARGS,
        text::EXEC_HELP_RESUME,
        text::EXEC_HELP_ENV_SET,
        text::EXEC_HELP_ENV_PASS,
        text::EXEC_HELP_SHELL,
        text::EXEC_HELP_SIGN,
        text::EXEC_HELP_DETECTORS,
        text::EXEC_HELP_READINESS,
        text::EXEC_HELP_PTY,
    ]
    .map(str::to_owned)
    .to_vec();
    lines.extend(text::exec_detected_lines(&found(true)));
    lines.extend(text::exec_detected_lines(&found(false)));
    for line in &lines {
        let lower = line.to_lowercase();
        assert!(FORBIDDEN.iter().all(|w| !lower.contains(w)), "{line}");
        assert!(!line.contains("실패") && !line.contains("정상"), "{line}");
        assert!(!line.contains("Windows"), "{line}");
    }
    let [title, path] = text::exec_detected_lines(&found(true));
    assert_eq!(title, "Claude Code · 버전 1.0.100 · npm 설치");
    assert!(
        path.starts_with(r"C:\Program Files\nodejs\node.exe + "),
        "{path}"
    );
    let [title, _] = text::exec_detected_lines(&found(false));
    assert_eq!(title, "Codex · 버전 모름 · 실행 파일");
    let mut odd = found(false);
    odd.version = Some("1\u{202E}".into());
    let [title, _] = text::exec_detected_lines(&odd);
    assert!(title.contains("U+202E"), "{title}");
}
