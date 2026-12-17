//! The AI talk group screens (G6): the root folder's review flow, the agent forms, the PNG
//! icon, the model review, the lists, and every text of them (no isolation word, no "실패").

use std::time::Instant;

use bridge_admin::proto::{
    AI_ROOT_WORD, AgentHandle, AgentIconRef, AgentIconSource, AiAdapterKind, AiCwdPolicy,
    AiModelCatalog, AiParticipantState, AiParticipantView, AiProjectName, AiProjectsPage,
    AiRootForbidden, AiRootRefusal, AiRootRefused, AiRootReview, AiRootWarning, AiSettingsView,
    Bounded, Command, ConfirmText, DisplayName, EXEC_REAPPROVE_WORD, ErrorCode, ExecModelReview,
    ExecPath, ExecProfileId, ModelArg, ModelName, OkResult, PRESET_ICON_IDS, ReadResult, Refusal,
    SafeU64, Sha256Hex,
};

use super::{Spec, inst, last};
use crate::ai_group::{
    AgentForm, IconShown, ModelForm, PathInput, icon_file_path, icon_shown, preset_icon, root_path,
};
use crate::config::{
    ConfigChange, ConfigDialog, ConfigList, ConfigLists, ConfigScreen, ConfigTarget,
};
use crate::convert::ChangeOutcome;
use crate::text;

const FORBIDDEN: [&str; 5] = ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"];

fn id(c: char) -> ExecProfileId {
    ExecProfileId::new(format!("exec-{}", c.to_string().repeat(32))).unwrap()
}

fn sha(c: char) -> Sha256Hex {
    Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap()
}

fn abs(name: &str) -> String {
    if cfg!(windows) {
        format!(r"D:\{name}")
    } else {
        format!("/{name}")
    }
}

fn agent(c: char, handle: Option<&str>, kind: AiAdapterKind) -> AiParticipantView {
    AiParticipantView {
        profile_id: id(c),
        name: DisplayName::new("코드 도우미").unwrap(),
        handle: handle.map(|h| AgentHandle::new(h).unwrap()),
        adapter_kind: kind,
        icon: None,
        cwd_policy: AiCwdPolicy::Choices,
        model: None,
        model_args: None,
        digest: sha('d'),
        participant: false,
        state: AiParticipantState::Unknown,
        mcp: bridge_admin::proto::AiMcpAccess::OFF,
    }
}

fn args(items: &[&str]) -> Bounded<ModelArg, 4> {
    Bounded::new(items.iter().map(|a| ModelArg::new(*a).unwrap()).collect()).unwrap()
}

fn open(target: ConfigTarget, now: Instant) -> ConfigDialog {
    ConfigDialog::open(&last(Spec::default().kind(), 1, 1, 1, now), target).expect("same run")
}

fn settings(path: Option<&str>, revision: u64) -> AiSettingsView {
    AiSettingsView {
        root_path: path.map(|p| ExecPath::new(p).unwrap()),
        revision: SafeU64::new(revision).unwrap(),
    }
}

fn root_review(word: &str) -> AiRootReview {
    AiRootReview {
        root_path: ExecPath::new(abs("real-ai")).unwrap(),
        warnings: Bounded::new(vec![
            AiRootWarning::OwnerNotCurrentUser,
            AiRootWarning::CanonicalDiffers,
        ])
        .unwrap(),
        running_lanes: 2,
        lanes_end: true,
        word: ConfirmText::new(word).unwrap(),
        review: sha('e'),
    }
}

fn model_review(profile: char, word: &str) -> ExecModelReview {
    ExecModelReview {
        profile_id: id(profile),
        name: DisplayName::new("코드 도우미").unwrap(),
        old_cwd_policy: AiCwdPolicy::Choices,
        old_model: None,
        old_model_args: None,
        cwd_policy: AiCwdPolicy::Root,
        model: Some(ModelName::new("fast-1").unwrap()),
        model_args: Some(args(&["--model", "{model}"])),
        old_mcp: bridge_admin::proto::AiMcpAccess::OFF,
        mcp: bridge_admin::proto::AiMcpAccess::RW,
        sessions_end: true,
        features_on: Bounded::new(Vec::new()).unwrap(),
        word: ConfirmText::new(word).unwrap(),
        review: sha('f'),
    }
}

// ------------------------------------------------------------------ the root folder

#[test]
fn the_root_path_must_be_absolute() {
    assert!(root_path(&abs("ai")).is_ok());
    assert!(root_path(&format!("  {}  ", abs("ai"))).is_ok(), "trimmed");
    for bad in ["", "   ", "ai", "relative/dir", "..", "~/ai"] {
        assert!(root_path(bad).is_err(), "{bad:?}");
    }
    let problem = root_path("relative/dir").unwrap_err();
    assert!(problem.contains("절대 경로"), "{problem}");
}

#[test]
fn a_root_change_asks_for_a_review_first_and_saves_nothing() {
    let t0 = Instant::now();
    let view = settings(Some(&abs("old")), 3);
    let target = ConfigTarget::ai_root_set(&abs("ai"), &view, Some(inst(1))).unwrap();
    assert_eq!(target.screen(), ConfigScreen::AiChat);
    assert!(target.loosens(), "refused during the emergency lock");
    let mut d = open(target, t0);
    assert_eq!(d.title(), text::AI_ROOT_CHECK_TITLE);
    assert!(
        d.prompts().is_empty(),
        "the review follows: its word is asked there"
    );
    let lines = d.lines().join("\n");
    assert!(
        lines.contains(&abs("ai")) && lines.contains(&abs("old")),
        "{lines}"
    );
    assert!(lines.contains("아무것도 저장하지 않습니다"));
    assert!(d.warnings().iter().any(|l| l.contains("모두 끝납니다")));
    d.on_drawn(t0);
    match d.confirm() {
        Some(ConfigChange::AiSettingsSet(s)) => {
            assert_eq!(s.root_path.as_str(), abs("ai"));
            assert_eq!(s.expected_revision.get(), 3, "the revision that was listed");
            assert!(s.confirm.is_none(), "the first send has no confirmation");
        }
        other => panic!("{other:?}"),
    }
    // No root yet: revision 0.
    let none = settings(None, 0);
    let target = ConfigTarget::ai_root_set(&abs("ai"), &none, Some(inst(1))).unwrap();
    let d = open(target, t0);
    match d.confirm() {
        Some(ConfigChange::AiSettingsSet(s)) => assert_eq!(s.expected_revision.get(), 0),
        other => panic!("{other:?}"),
    }
    assert!(d.lines().join("\n").contains("없음"));
    // A relative path never makes a dialog.
    assert!(ConfigTarget::ai_root_set("ai", &view, Some(inst(1))).is_err());
}

#[test]
fn the_review_asks_for_the_word_and_sends_it_with_its_digest() {
    let t0 = Instant::now();
    let view = settings(None, 0);
    let first = ConfigTarget::ai_root_set(&abs("ai"), &view, Some(inst(1))).unwrap();
    let change = open(first, t0).confirm().unwrap();
    assert!(!change.confirmed());
    let review = root_review(AI_ROOT_WORD);
    let target = ConfigTarget::ai_root_review(change.clone(), review.clone(), inst(1)).unwrap();
    assert_eq!(target.screen(), ConfigScreen::AiChat);
    let mut d = open(target, t0);
    assert_eq!(d.title(), text::AI_ROOT_REVIEW_TITLE);
    let lines = d.lines().join("\n");
    assert!(
        lines.contains(&abs("real-ai")),
        "the canonical path: {lines}"
    );
    assert!(lines.contains("2개"), "the running lanes: {lines}");
    assert!(lines.contains(review.review.as_str()));
    let warnings = d.warnings().join("\n");
    assert!(
        warnings.contains("소유자가 지금 사용자가 아닙니다"),
        "{warnings}"
    );
    assert!(
        warnings.contains("실제 경로가 입력한 경로와 다릅니다"),
        "{warnings}"
    );
    assert!(warnings.contains("세션 2개가 모두 끝납니다"), "{warnings}");
    assert!(
        !warnings.contains("내용이 바뀌었습니다"),
        "not a second review"
    );
    let prompts = d.prompts();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].label, text::AI_ROOT_WORD_PROMPT);
    // Wrong words (and near misses) send nothing.
    for wrong in ["", "루트변경", "루트 변경 ", "root", " 루트 변경"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, AI_ROOT_WORD);
    match d.confirm() {
        Some(ConfigChange::AiSettingsSet(s)) => {
            let c = s.confirm.expect("the confirmation");
            assert_eq!(c.word.as_str(), AI_ROOT_WORD);
            assert_eq!(c.review, review.review);
            assert_eq!(
                s.root_path.as_str(),
                abs("ai"),
                "the path that was sent first"
            );
            assert_eq!(s.expected_revision.get(), 0);
        }
        other => panic!("{other:?}"),
    }
    // A review after a confirmation says that the content changed.
    let confirmed = change.with_confirm(bridge_admin::proto::ExecConfirm {
        word: ConfirmText::new(AI_ROOT_WORD).unwrap(),
        review: sha('1'),
    });
    let again = ConfigTarget::ai_root_review(confirmed.unwrap(), review, inst(1)).unwrap();
    let d = open(again, t0);
    assert!(
        d.warnings()
            .iter()
            .any(|l| l.contains("내용이 바뀌었습니다. 다시 확인하세요"))
    );
}

#[test]
fn a_review_never_answers_another_command() {
    let t0 = Instant::now();
    let a = agent('1', Some("one"), AiAdapterKind::Claude);
    let mut f = ModelForm::new(&a, Some(inst(1)));
    f.cwd_policy = AiCwdPolicy::Root;
    let model_change = open(ConfigTarget::ai_model_set(&f).unwrap(), t0)
        .confirm()
        .unwrap();
    // A root review for a model change: no dialog.
    assert!(
        ConfigTarget::ai_root_review(model_change, root_review(AI_ROOT_WORD), inst(1)).is_none()
    );
    // A model review for another profile, or for a root change: none.
    let model_change = open(ConfigTarget::ai_model_set(&f).unwrap(), t0)
        .confirm()
        .unwrap();
    assert!(
        ConfigTarget::ai_model_review(
            model_change.clone(),
            model_review('2', EXEC_REAPPROVE_WORD),
            inst(1)
        )
        .is_none()
    );
    assert!(
        ConfigTarget::ai_model_review(
            model_change,
            model_review('1', EXEC_REAPPROVE_WORD),
            inst(1)
        )
        .is_some()
    );
    let root_change = open(
        ConfigTarget::ai_root_set(&abs("ai"), &settings(None, 0), Some(inst(1))).unwrap(),
        t0,
    )
    .confirm()
    .unwrap();
    assert!(
        ConfigTarget::ai_model_review(root_change, model_review('1', EXEC_REAPPROVE_WORD), inst(1))
            .is_none()
    );
}

#[test]
fn a_refused_root_is_said_in_plain_words_with_nothing_saved() {
    let mut forbidden: Vec<Option<AiRootForbidden>> =
        AiRootForbidden::ALL.iter().copied().map(Some).collect();
    forbidden.push(None);
    for reason in AiRootRefusal::ALL {
        for f in &forbidden {
            let line = text::ai_root_refusal(*reason, *f);
            assert!(line.contains("저장된 것은 없습니다"), "{line}");
            assert!(line.contains("AI 루트로 쓸 수 없습니다"), "{line}");
            // Never the daemon's raw code.
            assert!(!line.contains('_'), "{line}");
            let shown = text::ok_result(&OkResult::AiRootRefused(AiRootRefused {
                reason: *reason,
                forbidden: *f,
            }));
            assert_eq!(shown, line);
        }
    }
    let line = text::ai_root_refusal(AiRootRefusal::RootForbidden, Some(AiRootForbidden::Home));
    assert!(line.contains("홈 폴더"), "{line}");
    // An AI CLI's own settings folder is named as such.
    let line = text::ai_root_refusal(
        AiRootRefusal::RootForbidden,
        Some(AiRootForbidden::AiCliConfig),
    );
    assert!(line.contains("AI CLI 자체의 설정 폴더"), "{line}");
    assert!(line.contains(".claude"), "{line}");
}

#[test]
fn a_root_error_is_worded_for_the_ai_chat_screen() {
    let said = |code| {
        text::config_outcome(
            ConfigScreen::AiChat,
            &ChangeOutcome::NotRun(Refusal::Error(code)),
        )
    };
    assert!(said(ErrorCode::ItemNotFound).contains("다시 읽"));
    assert!(said(ErrorCode::ConfigLocked).contains("긴급 차단"));
    assert!(said(ErrorCode::InvalidProfile).contains("규칙"));
    for code in [
        ErrorCode::ItemNotFound,
        ErrorCode::ConfigLocked,
        ErrorCode::InvalidProfile,
        ErrorCode::FileUnreadable,
    ] {
        assert!(said(code).starts_with("Bridge가 이 작업을 실행하지 않았습니다"));
    }
    assert!(text::ai_root_error(ErrorCode::Busy).is_none());
}

#[test]
fn projects_show_names_only_or_why_there_are_none() {
    let page = |root_set, refused, names: &[&str], truncated| AiProjectsPage {
        root_set,
        refused,
        names: Bounded::new(
            names
                .iter()
                .map(|n| AiProjectName::new(*n).unwrap())
                .collect(),
        )
        .unwrap(),
        truncated,
    };
    assert_eq!(
        text::ai_projects_lines(&page(false, None, &[], false)),
        vec![text::AI_PROJECTS_NO_ROOT.to_owned()]
    );
    let refused =
        text::ai_projects_lines(&page(true, Some(AiRootRefusal::RootChanged), &[], false));
    assert_eq!(refused.len(), 1);
    assert!(refused[0].contains("열 수 없습니다"), "{refused:?}");
    assert_eq!(
        text::ai_projects_lines(&page(true, None, &[], false)),
        vec![text::AI_PROJECTS_EMPTY.to_owned()]
    );
    let names = text::ai_projects_lines(&page(true, None, &["alpha", "beta"], true));
    assert_eq!(names[0], "alpha");
    assert_eq!(names[1], "beta");
    assert!(names[2].contains("일부만"), "{names:?}");
}

// ------------------------------------------------------------------ agents

#[test]
fn an_agent_form_checks_the_handle_like_the_daemon() {
    let a = agent('1', Some("one"), AiAdapterKind::Claude);
    let b = agent('2', Some("two"), AiAdapterKind::Codex);
    let all = [a.clone(), b.clone()];
    let mut f = AgentForm::new(&a, Some(inst(1)));
    assert_eq!(f.handle, "one");
    assert!(!f.changed());
    assert!(
        ConfigTarget::ai_agent_set(&f, &all).is_err(),
        "nothing to save"
    );
    for bad in [
        "Claude",
        "1abc",
        "a b",
        "all",
        &"x".repeat(33),
        "한글",
        "a.b",
    ] {
        f.handle = bad.to_owned();
        let problems = f.validate(&all).unwrap_err();
        assert!(problems[0].contains("핸들"), "{bad}: {problems:?}");
    }
    // Another agent's handle.
    f.handle = "two".to_owned();
    let problems = f.validate(&all).unwrap_err();
    assert!(problems[0].contains("이미 쓰고 있습니다"), "{problems:?}");
    // Its own handle, spaces around it dropped, no handle at all.
    f.handle = " one ".to_owned();
    assert!(f.validate(&all).is_ok());
    assert!(!f.changed());
    f.handle = String::new();
    let set = f.validate(&all).unwrap();
    assert!(set.handle.is_none());
    assert!(f.changed());
    f.handle = "uno_1-b".to_owned();
    f.kind = AiAdapterKind::Gemini;
    assert!(f.set_preset("preset:7"));
    assert!(!f.set_preset("preset:21"), "only the 24 presets");
    assert!(!f.set_preset("custom:abc"));
    let set = f.validate(&all).unwrap();
    assert_eq!(set.handle.as_ref().unwrap().as_str(), "uno_1-b");
    assert_eq!(set.adapter_kind, AiAdapterKind::Gemini);
    assert_eq!(set.icon.as_ref().unwrap().as_str(), "preset:7");
    assert_eq!(set.expected_digest, a.digest, "the digest as listed");
    assert_eq!(set.profile_id, a.profile_id);
}

#[test]
fn saving_an_agent_goes_through_its_dialog_without_a_word() {
    let t0 = Instant::now();
    let a = agent('1', None, AiAdapterKind::Generic);
    let mut f = AgentForm::new(&a, Some(inst(1)));
    f.handle = "helper".to_owned();
    f.kind = AiAdapterKind::Claude;
    let target = ConfigTarget::ai_agent_set(&f, std::slice::from_ref(&a)).unwrap();
    assert_eq!(target.screen(), ConfigScreen::ExecProfiles);
    assert!(target.loosens(), "refused during the emergency lock");
    let d = open(target, t0);
    assert_eq!(d.title(), text::AI_AGENT_SAVE_TITLE);
    assert!(
        d.prompts().is_empty(),
        "outside the digest: no review, no word"
    );
    let lines = d.lines().join("\n");
    assert!(lines.contains("핸들 없음 → @helper"), "{lines}");
    assert!(lines.contains("generic → claude"), "{lines}");
    assert!(lines.contains("재승인이 필요 없습니다"), "{lines}");
    match d.confirm() {
        Some(ConfigChange::ExecProfileAgentSet(s)) => {
            assert_eq!(s.handle.unwrap().as_str(), "helper");
            assert_eq!(s.adapter_kind, AiAdapterKind::Claude);
            assert!(s.icon.is_none());
            assert_eq!(s.expected_digest, a.digest);
        }
        other => panic!("{other:?}"),
    }
    // A list row of another run makes no dialog.
    let target = ConfigTarget::ai_agent_set(&f, std::slice::from_ref(&a)).unwrap();
    assert!(ConfigDialog::open(&last(Spec::default().kind(), 2, 2, 1, t0), target).is_none());
}

#[test]
fn icons_are_shown_as_a_preset_or_as_custom_with_a_hash_prefix() {
    assert_eq!(icon_shown(None), IconShown::None);
    let preset = AgentIconRef::new("preset:claude").unwrap();
    assert_eq!(
        icon_shown(Some(&preset)),
        IconShown::Preset("preset:claude".into())
    );
    let hash = format!("custom:{}", "ab12cd34".repeat(8));
    let custom = AgentIconRef::new(hash).unwrap();
    assert_eq!(
        icon_shown(Some(&custom)),
        IconShown::Custom {
            hash_prefix: "ab12cd34".into()
        }
    );
    let line = text::ai_icon_text(&icon_shown(Some(&custom)));
    assert!(
        line.contains("내 아이콘") && line.contains("ab12cd34"),
        "{line}"
    );
    // A preset that the PC doesn't know (a newer Bridge) is never drawn as another one.
    let newer = AgentIconRef::new("preset:99").unwrap();
    assert_eq!(icon_shown(Some(&newer)), IconShown::Unknown);
    for id in PRESET_ICON_IDS {
        assert!(preset_icon(id).is_some(), "{id}");
    }
    assert!(preset_icon("preset:21").is_none());
    assert!(preset_icon("preset:").is_none());
}

#[test]
fn a_png_icon_path_is_never_printed_or_sent_back() {
    let t0 = Instant::now();
    let a = agent('1', Some("one"), AiAdapterKind::Claude);
    let typed = abs("secret-user-dir/agent-icon.png");
    // The check's own problems don't repeat the path.
    let rel = icon_file_path("icons/a.png").unwrap_err();
    assert!(!rel.contains("icons"), "{rel}");
    assert!(icon_file_path("").is_err());
    assert!(ConfigTarget::ai_icon_file(&a, "icons/a.png", Some(inst(1))).is_err());
    let target = ConfigTarget::ai_icon_file(&a, &typed, Some(inst(1))).unwrap();
    assert!(target.loosens());
    let dialog = open(target, t0);
    let debug = format!("{dialog:?}");
    assert!(!debug.contains("secret-user-dir"), "{debug}");
    let debug_input = format!("{:?}", PathInput(typed.clone()));
    assert!(!debug_input.contains("secret-user-dir"), "{debug_input}");
    assert_eq!(dialog.title(), text::AI_ICON_FILE_TITLE);
    assert!(dialog.prompts().is_empty());
    let lines = dialog.lines().join("\n");
    assert!(
        lines.contains("32 KiB") && lines.contains("경로는 저장·기록하지 않으며"),
        "{lines}"
    );
    match dialog.confirm() {
        Some(ConfigChange::AiAgentIconSet(s)) => {
            assert_eq!(s.profile_id, a.profile_id);
            assert_eq!(s.expected_digest, a.digest);
            match s.source {
                AgentIconSource::File(f) => assert_eq!(f.absolute_path.as_str(), typed),
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------------ model and folder policy

#[test]
fn the_model_is_checked_and_the_template_follows_the_kind() {
    // A generic agent has no default template: it is typed.
    let g = agent('1', Some("g"), AiAdapterKind::Generic);
    let mut f = ModelForm::new(&g, Some(inst(1)));
    assert!(f.args_editable());
    let draft = f.validate().unwrap();
    assert!(
        draft.model.is_none() && draft.model_args.is_none(),
        "no model, no template"
    );
    assert!(!f.changed(&draft));
    assert!(ConfigTarget::ai_model_set(&f).unwrap_err()[0].contains("바뀐 것이 없습니다"));
    f.model = "fast-1".to_owned();
    assert!(
        f.validate().unwrap_err()[0].contains("인자 틀을 직접"),
        "needs a template"
    );
    f.args = "--model\n{model}".to_owned();
    let draft = f.validate().unwrap();
    assert_eq!(draft.model.as_ref().unwrap().as_str(), "fast-1");
    assert_eq!(draft.model_args, Some(args(&["--model", "{model}"])));
    assert!(f.changed(&draft));
    // `{model}` exactly once, at most 4 lines, arguments of the daemon's shape.
    f.args = "--model\nfast".to_owned();
    assert!(f.validate().unwrap_err()[0].contains("정확히 한 번"));
    f.args = "{model}\n{model}".to_owned();
    assert!(f.validate().unwrap_err()[0].contains("정확히 한 번"));
    f.args = "a\nb\nc\nd\n{model}".to_owned();
    assert!(f.validate().unwrap_err()[0].contains("4줄까지"));
    f.args = format!("--m\n{}\n{{model}}", "x".repeat(65));
    assert!(f.validate().unwrap_err()[0].contains("쓸 수 없습니다"));
    f.args = "--model\n\n  {model}  \n".to_owned();
    assert_eq!(
        f.validate().unwrap().model_args,
        Some(args(&["--model", "{model}"])),
        "blank lines and spaces dropped"
    );
    // B4: the shared template rule — `{model}` only as a flag's value.
    f.args = "-q\n--model={model}".to_owned();
    assert_eq!(
        f.validate().unwrap().model_args,
        Some(args(&["-q", "--model={model}"]))
    );
    for bad in [
        "{model}",
        "--model={model}",
        "run\n{model}",
        "--\n{model}",
        "--model\n{model}\n--",
        "--model=x\n{model}",
        "-m\nx\n{model}",
        "--x\n--model{model}",
    ] {
        f.args = bad.to_owned();
        assert_eq!(
            f.validate().unwrap_err(),
            vec![text::AI_ARGS_MODEL_SHAPE.to_owned()],
            "{bad:?}"
        );
    }
    f.args = "--model\n{model}".to_owned();
    // B4: a model name starts with a letter or digit and has no `..`.
    for bad in [
        "bad name",
        "한글",
        &"m".repeat(65),
        "a;b",
        "-m",
        ".x",
        "a..b",
        "/abs",
    ] {
        f.model = bad.to_owned();
        assert!(f.validate().unwrap_err()[0].contains("모델 이름"), "{bad}");
    }
    f.model = "vendor/model:1.5@x_y-z".to_owned();
    assert!(f.validate().is_ok());

    // Another kind: the kind's template, which Bridge fills in (`null`), unless the model is
    // the same as the one in use.
    let mut c = agent('2', Some("c"), AiAdapterKind::Claude);
    c.model = Some(ModelName::new("old-1").unwrap());
    c.model_args = Some(args(&["--model", "{model}"]));
    let mut f = ModelForm::new(&c, Some(inst(1)));
    assert!(!f.args_editable());
    f.cwd_policy = AiCwdPolicy::Root;
    let draft = f.validate().unwrap();
    assert_eq!(
        draft.model_args, c.model_args,
        "same model: the template in use"
    );
    assert!(f.changed(&draft), "the folder policy changed");
    f.model = "new-2".to_owned();
    let draft = f.validate().unwrap();
    assert!(
        draft.model_args.is_none(),
        "another model: the kind's default"
    );
    f.model = String::new();
    let draft = f.validate().unwrap();
    assert!(draft.model.is_none() && draft.model_args.is_none());
}

#[test]
fn a_model_change_is_reviewed_with_the_reapproval_word() {
    let t0 = Instant::now();
    let mut a = agent('1', Some("one"), AiAdapterKind::Generic);
    a.model = Some(ModelName::new("old-1").unwrap());
    a.model_args = Some(args(&["-m", "{model}"]));
    let mut f = ModelForm::new(&a, Some(inst(1)));
    f.cwd_policy = AiCwdPolicy::Root;
    f.model = "fast-1".to_owned();
    f.args = "--model\n{model}".to_owned();
    let target = ConfigTarget::ai_model_set(&f).unwrap();
    assert_eq!(target.screen(), ConfigScreen::ExecProfiles);
    assert!(target.loosens());
    let d = open(target, t0);
    assert_eq!(d.title(), text::AI_MODEL_SET_TITLE);
    assert!(
        d.prompts().is_empty(),
        "nothing is changed by the first send"
    );
    assert!(
        d.warnings()
            .iter()
            .any(|l| l.contains("승인 대기와 AI 세션이 끝납니다"))
    );
    let change = d.confirm().unwrap();
    match &change {
        ConfigChange::ExecProfileModelSet(m) => {
            assert_eq!(m.profile_id, a.profile_id);
            assert_eq!(m.cwd_policy, AiCwdPolicy::Root);
            assert_eq!(m.model.as_ref().unwrap().as_str(), "fast-1");
            assert_eq!(m.model_args, Some(args(&["--model", "{model}"])));
            assert_eq!(m.expected_digest, a.digest, "the digest as listed");
            assert!(m.confirm.is_none());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(change.screen(), ConfigScreen::ExecProfiles);

    // The review: old and new, the sessions that end, the word.
    let review = model_review('1', EXEC_REAPPROVE_WORD);
    let target = ConfigTarget::ai_model_review(change, review.clone(), inst(1)).unwrap();
    let mut d = open(target, t0);
    assert_eq!(d.title(), text::AI_MODEL_REVIEW_TITLE);
    let lines = d.lines().join("\n");
    assert!(lines.contains("CLI 기본값 → fast-1"), "{lines}");
    assert!(lines.contains("없음 → --model {model}"), "{lines}");
    assert!(lines.contains(review.review.as_str()));
    let warnings = d.warnings().join("\n");
    assert!(warnings.contains("확인되지 않은 값입니다"), "{warnings}");
    assert!(warnings.contains("AI 세션이 끝납니다"), "{warnings}");
    let prompts = d.prompts();
    assert_eq!(prompts.len(), 1);
    for wrong in ["", "재승인 ", "재 승인", "yes"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, EXEC_REAPPROVE_WORD);
    match d.confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => {
            let c = m.confirm.expect("the confirmation");
            assert_eq!(c.word.as_str(), EXEC_REAPPROVE_WORD);
            assert_eq!(c.review, review.review);
            assert_eq!(m.model.unwrap().as_str(), "fast-1");
        }
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------------ lists

fn catalog(kind: AiAdapterKind) -> AiModelCatalog {
    AiModelCatalog {
        adapter_kind: kind,
        suggested_models: Bounded::new(vec![]).unwrap(),
        default_model_args: (kind != AiAdapterKind::Generic).then(|| args(&["--model", "{model}"])),
        catalog_refresh: false,
        verified: false,
    }
}

fn answered(
    ok: OkResult,
) -> Result<
    (bridge_admin::proto::InstanceId, ReadResult),
    &'static bridge_admin::transport::RequestError,
> {
    Ok((inst(1), ReadResult::Answered(ok)))
}

#[test]
fn the_ai_screens_read_their_lists_and_nothing_else() {
    let mut lists = ConfigLists::default();
    let due = lists.due(ConfigScreen::AiChat, Some(inst(1)));
    assert_eq!(
        due,
        vec![
            ConfigList::AiSettings,
            ConfigList::AiProjects,
            ConfigList::AiParticipants
        ]
    );
    assert!(matches!(due[0].command(), Some(Command::AiSettingsGet(_))));
    assert!(matches!(due[1].command(), Some(Command::AiProjectsList(_))));
    assert!(matches!(
        due[2].command(),
        Some(Command::AiParticipantsList(_))
    ));
    // Asked once while they are on their way.
    assert!(lists.due(ConfigScreen::AiChat, Some(inst(1))).is_empty());

    let mut lists = ConfigLists::default();
    let due = lists.due(ConfigScreen::ExecProfiles, Some(inst(1)));
    // And the MCP status: whether the browser's switches are on (owner decision 2026-12-17).
    assert_eq!(due.len(), 4);
    assert!(matches!(due[3].command(), Some(Command::McpStatus(_))));
    assert!(matches!(due[0], ConfigList::ExecProfiles { .. }));
    assert_eq!(due[1], ConfigList::AiParticipants);
    assert_eq!(
        due[2],
        ConfigList::AiModels {
            kind: AiAdapterKind::ALL[0]
        }
    );
    match due[2].command() {
        Some(Command::AiModelCatalogGet(g)) => assert_eq!(g.adapter_kind, AiAdapterKind::ALL[0]),
        other => panic!("{other:?}"),
    }
    // Every list is its own screen's answer.
    assert_eq!(ConfigList::AiSettings.screen(), ConfigScreen::AiSettings);
    assert_eq!(
        ConfigList::AiParticipants.screen(),
        ConfigScreen::AiParticipants
    );
}

#[test]
fn the_model_catalogs_are_read_one_kind_after_another() {
    let mut lists = ConfigLists::default();
    let first = lists.due(ConfigScreen::AiModels, Some(inst(1)));
    assert_eq!(first.len(), 1);
    let mut asked = first[0].clone();
    let mut kinds = Vec::new();
    loop {
        let ConfigList::AiModels { kind } = asked.clone() else {
            panic!("{asked:?}");
        };
        kinds.push(kind);
        let next = lists.on_reply(
            &asked,
            Some(inst(1)),
            answered(OkResult::AiModelCatalog(catalog(kind))),
        );
        match next {
            Some(n) => asked = n,
            None => break,
        }
    }
    assert_eq!(kinds, AiAdapterKind::ALL.to_vec(), "all four, in order");
    let page = lists.ai_models.page.as_ref().expect("read");
    assert_eq!(page.items.len(), 4);
    for kind in AiAdapterKind::ALL {
        let c = page.of(*kind).expect("one per kind");
        assert!(!c.verified, "nothing is shown as verified");
    }
    assert!(
        page.of(AiAdapterKind::Generic)
            .unwrap()
            .default_model_args
            .is_none()
    );
    assert!(
        page.of(AiAdapterKind::Claude)
            .unwrap()
            .default_model_args
            .is_some()
    );
    assert!(lists.ai_models.problem.is_none());
    assert!(!lists.ai_models.waiting);
}

#[test]
fn a_catalog_that_does_not_follow_is_never_stored() {
    let mut lists = ConfigLists::default();
    // The third kind first: it doesn't follow, so the list starts again.
    lists.ai_models.waiting = true;
    let third = ConfigList::AiModels {
        kind: AiAdapterKind::ALL[2],
    };
    let next = lists.on_reply(
        &third,
        Some(inst(1)),
        answered(OkResult::AiModelCatalog(catalog(AiAdapterKind::ALL[2]))),
    );
    assert!(next.is_none());
    assert!(lists.ai_models.page.is_none());
    // An answer for another kind than the one asked is a problem, not data.
    lists.ai_models.waiting = true;
    let first = ConfigList::AiModels {
        kind: AiAdapterKind::ALL[0],
    };
    let next = lists.on_reply(
        &first,
        Some(inst(1)),
        answered(OkResult::AiModelCatalog(catalog(AiAdapterKind::ALL[1]))),
    );
    assert!(next.is_none());
    assert!(lists.ai_models.page.is_none());
    assert!(lists.ai_models.problem.is_some());
    // Another daemon run than the shown state's: nothing is kept.
    let mut lists = ConfigLists::default();
    lists.ai_models.waiting = true;
    let next = lists.on_reply(
        &first,
        Some(inst(2)),
        answered(OkResult::AiModelCatalog(catalog(AiAdapterKind::ALL[0]))),
    );
    assert!(next.is_none());
    assert!(lists.ai_models.page.is_none());
}

#[test]
fn the_settings_and_participants_are_stored_with_their_run() {
    let mut lists = ConfigLists::default();
    let _ = lists.due(ConfigScreen::AiChat, Some(inst(1)));
    lists.on_reply(
        &ConfigList::AiSettings,
        Some(inst(1)),
        answered(OkResult::AiSettings(settings(Some(&abs("ai")), 2))),
    );
    let view = lists.ai_settings.page.as_ref().expect("stored");
    assert_eq!(view.revision.get(), 2);
    assert_eq!(lists.ai_settings.instance, Some(inst(1)));
    // A reply that is not the one asked for is a problem.
    lists.on_reply(
        &ConfigList::AiProjects,
        Some(inst(1)),
        answered(OkResult::AiSettings(settings(None, 0))),
    );
    assert!(lists.ai_projects.page.is_none());
    assert!(lists.ai_projects.problem.is_some());
}

// ------------------------------------------------------------------ texts

#[test]
fn an_agent_is_listed_with_its_state_unknown_and_whether_it_is_invited() {
    let mut a = agent('1', Some("one"), AiAdapterKind::Codex);
    a.participant = true;
    a.model = Some(ModelName::new("fast-1").unwrap());
    a.model_args = Some(args(&["--model", "{model}"]));
    let lines = text::ai_participant_lines(&a).join("\n");
    assert!(lines.contains("상태 알 수 없음"), "{lines}");
    assert!(lines.contains("그룹에 초대됨"), "{lines}");
    assert!(lines.contains("codex"));
    assert!(
        lines.contains("fast-1") && lines.contains("--model {model}"),
        "{lines}"
    );
    assert!(lines.contains("등록한 작업 폴더 목록에서 고름"));
    assert_eq!(text::ai_participant_title(&a), "@one · \"코드 도우미\"");
    a.participant = false;
    a.handle = None;
    assert!(
        text::ai_participant_lines(&a)
            .join("\n")
            .contains("그룹에 초대 안 됨")
    );
    assert!(text::ai_participant_title(&a).contains("핸들 없음"));
    assert!(text::ai_participants_omitted(0).is_none());
    assert!(text::ai_participants_omitted(2).unwrap().contains('2'));
}

#[test]
fn the_catalog_is_shown_unverified_with_no_suggested_names() {
    let lines = text::ai_catalog_lines(&catalog(AiAdapterKind::Claude)).join("\n");
    assert!(lines.contains("--model {model}"), "{lines}");
    assert!(lines.contains(text::AI_MODEL_SUGGEST_NONE));
    assert!(lines.contains("확인되지 않은 값입니다"));
    let generic = text::ai_catalog_lines(&catalog(AiAdapterKind::Generic)).join("\n");
    assert!(generic.contains("직접 입력"), "{generic}");
    assert!(text::AI_CATALOG_REFRESH_WHY.contains("CLI 확인 대기 중"));
}

/// Every text of these screens, for the wording tests (`all_texts`).
pub(super) fn ai_texts() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.extend(
        [
            text::AI_ACCESS_LABEL,
            text::AI_CHAT_NOTE,
            text::AI_ROOT_TITLE,
            text::AI_ROOT_ENDS_NOTE,
            text::AI_ROOT_NONE,
            text::AI_ROOT_PATH_LABEL,
            text::AI_ROOT_CHANGE_BUTTON,
            text::AI_ROOT_LOCKED_NOTE,
            text::AI_ROOT_CHECK_TITLE,
            text::AI_ROOT_CHECK_BUTTON,
            text::AI_ROOT_REVIEW_TITLE,
            text::AI_ROOT_REVIEW_BUTTON,
            text::AI_ROOT_REVIEW_AGAIN,
            text::AI_ROOT_WORD_PROMPT,
            text::AI_ROOT_WORD_PROMPT_OTHER,
            text::AI_PROJECTS_TITLE,
            text::AI_PROJECTS_NOTE,
            text::AI_PROJECTS_NO_ROOT,
            text::AI_PROJECTS_EMPTY,
            text::AI_PARTICIPANTS_TITLE,
            text::AI_PARTICIPANTS_NOTE,
            text::AI_PARTICIPANTS_EMPTY,
            text::AI_AGENTS_TITLE,
            text::AI_AGENTS_NOTE,
            text::AI_AGENTS_EMPTY,
            text::AI_MCP_ON_LABEL,
            text::AI_MCP_NOTE,
            text::ai_mcp_text(bridge_admin::proto::AiMcpAccess::OFF),
            text::ai_mcp_text(bridge_admin::proto::AiMcpAccess::RW),
            text::AI_HANDLE_LABEL,
            text::AI_HANDLE_HINT,
            text::AI_KIND_LABEL,
            text::AI_ICON_LABEL,
            text::AI_ICON_NONE_BUTTON,
            text::AI_AGENT_EDIT_BUTTON,
            text::AI_AGENT_SAVE_BUTTON,
            text::AI_AGENT_SAVE_TITLE,
            text::AI_AGENT_SAVE_CONFIRM,
            text::AI_AGENT_UNCHANGED,
            text::AI_AGENT_NO_REAPPROVAL,
            text::AI_ICON_PATH_LABEL,
            text::AI_ICON_APPLY_BUTTON,
            text::AI_ICON_FILE_TITLE,
            text::AI_ICON_FILE_CONFIRM,
            text::AI_ICON_PATH_NOT_ABSOLUTE,
            text::AI_ICON_PATH_UNUSABLE,
            text::AI_ICON_FILE_RULES,
            text::AI_MODEL_TITLE,
            text::AI_MODEL_BUTTON,
            text::AI_MODEL_LABEL,
            text::AI_MODEL_HINT,
            text::AI_MODEL_NOTE,
            text::AI_MODEL_UNVERIFIED,
            text::AI_MODEL_SUGGEST_NONE,
            text::AI_CWD_LABEL,
            text::AI_CATALOG_REFRESH_BUTTON,
            text::AI_CATALOG_REFRESH_WHY,
            text::AI_ARGS_DEFAULT_LABEL,
            text::AI_ARGS_GENERIC_LABEL,
            text::AI_ARGS_GENERIC_NEEDED,
            text::AI_ARGS_MODEL_ONCE,
            text::AI_ARGS_MODEL_SHAPE,
            text::AI_ARGS_KEPT_NOTE,
            text::AI_MODEL_UNCHANGED,
            text::AI_MODEL_SET_TITLE,
            text::AI_MODEL_SET_CONFIRM,
            text::AI_MODEL_REVIEW_TITLE,
            text::AI_MODEL_REVIEW_CONFIRM,
            text::AI_MODEL_REAPPROVAL_WARNING,
            text::AI_MODEL_REVIEW_AGAIN,
        ]
        .map(str::to_owned),
    );
    out.extend(text::AI_ROOT_NOTES.map(str::to_owned));
    let mut forbidden: Vec<Option<AiRootForbidden>> =
        AiRootForbidden::ALL.iter().copied().map(Some).collect();
    forbidden.push(None);
    for reason in AiRootRefusal::ALL {
        out.push(text::ai_root_reason(*reason).to_owned());
        out.push(text::ai_projects_refused(*reason));
        for f in &forbidden {
            out.push(text::ai_root_refusal(*reason, *f));
        }
    }
    for w in [
        AiRootWarning::OwnerNotCurrentUser,
        AiRootWarning::CanonicalDiffers,
    ] {
        out.push(text::ai_root_warning(w).to_owned());
    }
    for code in [
        ErrorCode::ItemNotFound,
        ErrorCode::ConfigLocked,
        ErrorCode::InvalidProfile,
        ErrorCode::FileUnreadable,
        ErrorCode::AlreadyExists,
        ErrorCode::TooMany,
    ] {
        for screen in [ConfigScreen::AiChat, ConfigScreen::ExecProfiles] {
            out.push(text::config_outcome(
                screen,
                &ChangeOutcome::NotRun(Refusal::Error(code)),
            ));
        }
    }
    for screen in [
        ConfigScreen::AiChat,
        ConfigScreen::AiSettings,
        ConfigScreen::AiProjects,
        ConfigScreen::AiParticipants,
        ConfigScreen::AiModels,
    ] {
        out.push(text::config_list_name(screen).to_owned());
    }
    for kind in AiAdapterKind::ALL {
        out.push(text::ai_kind(*kind).to_owned());
        out.extend(text::ai_catalog_lines(&catalog(*kind)));
    }
    for p in [AiCwdPolicy::Choices, AiCwdPolicy::Root] {
        out.push(text::ai_cwd_policy(p).to_owned());
    }
    out.push(text::ai_participant_state(AiParticipantState::Unknown).to_owned());
    for shown in [
        IconShown::None,
        IconShown::Preset("preset:claude".into()),
        IconShown::Custom {
            hash_prefix: "ab12cd34".into(),
        },
        IconShown::Unknown,
    ] {
        out.push(text::ai_icon_text(&shown));
    }
    let mut a = agent('1', Some("one"), AiAdapterKind::Codex);
    out.push(text::ai_participant_title(&a));
    out.extend(text::ai_participant_lines(&a));
    a.participant = true;
    a.model = Some(ModelName::new("fast-1").unwrap());
    a.model_args = Some(args(&["--model", "{model}"]));
    out.extend(text::ai_participant_lines(&a));
    out.push(text::ai_root_current(&abs("ai"), 3));
    out.push(text::ai_root_not_absolute("ai"));
    out.push(text::ai_root_unusable("ai"));
    out.push(text::ai_root_word_prompt(AI_ROOT_WORD).to_owned());
    out.push(text::ai_root_word_prompt("다른 문구").to_owned());
    for again in [false, true] {
        out.extend(text::ai_root_review_warnings(
            &root_review(AI_ROOT_WORD),
            again,
        ));
        out.extend(text::ai_model_review_warnings(
            &model_review('1', EXEC_REAPPROVE_WORD),
            again,
        ));
    }
    out.extend(text::ai_root_review_lines(&root_review(AI_ROOT_WORD)));
    out.extend(text::ai_model_review_lines(&model_review(
        '1',
        EXEC_REAPPROVE_WORD,
    )));
    out.extend(text::ai_root_set_lines(
        &ExecPath::new(abs("ai")).unwrap(),
        Some(&ExecPath::new(abs("old")).unwrap()),
    ));
    out.push(text::ai_handle_bad("Bad"));
    out.push(text::ai_handle_taken("one"));
    out.push(text::ai_args_too_many(5));
    out.push(text::ai_arg_bad("x"));
    out.push(text::ai_model_bad("x y"));
    out.push(text::ai_projects_truncated());
    out
}

/// SEC-ISO-LABEL on these screens: no text says that an agent is isolated, restricted, a
/// workspace or a sandbox; the label that says what is true stays with the root folder, and
/// no text says "실패".
#[test]
fn the_ai_texts_never_say_isolated_or_failed() {
    let texts = ai_texts();
    assert!(texts.len() > 150, "{}", texts.len());
    for t in &texts {
        assert!(!t.is_empty());
        assert!(!t.contains("실패"), "{t:?}");
        let lower = t.to_lowercase();
        for word in FORBIDDEN {
            assert!(!lower.contains(word), "{t}");
        }
    }
    assert!(texts.contains(&bridge_admin::proto::EXEC_ACCESS_LABEL.to_owned()));
    assert!(text::AI_ACCESS_LABEL.contains("격리 아님"));
    // The sources that make these texts and forms.
    for (file, source) in [
        ("ai_group.rs", include_str!("../ai_group.rs")),
        ("config.rs", include_str!("../config.rs")),
    ] {
        let lower = source.to_lowercase();
        for word in FORBIDDEN {
            assert!(!lower.contains(word), "{file} has {word:?}");
        }
    }
}

#[test]
fn the_root_notes_say_what_a_root_change_does() {
    let notes = text::AI_ROOT_NOTES.join("\n");
    assert!(notes.contains("세션이 모두 끝납니다"));
    assert!(notes.contains("경로는 보내지 않습니다"));
    assert!(notes.contains("이 PC 사용자와 같은 권한"));
}

/// "MCP 사용": one box (there is no read-only mode since 2026-12-10); it starts as listed; an
/// MCP change alone is a change (reviewed by the daemon when it widens); the lines show old →
/// new. Switched on it is sent as `rw`; a listed legacy `rw: false` is sent back unchanged so
/// the profile keeps its digest.
#[test]
fn the_mcp_box_is_on_or_off() {
    use bridge_admin::proto::AiMcpAccess;
    let t0 = Instant::now();
    let mut a = agent('1', Some("one"), AiAdapterKind::Claude);
    // Stored before 2026-12-10.
    a.mcp = AiMcpAccess {
        on: true,
        rw: false,
        browser: false,
        desktop: false,
    };
    let mut f = ModelForm::new(&a, Some(inst(1)));
    assert!(f.mcp_on, "as listed");
    assert!(ConfigTarget::ai_model_set(&f).is_err(), "nothing changed");
    f.mcp_on = false;
    assert_eq!(f.mcp(), AiMcpAccess::OFF);
    let d = open(ConfigTarget::ai_model_set(&f).unwrap(), t0);
    assert!(
        d.lines().iter().any(|l| l == "MCP: 켜짐 → 꺼짐"),
        "{:?}",
        d.lines()
    );
    match d.confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => assert_eq!(m.mcp, AiMcpAccess::OFF),
        other => panic!("{other:?}"),
    }
    // Switched on from off: sent as rw.
    let mut off = agent('2', Some("two"), AiAdapterKind::Claude);
    off.mcp = AiMcpAccess::OFF;
    let mut h = ModelForm::new(&off, Some(inst(1)));
    h.mcp_on = true;
    let d = open(ConfigTarget::ai_model_set(&h).unwrap(), t0);
    match d.confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => assert_eq!(m.mcp, AiMcpAccess::RW),
        other => panic!("{other:?}"),
    }
    // A form that only changes the model keeps the listed MCP, byte for byte.
    let mut g = ModelForm::new(&a, Some(inst(1)));
    g.model = "fast-1".into();
    match open(ConfigTarget::ai_model_set(&g).unwrap(), t0).confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => assert_eq!(m.mcp, a.mcp),
        other => panic!("{other:?}"),
    }
    // The model list step keeps it too.
    let mut step = crate::mcp::ModelListForm::new(&a, Some(inst(1)));
    step.typed = "fast-1".into();
    assert_eq!(step.model_form().mcp(), a.mcp);
    // Shown in the agent's lines and in the review: on or off, never "read-only".
    assert!(
        text::ai_participant_lines(&a)
            .iter()
            .any(|l| l == "MCP: 켜짐")
    );
    let r = model_review('1', EXEC_REAPPROVE_WORD);
    assert!(
        text::ai_model_review_lines(&r)
            .iter()
            .any(|l| l == "MCP: 꺼짐 → 켜짐")
    );
    assert!(text::AI_MCP_NOTE.contains("재승인") && text::AI_MCP_NOTE.contains("바로 적용"));
    assert!(
        !text::AI_MCP_NOTE.contains("읽기 전용") && !text::AI_AGENTS_NOTE.contains("쓰기 허용")
    );
}

/// The card's one-click "MCP 켜기…" (owner decision 2026-12-10): the listed content with only
/// MCP switched on, through the reviewed `execProfileModelSet`; refused when MCP is on already.
#[test]
fn mcp_on_is_one_click_for_an_agent_with_mcp_off() {
    use bridge_admin::proto::AiMcpAccess;
    let t0 = Instant::now();
    let mut off = agent('2', Some("two"), AiAdapterKind::Codex);
    off.mcp = AiMcpAccess::OFF;
    let target = ConfigTarget::ai_mcp_on(&off, Some(inst(1))).unwrap();
    assert!(target.loosens());
    let d = open(target, t0);
    assert!(d.lines().iter().any(|l| l == "MCP: 꺼짐 → 켜짐"), "{:?}", d.lines());
    match d.confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => {
            assert_eq!(m.mcp, AiMcpAccess::RW);
            // Nothing else changes, and the digest the owner's list showed is bound.
            assert_eq!(
                (m.cwd_policy, m.model.clone(), m.model_args.clone()),
                (off.cwd_policy, off.model.clone(), off.model_args.clone())
            );
            assert_eq!(m.expected_digest, off.digest);
            assert!(m.confirm.is_none(), "the daemon's review asks for the word");
        }
        other => panic!("{other:?}"),
    }
    let mut on = agent('1', Some("one"), AiAdapterKind::Claude);
    on.mcp = AiMcpAccess::RW;
    assert!(ConfigTarget::ai_mcp_on(&on, Some(inst(1))).is_err());
    assert!(text::AI_MCP_ON_BUTTON.contains("MCP 켜기"));
}

/// "브라우저 사용" (owner decision 2026-12-17): the box is sent as `mcp.browser`, never dropped,
/// only with MCP on; a CLI agent only. The daemon's review lists the switches it turns on too.
#[test]
fn the_browser_box_is_sent_with_mcp() {
    use bridge_admin::proto::{AiMcpAccess, McpFeature};
    let t0 = Instant::now();
    let mut a = agent('1', Some("one"), AiAdapterKind::Claude);
    a.mcp = AiMcpAccess::RW;
    let mut f = ModelForm::new(&a, Some(inst(1)));
    assert!(!f.browser_on && f.browser_allowed());
    f.browser_on = true;
    assert_eq!(f.mcp(), AiMcpAccess::RW_BROWSER);
    match open(ConfigTarget::ai_model_set(&f).unwrap(), t0).confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => assert_eq!(m.mcp, AiMcpAccess::RW_BROWSER),
        other => panic!("{other:?}"),
    }
    // Listed with the browser: kept as listed; MCP off sends no browser.
    a.mcp = AiMcpAccess::RW_BROWSER;
    let mut g = ModelForm::new(&a, Some(inst(1)));
    assert!(g.browser_on);
    assert_eq!(g.mcp(), AiMcpAccess::RW_BROWSER);
    g.browser_on = false;
    assert_eq!(g.mcp(), AiMcpAccess::RW);
    g.mcp_on = false;
    g.browser_on = true;
    assert_eq!(g.mcp(), AiMcpAccess::OFF);
    assert!(!g.browser_allowed());
    let generic = agent('3', Some("three"), AiAdapterKind::Generic);
    assert!(!ModelForm::new(&generic, Some(inst(1))).browser_allowed());
    // The review says which switches come on.
    let mut r = model_review('1', EXEC_REAPPROVE_WORD);
    assert!(text::ai_model_review_features_on(&r).is_none());
    r.features_on = Bounded::new(vec![McpFeature::McpServer, McpFeature::McpBrowser]).unwrap();
    let lines = text::ai_model_review_lines(&r);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("함께 켜지는 기능 스위치") && l.contains("mcp_browser")),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.contains("모든 에이전트")), "{lines:?}");
    // The browser already on: "브라우저 켜기…" still sends (Bridge reviews the switches still
    // off); a plain unchanged form is still refused.
    let kept = ConfigTarget::ai_browser_on(&a, Some(inst(1))).unwrap();
    match open(kept, t0).confirm() {
        Some(ConfigChange::ExecProfileModelSet(m)) => assert_eq!(m.mcp, AiMcpAccess::RW_BROWSER),
        other => panic!("{other:?}"),
    }
    assert!(ConfigTarget::ai_model_set(&ModelForm::new(&a, Some(inst(1)))).is_err());
    // Saved, but the switches stayed off: said so.
    let done = text::config_saved(&bridge_admin::proto::ConfigSaved {
        save: bridge_admin::proto::ConfigSave::Saved,
        change: bridge_admin::proto::ConfigDone::ExecProfileModelSavedSwitchesOff(
        bridge_admin::proto::ExecModelSwitchesOff {
            profile_id: a.profile_id.clone(),
            features_off: Bounded::new(vec![McpFeature::BrowserCredentials]).unwrap(),
        },
        ),
    });
    assert!(
        done.contains("프로필은 저장됨, 기능 스위치는 켜지지 않음") && done.contains("MCP 화면"),
        "{done}"
    );
}
