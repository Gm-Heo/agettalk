//! The MCP connection screen (P3g2): the reads, every dialog and its word (a wrong word sends
//! nothing), the lock, the manual guide that is always there, the features-off state, the
//! one-time token (never in `Debug` or any text), the model list step, and every text of them.

use std::time::Instant;

use bridge_admin::proto::{
    AiAdapterKind, AiCwdPolicy, AiModelCatalog, AiParticipantState, AiParticipantView, Bounded,
    CLI_VERIFIED_WORD, CliVerifiedSaved, Command, ConfigDone, ConfigSave, ConfigSaved, ConfirmText,
    DisplayName, ErrorCode, ExecProfileId, ExecProfileRef, MCP_APPLY_WORD, MCP_DEFAULT_PORT,
    MCP_FEATURE_WORD, MCP_RESTORE_WORD, MCP_STATIC_TOKEN_WORD, McpAdapter, McpAgentView,
    McpBackupId, McpChange, McpConnection, McpDetectSource, McpDetectedView, McpFeature,
    McpFeatureSaved, McpFeatureView, McpGuide, McpGuideStep, McpLine, McpManualView, McpPlan,
    McpPortSaved, McpPreviewView, McpReason, McpRefusedView, McpReviewAction, McpReviewView,
    McpStaticToken, McpStaticTokenIssued, McpStatusView, McpText, McpVerifiedView, McpVersionText,
    McpWritten, ModelName, OkResult, ReadResult, Refusal, SafeU64, Sha256Hex, StateLog,
};

use super::{Spec, inst, last};
use crate::actions::Link;
use crate::app::AppVm;
use crate::config::{
    ConfigChange, ConfigDialog, ConfigList, ConfigLists, ConfigScreen, ConfigTarget,
};
use crate::convert::ChangeOutcome;
use crate::mcp::{self, FeatureState, ModelListForm, TOKEN_PLACEHOLDER, TokenReveal, take_token};
use crate::text;

const FORBIDDEN: [&str; 5] = ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"];

/// A token value that must never show up anywhere but its window.
const SECRET: &str = "tok_SECRETvalue-0123456789abcdefXYZ";

fn id(c: char) -> ExecProfileId {
    ExecProfileId::new(format!("exec-{}", c.to_string().repeat(32))).unwrap()
}

fn sha(c: char) -> Sha256Hex {
    Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap()
}

fn rev(n: u64) -> SafeU64 {
    SafeU64::new(n).unwrap()
}

fn feature(f: McpFeature, built: bool, owner_on: bool, effective: bool) -> McpFeatureView {
    McpFeatureView {
        feature: f,
        built,
        owner_on,
        effective,
    }
}

/// Every feature as this build has it: included, off (`cli_reg_auto_apply` not built).
fn features_off() -> Vec<McpFeatureView> {
    McpFeature::ALL
        .iter()
        .map(|f| feature(*f, *f != McpFeature::CliRegAutoApply, false, false))
        .collect()
}

fn agent(c: char, connection: McpConnection) -> McpAgentView {
    McpAgentView {
        profile_id: id(c),
        name: DisplayName::new("코드 도우미").unwrap(),
        adapter: McpAdapter::Claude,
        connection,
        detected_version: Some(McpVersionText::new("1.0.50").unwrap()),
        verified: false,
        static_token: false,
        lane_running: false,
        // Every MCP-capable CLI gets the server per lane (2026-12-11); a test of a CLI that
        // still uses its config file turns it off.
        lane_config: true,
        target_file: McpLine::new("~/.claude.json").unwrap(),
    }
}

fn status(features: Vec<McpFeatureView>, agents: Vec<McpAgentView>) -> McpStatusView {
    McpStatusView {
        features: Bounded::new(features).unwrap(),
        features_revision: rev(4),
        port: MCP_DEFAULT_PORT,
        port_saved: false,
        settings_revision: rev(2),
        verified: Bounded::new(vec![McpVerifiedView {
            adapter: McpAdapter::Codex,
            version: McpVersionText::new("0.46.0").unwrap(),
        }])
        .unwrap(),
        verified_revision: rev(7),
        agents: Bounded::new(agents).unwrap(),
        omitted: 0,
    }
}

fn guide() -> McpGuide {
    McpGuide {
        adapter: McpAdapter::Claude,
        label: McpLine::new("문서 기준, 확인되지 않음").unwrap(),
        steps: Bounded::new(vec![
            McpGuideStep {
                title: McpLine::new("설정 파일 열기").unwrap(),
                snippet: McpText::new("~/.claude.json").unwrap(),
            },
            McpGuideStep {
                title: McpLine::new("항목 넣기").unwrap(),
                snippet: McpText::new(
                    "{\n  \"agettalk\": { \"url\": \"http://127.0.0.1:47123\" }\n}",
                )
                .unwrap(),
            },
        ])
        .unwrap(),
    }
}

fn plan(change: McpChange) -> McpPlan {
    McpPlan {
        before_hash: sha('b'),
        after_hash: sha('a'),
        change,
        diff_text: McpText::new("+ \"agettalk\": {...}").unwrap(),
        word: ConfirmText::new(MCP_APPLY_WORD).unwrap(),
        review: sha('c'),
    }
}

fn preview(c: char, plan: Option<McpPlan>, auto_apply: bool) -> McpPreviewView {
    McpPreviewView {
        profile_id: id(c),
        adapter: McpAdapter::Claude,
        target_file: McpLine::new("~/.claude.json").unwrap(),
        connection: McpConnection::None,
        plan,
        guide: guide(),
        auto_apply,
        reason: (!auto_apply).then_some(McpReason::FeatureOff),
    }
}

fn review(action: McpReviewAction, profile: Option<char>, word: &str) -> McpReviewView {
    McpReviewView {
        action,
        profile_id: profile.map(id),
        detail: McpText::new("무엇이 바뀌는지\n두 번째 줄").unwrap(),
        word: ConfirmText::new(word).unwrap(),
        review: sha('e'),
    }
}

fn detected(c: char) -> McpDetectedView {
    McpDetectedView {
        profile_id: id(c),
        adapter: McpAdapter::Claude,
        version: Some(McpVersionText::new("1.0.50").unwrap()),
        sources: Bounded::new(vec![McpDetectSource::PackageJson]).unwrap(),
        compat_known: true,
        capabilities_verified: false,
        verified: false,
        auto_apply: false,
        reason: Some(McpReason::NotVerified),
    }
}

fn r1() -> Option<bridge_admin::proto::InstanceId> {
    Some(inst(1))
}

fn open(target: ConfigTarget, now: Instant) -> ConfigDialog {
    ConfigDialog::open(&last(Spec::default().kind(), 1, 1, 1, now), target).expect("same run")
}

fn connected_vm(spec: &Spec, now: Instant) -> AppVm {
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        now,
    );
    vm.on_state(last(spec.kind(), 1, 1, 1, now), &StateLog::new(), now)
        .expect("state accepted");
    vm
}

fn participant(kind: AiAdapterKind) -> AiParticipantView {
    AiParticipantView {
        profile_id: id('1'),
        name: DisplayName::new("코드 도우미").unwrap(),
        handle: None,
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

fn catalog(kind: AiAdapterKind, names: &[&str]) -> AiModelCatalog {
    AiModelCatalog {
        adapter_kind: kind,
        suggested_models: Bounded::new(names.iter().map(|n| ModelName::new(*n).unwrap()).collect())
            .unwrap(),
        default_model_args: None,
        catalog_refresh: false,
        verified: false,
    }
}

// ------------------------------------------------------------------ reads

#[test]
fn the_status_is_read_when_the_screen_opens_and_detect_preview_only_on_a_click() {
    let run = inst(1);
    let mut lists = ConfigLists::default();
    assert_eq!(
        lists.due(ConfigScreen::Mcp, Some(run)),
        vec![ConfigList::McpStatus]
    );
    assert!(matches!(
        ConfigList::McpStatus.command(),
        Some(Command::McpStatus(_))
    ));
    assert!(
        lists.due(ConfigScreen::Mcp, Some(run)).is_empty(),
        "on its way"
    );
    // Never due by themselves.
    for screen in [ConfigScreen::McpDetect, ConfigScreen::McpPreview] {
        assert!(lists.due(screen, Some(run)).is_empty());
    }
    let s = status(features_off(), vec![agent('1', McpConnection::None)]);
    assert!(
        lists
            .on_reply(
                &ConfigList::McpStatus,
                Some(run),
                Ok((run, ReadResult::Answered(OkResult::McpStatus(s.clone()))))
            )
            .is_none()
    );
    assert_eq!(lists.mcp.page.as_ref(), Some(&s));
    // A click: a read, once at a time.
    let ask = ConfigList::McpDetect {
        profile_id: id('1'),
    };
    assert!(matches!(ask.command(), Some(Command::McpDetect(_))));
    assert_eq!(lists.ask(ask.clone()), Some(ask.clone()));
    assert_eq!(lists.ask(ask.clone()), None, "one on its way");
    assert_eq!(lists.ask(ConfigList::McpStatus), None, "not a click read");
    // An answer about another agent is not shown as this one's.
    lists.on_reply(
        &ask,
        Some(run),
        Ok((
            run,
            ReadResult::Answered(OkResult::McpDetected(detected('2'))),
        )),
    );
    assert!(lists.mcp_detect.page.is_none());
    assert!(lists.mcp_detect.problem.is_some());
    assert_eq!(lists.ask(ask.clone()), Some(ask.clone()), "asked again");
    lists.on_reply(
        &ask,
        Some(run),
        Ok((
            run,
            ReadResult::Answered(OkResult::McpDetected(detected('1'))),
        )),
    );
    assert_eq!(
        lists.mcp_detect.page.as_ref().map(|d| d.profile_id.clone()),
        Some(id('1'))
    );
    let p = ConfigList::McpPreview {
        profile_id: id('1'),
    };
    assert!(matches!(p.command(), Some(Command::McpPreview(_))));
    assert_eq!(lists.ask(p.clone()), Some(p.clone()));
    lists.on_reply(
        &p,
        Some(run),
        Ok((
            run,
            ReadResult::Answered(OkResult::McpPreview(preview('1', None, false))),
        )),
    );
    assert!(lists.mcp_preview.page.is_some());
    // A change of the screen drops the preview and the detection (of the file as it was).
    lists.reload(ConfigScreen::Mcp);
    assert!(lists.mcp.page.is_none());
    assert!(lists.mcp_preview.page.is_none());
    assert!(lists.mcp_detect.page.is_none());
}

// ------------------------------------------------------------------ the features

#[test]
fn features_off_say_so_and_a_feature_not_built_cannot_be_turned_on() {
    let t0 = Instant::now();
    let s = status(features_off(), vec![]);
    assert!(mcp::server_off(&s));
    let not_built = mcp::feature(&s, McpFeature::CliRegAutoApply).unwrap();
    assert_eq!(mcp::feature_state(not_built), FeatureState::NotBuilt);
    assert!(text::mcp_feature_line(not_built).contains("이 빌드에 포함되지 않음"));
    assert_eq!(
        ConfigTarget::mcp_feature_set(&s, McpFeature::CliRegAutoApply, true, r1()).unwrap_err(),
        text::MCP_FEATURE_NOT_BUILT
    );
    assert!(text::MCP_FEATURE_NOT_BUILT.contains("이 빌드에는 이 기능이 들어 있지 않습니다"));
    assert_eq!(
        ConfigTarget::mcp_feature_set(&s, McpFeature::McpServer, false, r1()).unwrap_err(),
        text::MCP_FEATURE_SAME
    );
    // On: no word yet, the review follows. Nothing is turned on by this send.
    let target = ConfigTarget::mcp_feature_set(&s, McpFeature::McpServer, true, r1()).unwrap();
    assert!(target.loosens());
    assert_eq!(target.screen(), ConfigScreen::Mcp);
    let mut d = open(target, t0);
    assert!(d.prompts().is_empty());
    assert!(!d.armed(t0), "nothing to type: armed after the delay");
    d.on_drawn(t0);
    let change = d.confirm().unwrap();
    match &change {
        ConfigChange::McpFeatureSet(f) => {
            assert!(f.on && f.confirm.is_none());
            assert_eq!(f.feature, McpFeature::McpServer);
            assert_eq!(f.expected_revision.get(), 4);
        }
        other => panic!("{other:?}"),
    }
    // The review asks for "기능 켜기"; a wrong word sends nothing.
    let target = ConfigTarget::mcp_review(
        change.clone(),
        review(McpReviewAction::FeatureOn, None, MCP_FEATURE_WORD),
        inst(1),
    )
    .unwrap();
    assert!(target.loosens());
    let mut d = open(target, t0);
    assert_eq!(d.prompts().len(), 1);
    assert_eq!(d.prompts()[0].label, text::MCP_WORD_PROMPT_FEATURE);
    for wrong in ["", "기능켜기", "기능 켜기 ", " 기능 켜기", "on"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, MCP_FEATURE_WORD);
    match d.confirm() {
        Some(ConfigChange::McpFeatureSet(f)) => {
            let c = f.confirm.expect("confirmed");
            assert_eq!(c.word.as_str(), MCP_FEATURE_WORD);
            assert_eq!(c.review, sha('e'));
        }
        other => panic!("{other:?}"),
    }
    // Off: saved at once, no word, and it only narrows.
    let mut on = features_off();
    on[0] = feature(McpFeature::McpServer, true, true, true);
    let s = status(on, vec![]);
    assert!(!mcp::server_off(&s));
    let off = ConfigTarget::mcp_feature_set(&s, McpFeature::McpServer, false, r1()).unwrap();
    assert!(!off.loosens());
    // A review never answers another command.
    assert!(
        ConfigTarget::mcp_review(
            change.clone(),
            review(
                McpReviewAction::StaticToken,
                Some('1'),
                MCP_STATIC_TOKEN_WORD
            ),
            inst(1)
        )
        .is_none()
    );
    assert!(
        ConfigTarget::mcp_review(
            change,
            review(McpReviewAction::FeatureOn, Some('1'), MCP_FEATURE_WORD),
            inst(1)
        )
        .is_none()
    );
}

// ------------------------------------------------------------------ apply, manual guide

/// 2026-12-11: a CLI whose lanes get the server at their launch (any adapter: the daemon's
/// flag decides) shows "AI 방에서 자동 연결", never "연결 없음", nor the apply-only version
/// and check; an old entry the Bridge wrote is removed by "제거…", one added by hand by its
/// command.
#[test]
fn a_lane_config_cli_is_connected_in_ai_rooms_and_offers_only_removal() {
    for adapter in McpAdapter::ALL {
        let mut a = agent('1', McpConnection::Auto);
        a.adapter = *adapter;
        assert!(ConfigTarget::mcp_remove(&a, r1()).is_ok());
        let cells = text::mcp_agent_cells(&a);
        assert!(cells[2].starts_with(text::MCP_LANE_CONNECTED), "{}", cells[2]);
        assert!(cells[2].contains("제거"), "{}", cells[2]);
        assert_eq!((cells[3].as_str(), cells[4].as_str()), ("—", "—"));
        a.connection = McpConnection::None;
        assert_eq!(text::mcp_agent_cells(&a)[2], text::MCP_LANE_CONNECTED);
        assert!(ConfigTarget::mcp_remove(&a, r1()).is_err());
        a.connection = McpConnection::Manual;
        assert!(ConfigTarget::mcp_remove(&a, r1()).is_err());
        assert!(text::mcp_agent_cells(&a)[2].contains("직접 지우세요"));
        let cmd = text::mcp_lane_remove_command(*adapter);
        assert!(
            cmd.starts_with(adapter.as_str()) && cmd.contains("mcp remove") && cmd.contains("agettalk"),
            "{cmd}"
        );
        for c in McpConnection::ALL {
            let line = text::mcp_lane_connection(*c);
            assert!(line.starts_with(text::MCP_LANE_CONNECTED), "{line}");
            assert!(!line.contains("연결 없음") && !line.contains("연결 안 됨"), "{line}");
        }
    }
    // A CLI that still uses its config file: the connection as before.
    let mut a = agent('1', McpConnection::Manual);
    a.lane_config = false;
    assert_eq!(
        text::mcp_agent_cells(&a)[2],
        text::mcp_connection(McpConnection::Manual)
    );
    assert_eq!(text::mcp_agent_cells(&a)[3], "1.0.50");
    assert!(text::mcp_reason(McpReason::LaneConfig).contains("AI 방에서 자동 연결"));
}

#[test]
fn apply_is_offered_only_when_the_daemon_allows_it_and_asks_for_its_word() {
    let t0 = Instant::now();
    let a = agent('1', McpConnection::None);
    // Not allowed: no dialog. The guide is still there.
    let p = preview('1', Some(plan(McpChange::Added)), false);
    assert_eq!(
        ConfigTarget::mcp_apply(&a, &p, r1()).unwrap_err(),
        text::MCP_APPLY_NOT_AUTO
    );
    assert_eq!(p.guide.steps.as_slice().len(), 2);
    assert!(ConfigTarget::mcp_apply(&a, &preview('1', None, true), r1()).is_err());
    assert!(
        ConfigTarget::mcp_apply(
            &a,
            &preview('1', Some(plan(McpChange::Unchanged)), true),
            r1()
        )
        .is_err()
    );
    assert!(
        ConfigTarget::mcp_apply(&a, &preview('2', Some(plan(McpChange::Added)), true), r1())
            .is_err()
    );
    // Allowed: the plan's word, its review and the file's hash.
    let p = preview('1', Some(plan(McpChange::Added)), true);
    let target = ConfigTarget::mcp_apply(&a, &p, r1()).unwrap();
    assert!(target.loosens());
    let mut d = open(target, t0);
    assert_eq!(d.title(), text::MCP_APPLY_TITLE);
    assert_eq!(d.prompts()[0].label, text::MCP_WORD_PROMPT_APPLY);
    let lines = d.lines().join("\n");
    assert!(lines.contains("agettalk"), "the diff: {lines}");
    assert!(lines.contains(sha('b').as_str()) && lines.contains(sha('c').as_str()));
    assert!(d.warnings().iter().any(|w| w.contains("백업")));
    for wrong in ["", "설정파일수정", "설정 파일 수정 ", "apply"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, MCP_APPLY_WORD);
    match d.confirm() {
        Some(ConfigChange::McpApply(x)) => {
            assert_eq!(x.profile_id, id('1'));
            assert_eq!(x.expected_before_hash, sha('b'));
            let c = x.confirm.expect("confirmed");
            assert_eq!(c.word.as_str(), MCP_APPLY_WORD);
            assert_eq!(c.review, sha('c'));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_manual_guide_is_always_there() {
    // In the preview, also without a plan and when not allowed.
    for p in [
        preview('1', None, false),
        preview('1', Some(plan(McpChange::Added)), false),
        preview('1', Some(plan(McpChange::Added)), true),
    ] {
        assert!(!p.guide.steps.as_slice().is_empty());
        assert!(text::mcp_guide_label(&p.guide).contains("수동 안내"));
    }
    assert!(
        text::mcp_preview_lines(&preview('1', None, false))
            .iter()
            .any(|l| l == text::MCP_NO_PLAN)
    );
    assert!(text::MCP_NOTES.contains(&text::MCP_GUIDE_ALWAYS));
    // An `mcpManual` answer points at its guide, never "실패".
    for reason in McpReason::ALL {
        for written in [false, true] {
            let m = McpManualView {
                profile_id: id('1'),
                adapter: McpAdapter::Claude,
                reason: *reason,
                written,
                guide: guide(),
            };
            let line = text::ok_result(&OkResult::McpManual(m));
            assert!(line.contains("수동 안내"), "{line}");
            assert!(!line.contains("실패"), "{line}");
        }
    }
}

// ------------------------------------------------------------------ remove, restore, tokens

#[test]
fn remove_restore_and_tokens_follow_their_rules() {
    let t0 = Instant::now();
    let manual = agent('1', McpConnection::Manual);
    assert_eq!(
        ConfigTarget::mcp_remove(&manual, r1()).unwrap_err(),
        text::MCP_REMOVE_NOT_AUTO
    );
    let auto = agent('1', McpConnection::Auto);
    let target = ConfigTarget::mcp_remove(&auto, r1()).unwrap();
    assert!(!target.loosens(), "narrows: allowed during the lock");
    let mut d = open(target, t0);
    assert!(d.prompts().is_empty());
    d.on_drawn(t0);
    assert!(matches!(d.confirm(), Some(ConfigChange::McpRemove(r)) if r.profile_id == id('1')));
    // Restore: first send without a word; the review asks for "설정 복원".
    let target = ConfigTarget::mcp_restore(&auto, r1());
    assert!(!target.loosens());
    let first = open(target, t0).confirm().unwrap();
    assert!(matches!(&first, ConfigChange::McpRestore(r) if r.confirm.is_none()));
    assert!(
        ConfigTarget::mcp_review(
            first.clone(),
            review(McpReviewAction::Restore, Some('2'), MCP_RESTORE_WORD),
            inst(1)
        )
        .is_none(),
        "another agent's review"
    );
    let target = ConfigTarget::mcp_review(
        first,
        review(McpReviewAction::Restore, Some('1'), MCP_RESTORE_WORD),
        inst(1),
    )
    .unwrap();
    assert!(!target.loosens(), "a restore narrows");
    let mut d = open(target, t0);
    assert_eq!(d.prompts()[0].label, text::MCP_WORD_PROMPT_RESTORE);
    d.set_typed(0, "설정복원");
    assert!(d.confirm().is_none());
    d.set_typed(0, MCP_RESTORE_WORD);
    assert!(matches!(d.confirm(), Some(ConfigChange::McpRestore(r)) if r.confirm.is_some()));
    // Tokens: one per agent; issue reviewed, revoke at once.
    let mut with = agent('1', McpConnection::StaticRo);
    with.static_token = true;
    assert_eq!(
        ConfigTarget::mcp_token_issue(&with, r1()).unwrap_err(),
        text::MCP_TOKEN_ALREADY
    );
    assert_eq!(
        ConfigTarget::mcp_token_revoke(&manual, r1()).unwrap_err(),
        text::MCP_TOKEN_NONE
    );
    // An expired token (its hash stored, the token gone): issued again, and said so.
    let expired = agent('1', McpConnection::StaticExpired);
    assert!(!expired.static_token);
    assert!(ConfigTarget::mcp_token_issue(&expired, r1()).is_ok());
    assert!(text::mcp_connection(McpConnection::StaticExpired).contains("다시 발급"));
    let revoke = ConfigTarget::mcp_token_revoke(&with, r1()).unwrap();
    assert!(!revoke.loosens());
    let issue = ConfigTarget::mcp_token_issue(&manual, r1()).unwrap();
    assert!(issue.loosens());
    let mut d = open(issue, t0);
    assert!(d.warnings().iter().any(|w| w.contains("한 번만")));
    assert!(d.prompts().is_empty(), "the review asks for the word");
    d.on_drawn(t0);
    let first = d.confirm().unwrap();
    assert!(matches!(&first, ConfigChange::McpStaticTokenIssue(i) if i.confirm.is_none()));
    let target = ConfigTarget::mcp_review(
        first,
        review(
            McpReviewAction::StaticToken,
            Some('1'),
            MCP_STATIC_TOKEN_WORD,
        ),
        inst(1),
    )
    .unwrap();
    let mut d = open(target, t0);
    assert_eq!(d.prompts()[0].label, text::MCP_WORD_PROMPT_TOKEN);
    d.set_typed(0, "읽기토큰발급");
    assert!(d.confirm().is_none());
    d.set_typed(0, MCP_STATIC_TOKEN_WORD);
    assert!(matches!(
        d.confirm(),
        Some(ConfigChange::McpStaticTokenIssue(i)) if i.confirm.is_some()
    ));
}

// ------------------------------------------------------------------ port, verified versions

#[test]
fn the_port_and_the_verified_versions_are_checked_before_a_dialog() {
    let t0 = Instant::now();
    let s = status(features_off(), vec![]);
    for bad in ["", "abc", "80", "1023", "70000", "-1"] {
        assert!(
            ConfigTarget::mcp_port_set(bad, &s, r1()).is_err(),
            "{bad:?}"
        );
    }
    let target = ConfigTarget::mcp_port_set(" 48000 ", &s, r1()).unwrap();
    assert!(target.loosens());
    let mut d = open(target, t0);
    assert!(d.lines().join("\n").contains("47123"), "the default shown");
    d.on_drawn(t0);
    match d.confirm() {
        Some(ConfigChange::McpPortSet(p)) => {
            assert_eq!(p.port, 48000);
            assert_eq!(p.expected_revision.get(), 2);
        }
        other => panic!("{other:?}"),
    }
    // Verified versions: "only after you tried it yourself" is said where one is added.
    assert!(ConfigTarget::mcp_verified_add(McpAdapter::Claude, "1.0 50", &s, r1()).is_err());
    assert!(
        ConfigTarget::mcp_verified_add(McpAdapter::Codex, "0.46.0", &s, r1()).is_err(),
        "listed"
    );
    let target = ConfigTarget::mcp_verified_add(McpAdapter::Claude, "1.0.50", &s, r1()).unwrap();
    assert!(target.loosens());
    let mut d = open(target, t0);
    assert!(
        d.warnings()
            .iter()
            .any(|w| w == text::MCP_VERIFIED_ONLY_TRIED)
    );
    assert!(text::MCP_VERIFIED_ONLY_TRIED.contains("직접 써 보고 확인한 버전만"));
    d.on_drawn(t0);
    let first = d.confirm().unwrap();
    assert!(
        matches!(&first, ConfigChange::CliVerifiedSet(v) if v.confirm.is_none() && v.expected_revision.get() == 7)
    );
    let target = ConfigTarget::mcp_review(
        first,
        review(McpReviewAction::CliVerified, None, CLI_VERIFIED_WORD),
        inst(1),
    )
    .unwrap();
    let mut d = open(target, t0);
    assert_eq!(d.prompts()[0].label, text::MCP_WORD_PROMPT_VERIFIED);
    assert!(
        d.warnings()
            .iter()
            .any(|w| w == text::MCP_VERIFIED_ONLY_TRIED)
    );
    d.set_typed(0, "실제확인완료");
    assert!(d.confirm().is_none());
    d.set_typed(0, CLI_VERIFIED_WORD);
    assert!(matches!(d.confirm(), Some(ConfigChange::CliVerifiedSet(v)) if v.confirm.is_some()));
    // Removing narrows.
    let v = &s.verified.as_slice()[0];
    let target = ConfigTarget::mcp_verified_remove(v, &s, r1());
    assert!(!target.loosens());
}

// ------------------------------------------------------------------ the lock

#[test]
fn the_lock_allows_only_the_narrowing_mcp_changes() {
    let t0 = Instant::now();
    let locked = Spec {
        lock: Some(bridge_admin::proto::SaveState::Saved),
        ..Spec::default()
    };
    let mut on = features_off();
    on[0] = feature(McpFeature::McpServer, true, true, true);
    let s_on = status(on, vec![]);
    let s = status(features_off(), vec![]);
    let auto = agent('1', McpConnection::Auto);
    let mut with = agent('1', McpConnection::StaticRo);
    with.static_token = true;
    let p = preview('1', Some(plan(McpChange::Replaced)), true);
    for (target, allowed) in [
        (
            ConfigTarget::mcp_feature_set(&s, McpFeature::McpServer, true, r1()).unwrap(),
            false,
        ),
        (
            ConfigTarget::mcp_port_set("48000", &s, r1()).unwrap(),
            false,
        ),
        (
            ConfigTarget::mcp_verified_add(McpAdapter::Claude, "1.0.50", &s, r1()).unwrap(),
            false,
        ),
        (ConfigTarget::mcp_apply(&auto, &p, r1()).unwrap(), false),
        (ConfigTarget::mcp_token_issue(&auto, r1()).unwrap(), false),
        (
            ConfigTarget::mcp_feature_set(&s_on, McpFeature::McpServer, false, r1()).unwrap(),
            true,
        ),
        (
            ConfigTarget::mcp_verified_remove(&s.verified.as_slice()[0], &s, r1()),
            true,
        ),
        (ConfigTarget::mcp_remove(&auto, r1()).unwrap(), true),
        (ConfigTarget::mcp_restore(&auto, r1()), true),
        (ConfigTarget::mcp_token_revoke(&with, r1()).unwrap(), true),
    ] {
        let mut vm = connected_vm(&locked, t0);
        assert!(vm.config_locked());
        assert_eq!(vm.open_config(target.clone(), t0), allowed, "{target:?}");
    }
    let said = text::config_outcome(
        ConfigScreen::Mcp,
        &ChangeOutcome::NotRun(Refusal::Error(ErrorCode::ConfigLocked)),
    );
    assert!(said.contains("긴급 차단"), "{said}");
}

// ------------------------------------------------------------------ the token

#[test]
fn the_token_is_taken_out_of_the_answer_and_never_printed() {
    let mut ok = OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::McpStaticTokenIssued(McpStaticTokenIssued {
            profile_id: id('1'),
            token: McpStaticToken::new(SECRET).unwrap(),
        }),
        save: ConfigSave::Saved,
    });
    let (profile, token) = take_token(&mut ok).expect("the token");
    assert_eq!(profile, id('1'));
    // What stays in the answer is the placeholder: not in its Debug, not in its text.
    let kept = format!("{ok:?}");
    assert!(!kept.contains(SECRET), "{kept}");
    match &ok {
        OkResult::ConfigSaved(ConfigSaved {
            change: ConfigDone::McpStaticTokenIssued(i),
            ..
        }) => assert_eq!(i.token.expose(), TOKEN_PLACEHOLDER),
        other => panic!("{other:?}"),
    }
    let line = text::ok_result(&ok);
    assert!(
        !line.contains(SECRET) && !line.contains(TOKEN_PLACEHOLDER),
        "{line}"
    );
    // Taken once: a second time finds only the placeholder (never the value).
    let again = take_token(&mut ok).map(|(_, t)| t.expose().to_owned());
    assert_eq!(again.as_deref(), Some(TOKEN_PLACEHOLDER));
    let reveal = TokenReveal::new(profile, Some("코드 도우미".to_owned()), inst(1), token);
    assert_eq!(reveal.value(), SECRET, "only for its one window");
    let debug = format!("{reveal:?}");
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(debug.contains("redacted"));
    assert_eq!(reveal.agent(), "코드 도우미");
    // Any other answer is left alone.
    let mut other = OkResult::McpRefused(McpRefusedView {
        reason: McpReason::FeatureOff,
    });
    assert!(take_token(&mut other).is_none());
    // The placeholder is a valid token (the answer keeps its shape).
    assert!(McpStaticToken::new(TOKEN_PLACEHOLDER).is_ok());
}

// ------------------------------------------------------------------ the model list step

#[test]
fn the_model_list_step_picks_from_the_static_list_and_is_reviewed() {
    let t0 = Instant::now();
    let view = participant(AiAdapterKind::Claude);
    let mut form = ModelListForm::new(&view, r1());
    assert_eq!(form.adapter(), Some(McpAdapter::Claude));
    let c = catalog(AiAdapterKind::Claude, &["fast-1", "deep-2"]);
    assert_eq!(form.suggestions(Some(&c)).len(), 2);
    assert!(
        form.suggestions(Some(&catalog(AiAdapterKind::Codex, &["x"])))
            .is_empty()
    );
    assert!(form.suggestions(None).is_empty());
    // Unchanged: nothing to save.
    assert!(ConfigTarget::ai_model_default(&form).is_err());
    form.pick(&c.suggested_models.as_slice()[1]);
    assert_eq!(form.typed, "deep-2");
    let target = ConfigTarget::ai_model_default(&form).unwrap();
    let change = open(target, t0).confirm().unwrap();
    match &change {
        ConfigChange::ExecProfileModelSet(m) => {
            assert_eq!(m.model.as_ref().map(|n| n.as_str()), Some("deep-2"));
            assert!(m.confirm.is_none(), "the review follows");
        }
        other => panic!("{other:?}"),
    }
    // Free text works too.
    form.typed = " typed-3 ".to_owned();
    assert!(ConfigTarget::ai_model_default(&form).is_ok());
    // `generic`: nothing to detect.
    assert_eq!(
        ModelListForm::new(&participant(AiAdapterKind::Generic), r1()).adapter(),
        None
    );
    // Said every time: a static list, not from the CLI, unverified.
    let notes = text::AI_MODEL_LIST_NOTES.join("\n");
    assert!(notes.contains("정적인 제안 목록"), "{notes}");
    assert!(notes.contains("CLI에서 읽어 온 것이 아닙니다"), "{notes}");
    assert!(notes.contains("확인되지 않은"), "{notes}");
}

// ------------------------------------------------------------------ texts

/// Every MCP text: in the wording scan of `wording_tests` too.
pub(super) fn mcp_texts() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.extend(
        text::MCP_NOTES
            .iter()
            .chain(text::MCP_COLUMNS.iter())
            .chain(text::MCP_APPLY_WARNINGS.iter())
            .chain(text::MCP_TOKEN_WINDOW_LINES.iter())
            .chain(text::AI_MODEL_LIST_NOTES.iter())
            .map(|s| (*s).to_owned()),
    );
    for s in [
        text::MCP_GUIDE_ALWAYS,
        text::MCP_SERVER_OFF_NOTE,
        text::MCP_AGENTS_TITLE,
        text::MCP_AGENTS_EMPTY,
        text::MCP_DETECT_BUTTON,
        text::MCP_PREVIEW_BUTTON,
        text::MCP_APPLY_BUTTON,
        text::MCP_REMOVE_BUTTON,
        text::MCP_RESTORE_BUTTON,
        text::MCP_TOKEN_ISSUE_BUTTON,
        text::MCP_TOKEN_REVOKE_BUTTON,
        text::MCP_COPY_BUTTON,
        text::MCP_COPY_NOTE,
        text::MCP_DETECT_TITLE,
        text::MCP_DETECT_STATIC,
        text::MCP_CAPABILITIES_UNVERIFIED,
        text::MCP_PREVIEW_TITLE,
        text::MCP_PREVIEW_NONE,
        text::MCP_PREVIEW_AGAIN,
        text::MCP_DIFF_LABEL,
        text::MCP_NO_PLAN,
        text::MCP_APPLY_OFF_WHY,
        text::MCP_MANUAL_TITLE,
        text::MCP_FEATURES_TITLE,
        text::MCP_FEATURES_NOTE,
        text::MCP_FEATURE_ON_BUTTON,
        text::MCP_FEATURE_OFF_BUTTON,
        text::MCP_FEATURE_NOT_BUILT,
        text::MCP_FEATURE_NOT_LISTED,
        text::MCP_FEATURE_SAME,
        text::MCP_PORT_SECTION,
        text::MCP_PORT_NOTE,
        text::MCP_PORT_LABEL,
        text::MCP_PORT_BUTTON,
        text::MCP_PORT_SAME,
        text::MCP_VERIFIED_TITLE,
        text::MCP_VERIFIED_EMPTY,
        text::MCP_VERIFIED_ONLY_TRIED,
        text::MCP_ADAPTER_LABEL,
        text::MCP_VERSION_LABEL,
        text::MCP_VERIFIED_ADD_BUTTON,
        text::MCP_VERIFIED_REMOVE_BUTTON,
        text::MCP_FEATURE_ON_TITLE,
        text::MCP_FEATURE_OFF_TITLE,
        text::MCP_PORT_TITLE,
        text::MCP_VERIFIED_ADD_TITLE,
        text::MCP_VERIFIED_REMOVE_TITLE,
        text::MCP_APPLY_TITLE,
        text::MCP_REMOVE_TITLE,
        text::MCP_RESTORE_TITLE,
        text::MCP_TOKEN_ISSUE_TITLE,
        text::MCP_TOKEN_REVOKE_TITLE,
        text::MCP_REVIEW_OPEN,
        text::MCP_FEATURE_OFF_CONFIRM,
        text::MCP_PORT_CONFIRM,
        text::MCP_VERIFIED_REMOVE_CONFIRM,
        text::MCP_APPLY_CONFIRM,
        text::MCP_REMOVE_CONFIRM,
        text::MCP_RESTORE_CONFIRM,
        text::MCP_TOKEN_REVOKE_CONFIRM,
        text::MCP_FIRST_SEND_NOTE,
        text::MCP_TOKEN_ONCE_WARNING,
        text::MCP_TOKEN_REVOKE_WARNING,
        text::MCP_REVIEW_AGAIN,
        text::MCP_WORD_PROMPT_FEATURE,
        text::MCP_WORD_PROMPT_VERIFIED,
        text::MCP_WORD_PROMPT_APPLY,
        text::MCP_WORD_PROMPT_RESTORE,
        text::MCP_WORD_PROMPT_TOKEN,
        text::MCP_WORD_PROMPT_OTHER,
        text::MCP_PREVIEW_OTHER_AGENT,
        text::MCP_APPLY_NO_PLAN,
        text::MCP_APPLY_NOT_AUTO,
        text::MCP_APPLY_UNCHANGED,
        text::MCP_REMOVE_NOT_AUTO,
        text::MCP_TOKEN_ALREADY,
        text::MCP_TOKEN_NONE,
        text::MCP_TOKEN_WINDOW_TITLE,
        text::MCP_TOKEN_COPY,
        text::MCP_TOKEN_CLOSE,
        text::AI_MODEL_LIST_BUTTON,
        text::AI_MODEL_LIST_TITLE,
        text::AI_MODEL_LIST_NO_ADAPTER,
        text::AI_MODEL_LIST_DETECT_AGAIN,
        text::AI_MODEL_LIST_PICK,
        text::AI_MODEL_LIST_FREE,
        text::AI_MODEL_LIST_SAVE,
    ] {
        out.push(s.to_owned());
    }
    for screen in [
        ConfigScreen::Mcp,
        ConfigScreen::McpDetect,
        ConfigScreen::McpPreview,
    ] {
        out.push(text::config_list_name(screen).to_owned());
    }
    for f in McpFeature::ALL {
        out.push(text::mcp_feature_name(*f).to_owned());
        for (built, on, eff) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            out.push(text::mcp_feature_line(&feature(*f, built, on, eff)));
            out.extend(text::mcp_feature_set_lines(
                &feature(*f, built, on, eff),
                !on,
            ));
        }
    }
    for a in McpAdapter::ALL {
        out.push(text::mcp_adapter_name(*a).to_owned());
        out.extend(text::mcp_verified_add_lines(*a, "1.0.50"));
        out.extend(text::mcp_verified_remove_lines(*a, "1.0.50"));
        out.push(text::mcp_version_listed(*a, "1.0.50"));
    }
    for s in [
        text::MCP_LANE_CONNECTED,
        text::MCP_LANE_LEFTOVER,
        text::MCP_LANE_REMOVE_BY_HAND,
    ] {
        out.push(s.to_owned());
    }
    for a in McpAdapter::ALL {
        out.push(text::mcp_lane_remove_command(*a).to_owned());
    }
    for c in McpConnection::ALL {
        let lane = agent('1', *c);
        out.push(text::mcp_lane_connection(*c).to_owned());
        out.extend(text::mcp_agent_cells(&lane));
        let mut a = agent('1', *c);
        a.lane_config = false;
        out.push(text::mcp_connection(*c).to_owned());
        out.extend(text::mcp_agent_cells(&a));
        out.push(text::mcp_agent_title(&a));
        out.extend(text::mcp_remove_lines(&a));
        out.extend(text::mcp_restore_lines(&a));
        out.extend(text::mcp_token_issue_lines(&a));
        out.extend(text::mcp_token_revoke_lines(&a));
    }
    for s in McpDetectSource::ALL {
        out.push(text::mcp_detect_source(*s).to_owned());
    }
    for c in McpChange::ALL {
        out.push(text::mcp_change(*c).to_owned());
    }
    for r in McpReason::ALL {
        out.push(text::mcp_reason(*r).to_owned());
        out.push(text::mcp_refused_line(*r));
        out.push(text::ok_result(&OkResult::McpRefused(McpRefusedView {
            reason: *r,
        })));
        let mut d = detected('1');
        d.reason = Some(*r);
        out.extend(text::mcp_detected_lines(&d));
        let mut p = preview('1', Some(plan(McpChange::Added)), false);
        p.reason = Some(*r);
        out.extend(text::mcp_preview_lines(&p));
    }
    for action in McpReviewAction::ALL {
        let r = review(*action, Some('1'), MCP_FEATURE_WORD);
        out.push(text::mcp_review_title(*action).to_owned());
        out.push(text::mcp_review_confirm(*action).to_owned());
        out.extend(text::mcp_review_lines(&r));
        for again in [false, true] {
            out.extend(text::mcp_review_warnings(&r, again));
        }
        out.push(text::ok_result(&OkResult::McpReview(r)));
    }
    let mut d = detected('1');
    d.auto_apply = true;
    d.capabilities_verified = true;
    d.version = None;
    out.extend(text::mcp_detected_lines(&d));
    out.push(text::mcp_detected_summary(&d));
    out.push(text::ok_result(&OkResult::McpDetected(d)));
    out.push(text::ok_result(&OkResult::McpStatus(status(
        features_off(),
        vec![],
    ))));
    out.push(text::ok_result(&OkResult::McpPreview(preview(
        '1', None, true,
    ))));
    out.extend(text::mcp_apply_lines(
        &agent('1', McpConnection::Auto),
        &preview('1', Some(plan(McpChange::Replaced)), true),
    ));
    out.push(text::mcp_guide_label(&guide()));
    out.push(text::mcp_port_bad("80"));
    out.push(text::mcp_version_bad("1 0"));
    out.push(text::mcp_port_current(47123, false));
    out.push(text::mcp_port_current(48000, true));
    out.extend(text::mcp_port_lines(47123, false, 48000));
    out.push(text::mcp_omitted(3).unwrap());
    for code in [
        ErrorCode::ConfigLocked,
        ErrorCode::ItemNotFound,
        ErrorCode::InvalidSetting,
        ErrorCode::AlreadyExists,
        ErrorCode::TooMany,
        ErrorCode::FileUnreadable,
    ] {
        out.push(text::mcp_error(code).unwrap().to_owned());
        out.push(text::config_outcome(
            ConfigScreen::Mcp,
            &ChangeOutcome::NotRun(Refusal::Error(code)),
        ));
    }
    let written = |changed, backup: Option<&str>| McpWritten {
        profile_id: id('1'),
        adapter: McpAdapter::Gemini,
        changed,
        after_hash: sha('a'),
        backup: backup.map(|b| McpBackupId::new(b).unwrap()),
    };
    let backup = Some("gemini-1733000000000-0123456789ab");
    for done in [
        ConfigDone::McpFeatureSaved(McpFeatureSaved {
            feature: McpFeature::McpRead,
            on: true,
            revision: rev(5),
        }),
        ConfigDone::McpFeatureSaved(McpFeatureSaved {
            feature: McpFeature::McpRead,
            on: false,
            revision: rev(6),
        }),
        ConfigDone::McpPortSaved(McpPortSaved {
            port: 48000,
            revision: rev(3),
        }),
        ConfigDone::CliVerifiedSaved(CliVerifiedSaved {
            adapter: McpAdapter::Claude,
            version: McpVersionText::new("1.0.50").unwrap(),
            revision: rev(8),
        }),
        ConfigDone::CliVerifiedRemoved(CliVerifiedSaved {
            adapter: McpAdapter::Claude,
            version: McpVersionText::new("1.0.50").unwrap(),
            revision: rev(9),
        }),
        ConfigDone::McpApplied(written(true, backup)),
        ConfigDone::McpApplied(written(false, None)),
        ConfigDone::McpRemoved(written(true, backup)),
        ConfigDone::McpRestored(written(true, backup)),
        ConfigDone::McpStaticTokenIssued(McpStaticTokenIssued {
            profile_id: id('1'),
            token: McpStaticToken::new(SECRET).unwrap(),
        }),
        ConfigDone::McpStaticTokenRevoked(ExecProfileRef {
            profile_id: id('1'),
        }),
    ] {
        out.push(text::ok_result(&OkResult::ConfigSaved(ConfigSaved {
            change: done,
            save: ConfigSave::Saved,
        })));
    }
    out.extend(mcp_audit_names());
    out
}

#[test]
fn every_mcp_text_is_plain_and_never_holds_a_token() {
    let texts = mcp_texts();
    for t in &texts {
        assert!(!t.is_empty());
        assert!(!t.contains("실패"), "{t}");
        assert!(!t.contains(SECRET), "{t}");
        assert!(!t.contains(TOKEN_PLACEHOLDER), "{t}");
        for word in FORBIDDEN {
            assert!(!t.contains(word), "{word}: {t}");
        }
    }
    // The real connection is unverified in this build, and an unverified version is changed only
    // after the owner's review and typed word, with a warning (owner decision 2026-12-10).
    let notes = text::MCP_NOTES.join("\n");
    assert!(notes.contains("직접 확인하지 않은 버전도"), "{notes}");
    assert!(notes.contains("확인 안 된 버전"), "{notes}");
    assert!(notes.contains("혼자서 고치지 않습니다"), "{notes}");
    assert!(
        notes.contains("실제 CLI와의 연결을 확인하지 않았습니다"),
        "{notes}"
    );
    // A word unknown to the screen gets the generic prompt.
    assert_eq!(
        text::mcp_word_prompt("다른 말"),
        text::MCP_WORD_PROMPT_OTHER
    );
    // Daemon text goes through `safe_name`, line by line.
    assert_eq!(text::safe_lines("a\nb"), "a\nb");
    assert!(text::safe_lines("a\u{202E}b").contains("U+"));
    // No word in the text that this screen's sources hold.
    let source = include_str!("../mcp.rs");
    for word in FORBIDDEN {
        assert!(!source.contains(word), "mcp.rs: {word}");
    }
}

/// The five MCP audit events have Korean names wherever the audit list is shown.
pub(super) fn mcp_audit_names() -> Vec<String> {
    [
        "mcpFeatureChanged",
        "mcpSettingsChanged",
        "cliVerifiedChanged",
        "mcpRegistrationChanged",
        "mcpStaticTokenChanged",
    ]
    .iter()
    .map(|w| text::audit_event(&bridge_admin::proto::Label::from_stored(w)).to_owned())
    .collect()
}

#[test]
fn the_mcp_audit_events_have_korean_names() {
    let names = mcp_audit_names();
    assert_eq!(names.len(), 5);
    for n in &names {
        assert_ne!(n, "알 수 없는 사건");
        assert!(!n.contains("실패"));
    }
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5, "{names:?}");
}

/// The browser's switches (owner decision 2026-12-17): off when one of the four is built and
/// off; not built or unknown is not "off"; remote control never counts.
#[test]
fn the_browser_switches_off_are_seen() {
    let all_on = |extra: Vec<McpFeatureView>| {
        let mut v: Vec<McpFeatureView> = mcp::BROWSER_SWITCHES
            .iter()
            .map(|f| feature(*f, true, true, true))
            .collect();
        v.extend(extra);
        status(v, Vec::new())
    };
    assert!(!mcp::browser_switches_off(None));
    let on = all_on(vec![feature(McpFeature::BrowserRemoteControl, true, false, false)]);
    assert!(!mcp::browser_switches_off(Some(&on)));
    let mut off = all_on(Vec::new());
    let mut v = off.features.as_slice().to_vec();
    v[2].owner_on = false;
    off.features = Bounded::new(v.clone()).unwrap();
    assert!(mcp::browser_switches_off(Some(&off)));
    v[2].built = false;
    off.features = Bounded::new(v).unwrap();
    assert!(!mcp::browser_switches_off(Some(&off)));
}
