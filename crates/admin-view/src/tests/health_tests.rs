//! The admin channel report comes from the daemon's `adminChannel` (A32), read with
//! `shown_problem`: `none` is never "healthy", an unknown label is uncertain, lost instances are
//! always proven, and the restart advice puts the network first.

use std::time::Instant;

use bridge_admin::proto::{AdminChannel, AdminChannelProblem, OkResult, SafeU64};

use super::{Spec, inst, last, secs, via_json};
use crate::actions::Link;
use crate::app::AppVm;
use crate::freshness::Freshness;
use crate::health::{AdminChannelReport, ChannelProblem, Warning, warnings};
use crate::status::StateKind;
use crate::text;

fn channel(problem: AdminChannelProblem, restart: bool, lost: u64) -> AdminChannel {
    AdminChannel {
        problem,
        restart_advised: restart,
        lost_instances: SafeU64::new(lost).unwrap(),
    }
}

fn vm_with(state: StateKind, at: Instant) -> AppVm {
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        at,
    );
    vm.on_state(
        last(state, 1, 1, 1, at),
        &bridge_admin::proto::StateLog::new(),
        at,
    )
    .unwrap();
    vm
}

#[test]
fn channel_line_comes_from_the_wire_value() {
    let t0 = Instant::now();
    for (wire, problem, line_has) in [
        (
            channel(AdminChannelProblem::None, false, 0),
            ChannelProblem::None,
            "알려진 이상 없음 (이상이 없다는 보장은 아님)",
        ),
        (
            channel(AdminChannelProblem::Uncertain, false, 0),
            ChannelProblem::Uncertain,
            "느리거나 응답하지 않을 수 있음",
        ),
        (
            channel(AdminChannelProblem::Proven, false, 3),
            ChannelProblem::Proven { lost_instances: 3 },
            "3개를 영구히 잃음",
        ),
        // Lost instances are proven whatever the label says.
        (
            channel(AdminChannelProblem::None, false, 2),
            ChannelProblem::Proven { lost_instances: 2 },
            "2개를 영구히 잃음",
        ),
    ] {
        let spec = Spec {
            channel: wire,
            ..Spec::default()
        };
        let vm = vm_with(spec.kind(), t0);
        let report = vm.channel(t0).expect("a state was read");
        assert_eq!(report.problem, Some(problem), "{wire:?}");
        let line = text::channel_line(Some(&report));
        assert!(line.contains(line_has), "{line}");
        assert!(!line.contains("정상"), "{line}");
    }
    // No state: unknown, never "no known problem".
    let vm = AppVm::new();
    assert_eq!(vm.channel(t0), None);
    let line = text::channel_line(vm.channel(t0).as_ref());
    assert!(line.contains("알 수 없음"), "{line}");
    assert!(!line.contains("알려진 이상 없음"), "{line}");
}

/// A label that this version doesn't know is decoded as `uncertain` and shown as such, never
/// as "no known problem".
#[test]
fn an_unknown_channel_value_shows_as_uncertain() {
    let t0 = Instant::now();
    let ok = via_json(
        Spec {
            channel: channel(AdminChannelProblem::None, false, 0),
            ..Spec::default()
        }
        .ok(),
        r#""adminChannel":{"problem":"none""#,
        r#""adminChannel":{"problem":"wobbly""#,
    );
    let OkResult::Snapshot(snapshot) = ok else {
        panic!("not a snapshot")
    };
    let vm = vm_with(StateKind::Full(Box::new(snapshot)), t0);
    let report = vm.channel(t0).unwrap();
    assert_eq!(report.problem, Some(ChannelProblem::Uncertain));
    let line = text::channel_line(Some(&report));
    assert!(line.contains("응답하지 않을 수 있음"), "{line}");
    assert!(!line.contains("알려진 이상 없음"), "{line}");
    assert_eq!(vm.warnings(t0), vec![Warning::ChannelUncertain]);
}

#[test]
fn an_old_state_keeps_problems_but_not_no_known_problem() {
    let t0 = Instant::now();
    let later = t0 + secs(6);
    let none = Spec {
        channel: channel(AdminChannelProblem::None, false, 0),
        ..Spec::default()
    };
    let vm = vm_with(none.kind(), t0);
    assert_eq!(vm.channel(later).unwrap().problem, None);
    assert!(text::channel_line(vm.channel(later).as_ref()).contains("확인되지 않음"));
    let lost = Spec {
        channel: channel(AdminChannelProblem::Proven, true, 1),
        ..Spec::default()
    };
    let vm = vm_with(lost.kind(), t0);
    let report = vm.channel(later).unwrap();
    assert_eq!(
        report.problem,
        Some(ChannelProblem::Proven { lost_instances: 1 })
    );
    assert!(report.restart_advised);
    let w = vm.warnings(later);
    assert!(
        w.contains(&Warning::ChannelLost { lost_instances: 1 }),
        "{w:?}"
    );
    assert!(w.contains(&Warning::RestartAdvised), "{w:?}");
}

#[test]
fn warnings_have_network_first_and_never_say_healthy() {
    let report = AdminChannelReport::from_wire(&channel(AdminChannelProblem::Uncertain, true, 0));
    let list = warnings(None, Freshness::Fresh, Some(&report));
    assert_eq!(
        list,
        vec![Warning::ChannelUncertain, Warning::RestartAdvised]
    );
    let advice = text::warning(Warning::RestartAdvised);
    let network = advice.find("네트워크 연결을 끊으세요").expect(&advice);
    let restart = advice.find("다시 시작하세요").expect(&advice);
    assert!(network < restart, "{advice}");
    #[cfg(windows)]
    assert!(advice.contains("작업 관리자로 끝내지 마세요"));
    #[cfg(not(windows))]
    assert!(advice.contains("강제로 끝내지 마세요"));
    for (i, step) in text::RESTART_STEPS.iter().enumerate() {
        assert!(advice.contains(step), "step {i}");
    }
    let lost = text::warning(Warning::ChannelLost { lost_instances: 2 });
    assert!(lost.contains("네트워크 연결을 끊으세요"), "{lost}");
    // The bar's line with the advice: the network first, too.
    let line = text::channel_line(Some(&report));
    assert!(line.contains(text::RESTART_STEPS[0]), "{line}");
    assert!(text::SAVING_STOPPED_STEPS[0].contains("네트워크를 끊으세요"));
    let none = text::channel_line(Some(&AdminChannelReport::from_wire(&channel(
        AdminChannelProblem::None,
        false,
        0,
    ))));
    assert!(
        none.contains("보장은 아님") && !none.contains("정상"),
        "{none}"
    );
    assert!(text::channel_line(None).contains("알 수 없음"));
}
