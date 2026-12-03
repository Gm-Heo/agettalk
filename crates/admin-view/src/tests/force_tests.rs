//! `ForceScreenRecorder` and the confirmation phrase. A real `ForceWarning` only comes from a
//! session's reply, so the dialog itself can't be built here (see the report on API gaps).

use std::time::Instant;

use bridge_admin::proto::{ForceRisk, ForceWarningScreen, Lifecycle, SavingStopped, UnsavedState};

use super::{Spec, uuid};
use crate::force::{ForceScreenRecorder, force_phrase};
use crate::text;

#[test]
fn recorder_needs_all_seven_parts() {
    let spec = Spec {
        lifecycle: Lifecycle::BlockedUnsaved,
        revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
        ..Spec::default()
    };
    let snap = spec.snapshot();
    let details = snap.unsaved.details().unwrap();
    let t0 = Instant::now();

    let mut r = ForceScreenRecorder::new();
    let steps: [&dyn Fn(&mut ForceScreenRecorder); 7] = [
        &|r| ForceRisk::ALL.iter().for_each(|k| r.risk(*k).unwrap()),
        &|r| r.counts(details.counts()).unwrap(),
        &|r| r.items(details.items(), details.items_omitted()).unwrap(),
        &|r| r.running(details.running_operations()).unwrap(),
        &|r| r.saving(SavingStopped::NotReported).unwrap(),
        &|r| r.concerns(&snap.unsaved.concerns()).unwrap(),
        &|r| r.observed(snap.unsaved.observed(), t0).unwrap(),
    ];
    for (i, step) in steps.iter().enumerate() {
        assert!(!r.is_complete(), "complete before part {i}");
        step(&mut r);
    }
    assert!(r.is_complete());
    assert_eq!(r.risks, ForceRisk::ALL.to_vec());
    assert_eq!(r.items.as_ref().unwrap().0.len(), 1);

    // Leaving out one risk isn't complete either.
    let mut partial = r.clone();
    partial.risks.pop();
    assert!(!partial.is_complete());
    for risk in ForceRisk::ALL {
        assert!(text::force_risk(risk).starts_with('▲'));
    }
}

#[test]
fn phrase_is_force_and_last_four_digits() {
    let spec = Spec::default();
    let snap = spec.snapshot();
    // The helper uses revision 412.
    assert_eq!(force_phrase(snap.unsaved.revision()), "FORCE 0412");
}
