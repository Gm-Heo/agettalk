//! The texts added for the screens of slices G4 and G5: names are checked again, times are
//! never "never", and no text says "실패" or promises "정상".

use bridge_admin::proto::{SaveState, UnixTime};
use bridge_admin::transport::{StopResult, Unconfirmed};

use crate::text;

#[test]
fn rejected_name_characters_are_shown_as_code_points() {
    assert_eq!(text::safe_name("Pixel 8"), "Pixel 8");
    assert_eq!(text::safe_name("내 폰"), "내 폰");
    assert_eq!(text::safe_name("a\u{202E}b"), "aU+202Eb");
    assert_eq!(text::safe_name("x\u{0007}"), "xU+0007");
    assert_eq!(text::safe_name("폰\u{1F4F1}"), "폰U+1F4F1");
    assert_eq!(text::device_name(Some("a\u{200B}")), "\"aU+200B\"");
    assert_eq!(text::device_name(None), text::UNNAMED);
}

#[test]
fn times_are_utc_and_never_never() {
    assert_eq!(
        text::unix_time(UnixTime::from_seconds(0)),
        "1970-01-01 00:00 UTC"
    );
    assert_eq!(
        text::unix_time(UnixTime::from_seconds(1_767_225_600 + 3_661)),
        "2026-01-01 01:01 UTC"
    );
    assert_eq!(
        text::unix_time(UnixTime::from_seconds(951_782_400)),
        "2000-02-29 00:00 UTC"
    );
    let none = text::unix_time(UnixTime::from_seconds(-1));
    assert!(none.contains("표시할 수 없는"), "{none}");
}

#[test]
fn new_texts_never_say_failed_or_normal() {
    let mut texts: Vec<String> = [
        text::SENDING,
        text::NO_SESSION,
        text::OTHER_RUN,
        text::UNBUILDABLE,
        text::EXTERNAL_ACCESS,
        text::DEV_BUILD_NOTE,
        text::UNLOCK_CHECKBOX,
        text::DIALOG_KEYS,
        text::DEVICES_NOTE,
        text::DEVICES_OUT_OF_ORDER,
        text::REVOKE_BODY,
        text::AUDIT_NOTE,
        text::AUDIT_WRITE_NOTE,
        text::NO_KNOWN_WARNINGS,
        text::WARNINGS_STAY,
        text::EXIT_CODES_NOTE,
        text::RECOVER_CONSOLE_NOTE,
        text::SHUTDOWN_NOTE,
        text::ABANDON_BUTTON,
    ]
    .map(str::to_owned)
    .to_vec();
    texts.push(text::worker_not_sent(text::NO_SESSION));
    texts.push(text::unlock_body(Some(4)));
    texts.push(text::unlock_body(None));
    texts.push(text::stop_result(&StopResult::Unconfirmed(
        Unconfirmed::NoReply,
    )));
    texts.push(text::fingerprint_line(None));
    texts.extend(text::daemon_exit_table());
    texts.extend(text::recover_exit_table());
    texts.extend(text::force_observed(None, 3));
    for s in [
        SaveState::Pending,
        SaveState::Saved,
        SaveState::NotSaved,
        SaveState::Unknown,
        SaveState::SavedRollbackProtectionBehind,
    ] {
        texts.push(text::revocation_save(s).to_owned());
    }
    // 101 and the abort code (0xC0000409 on Windows, 134 elsewhere) each have their own row.
    assert_eq!(text::daemon_exit_table().len(), 10);
    assert_eq!(text::recover_exit_table().len(), 8);
    for t in &texts {
        assert!(!t.contains("실패"), "{t:?}");
        let normal = t
            .replace("정상 종료", "")
            .replace("‘정상’이라는 뜻이 아닙니다", "");
        assert!(!normal.contains("정상"), "{t:?}");
    }
    // An unconfirmed stop is never "not run".
    let unconfirmed = text::stop_result(&StopResult::Unconfirmed(Unconfirmed::NoReply));
    assert!(!unconfirmed.contains("실행되지 않"), "{unconfirmed}");
}

/// Every stored audit name the bridge sends without a wire name (bridge-daemon
/// `admin::map::audit_event`) has its own Korean name in `agettalk-admin audit`.
#[test]
fn every_stored_audit_event_has_a_name() {
    let stored = [
        "configChanged",
        "roomCreated",
        "remoteConnect",
        "remoteCommand",
        "remoteDenied",
        "roomDeleted",
        "execProfileCreated",
        "execProfileUpdated",
        "execProfileApproved",
        "execProfileDisabled",
        "execIdentityMismatch",
        "aiRoomCreated",
        "aiRoomStarted",
        "aiRoomEnded",
        "leaseTakeover",
        "aiApproval",
        "historyOrphanCleared",
        "deviceCertRenewed",
        "connectionRefused",
        "historyCleared",
        "cliSessionsEnded",
        "serverCertRenewed",
        "serverKeyPrepared",
        "serverKeyCancelled",
        "serverKeyReplaced",
        "deviceCaReplaced",
        "retentionPruned",
        "aiGroupParticipantChanged",
        "aiSettingsChanged",
        "mcpFeatureChanged",
        "mcpSettingsChanged",
        "cliVerifiedChanged",
        "mcpRegistrationChanged",
        "mcpStaticTokenChanged",
        "scheduleChanged",
        "attachPlaced",
        "browserCredentialFill",
        "browserCredentialApproval",
        "browserRemoteControl",
    ];
    let mut names: Vec<_> = stored
        .iter()
        .map(|w| text::audit_event(&bridge_admin::proto::Label::from_stored(w)))
        .collect();
    for (w, n) in stored.iter().zip(&names) {
        assert_ne!(*n, "알 수 없는 사건", "{w}");
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), stored.len(), "each name its own");
}
