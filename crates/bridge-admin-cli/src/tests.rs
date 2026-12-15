//! Quick critical tests of what doesn't need a daemon. `tests/pipe.rs` has the real pipe.

use std::collections::VecDeque;
use std::time::Instant;

use admin_view::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome};
use bridge_admin::proto::{Empty, ErrorCode, Outcome, Refusal};
use bridge_admin::transport::{
    ConnectError, LastAttempt, LockNowResult, NotSentReason, NothingThisTime, Unconfirmed,
    UntrustedReason,
};
use zeroize::Zeroizing;

use crate::args::{Cmd, PairingCmd, parse};
use crate::codes::Code;
use crate::console::{
    Console, confirm_abandon, confirm_approve, confirm_force, confirm_revoke, confirm_unlock,
};
use crate::render;

/// Absolute paths on this OS. The Windows values are the ones these tests always used.
const ABS_DIR: &str = if cfg!(windows) { r"D:\x" } else { "/x" };
const ABS_KEY: &str = if cfg!(windows) {
    r"D:\keys\id_ed25519"
} else {
    "/keys/id_ed25519"
};

/// A console with typed lines. `reads` counts what was read: a refusal must read nothing.
struct Fake {
    terminal: bool,
    input: VecDeque<&'static str>,
    out: Vec<String>,
    reads: usize,
}

impl Fake {
    fn new(terminal: bool, input: &[&'static str]) -> Self {
        Fake {
            terminal,
            input: input.iter().copied().collect(),
            out: Vec::new(),
            reads: 0,
        }
    }
}

impl Console for Fake {
    fn stdin_is_terminal(&self) -> bool {
        self.terminal
    }
    fn stdout_is_terminal(&self) -> bool {
        self.terminal
    }
    fn print(&mut self, line: &str) {
        self.out.push(line.to_owned());
    }
    fn read_line(&mut self, _prompt: &str) -> Option<Zeroizing<String>> {
        self.reads += 1;
        self.input.pop_front().map(|s| Zeroizing::new(s.to_owned()))
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

#[test]
fn parsing() {
    let id = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";
    assert_eq!(parse(&argv(&["status"])).unwrap().cmd, Cmd::Status);
    assert_eq!(
        parse(&argv(&["unlock", "--epoch", "4"])).unwrap().cmd,
        Cmd::Unlock { number: 4 }
    );
    assert!(matches!(
        parse(&argv(&["revoke", id])).unwrap().cmd,
        Cmd::Revoke(_)
    ));
    assert_eq!(
        parse(&argv(&["pairing", "approve"])).unwrap().cmd,
        Cmd::Pairing(PairingCmd::Approve)
    );
    assert_eq!(
        parse(&argv(&["shutdown", "--force"])).unwrap().cmd,
        Cmd::Shutdown { force: true }
    );
    for words in [["stop", "--abandon"], ["shutdown", "--abandon"]] {
        assert_eq!(parse(&argv(&words)).unwrap().cmd, Cmd::Abandon);
    }
    let with_dir = parse(&argv(&["--data-dir", ABS_DIR, "lock"])).unwrap();
    assert_eq!(with_dir.cmd, Cmd::Lock);
    for bad in [
        &["unlock"][..],
        &["unlock", "--epoch", "-1"],
        &["unlock", "--epoch", "4", "--yes"],
        &["revoke", "0B7F1C2A-3D4E-4F50-8A6B-7C8D9E0F1A2B"],
        &["audit", "0"],
        &["audit", "101"],
        &["pairing", "approve", "--yes"],
        &["--data-dir", "relative", "status"],
        &["status", "--json"],
        &["stop", "--abandon", "--yes"],
        &["abandon"],
    ] {
        assert!(parse(&argv(bad)).is_err(), "{bad:?}");
    }
}

/// "Unconfirmed" is never "failed" or "not run", and its code is 4.
#[test]
fn unconfirmed_is_never_failed() {
    for o in [
        ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::NoReply)),
        ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::TimedOut)),
        ChangeOutcome::AnsweredEarlier(LastAttempt::NoReply(Unconfirmed::NoReply)),
    ] {
        let shown = render::change_not_answered(&o);
        assert_eq!(shown.code, Code::Unconfirmed);
        let all = shown.lines.join("\n");
        assert!(
            all.contains("결과 확인 안 됨 — 실행됐을 수도 있음"),
            "{all}"
        );
        for wrong in ["실패", "실행되지 않았", "차단 안 됨"] {
            assert!(!all.contains(wrong), "{all}");
        }
    }
    // The same for a lock whose reply was lost, and for a forced shutdown.
    let lock = render::lock_now(&LockNowResult::Unconfirmed(Unconfirmed::NoReply));
    assert_eq!(lock.code, Code::Unconfirmed);
    let all = lock.lines.join("\n");
    assert!(
        all.contains("결과 확인 안 됨") && !all.contains("실패") && !all.contains("차단 안 됨")
    );
    let force = render::force(&ForceOutcome::Unconfirmed(LastAttempt::NoReply(
        Unconfirmed::NoReply,
    )));
    assert_eq!(force.code, Code::Unconfirmed);
    assert!(!force.lines.join("\n").contains("실패"));
}

/// Each kind of result has its own code, and only a whole action's "not sent" or "not run"
/// is 1.
#[test]
fn result_codes() {
    let not_sent = |r| render::change_not_answered(&ChangeOutcome::NotSent(r)).code;
    assert_eq!(not_sent(NotSentReason::SessionClosed), Code::NotRun);
    assert_eq!(
        not_sent(NotSentReason::Connect(ConnectError::Unreachable(2))),
        Code::Unconfirmed
    );
    assert_eq!(
        not_sent(NotSentReason::Connect(ConnectError::UntrustedServer(
            UntrustedReason::WrongOwner
        ))),
        Code::Untrusted
    );
    let refused = ChangeOutcome::NotRun(Refusal::Error(ErrorCode::LockEpochMismatch));
    assert_eq!(render::change_not_answered(&refused).code, Code::NotRun);
    // A lock that wasn't sent this time is never "not locked": an earlier one may have locked.
    let lock = render::lock_now(&LockNowResult::NothingThisTime(NothingThisTime::NotSent(
        NotSentReason::DeadlinePassed,
    )));
    assert_eq!(lock.code, Code::Unconfirmed);
    assert!(lock.lines.join("\n").contains("이미 차단됐을 수 있습니다"));
    assert_eq!(
        render::outcome_code(&Outcome::StillLocked(Empty {})),
        Code::NotRun
    );
    assert_eq!(
        render::outcome_code(&Outcome::StillLockedRestartUncertain(Empty {})),
        Code::AppliedUnsaved
    );
    assert_eq!(
        render::outcome_code(&Outcome::Internal(Empty {})),
        Code::Unconfirmed
    );
    let all = [
        Code::Done,
        Code::NotRun,
        Code::Usage,
        Code::AppliedUnsaved,
        Code::Unconfirmed,
        Code::Untrusted,
        Code::VersionMismatch,
    ];
    assert_eq!(all.map(Code::as_i32), [0, 1, 2, 3, 4, 5, 6]);
}

/// Approve needs the six-digit code **and** `yes`, in that order, exactly.
#[test]
fn approve_needs_the_sas_and_yes() {
    for input in [
        &["yes"][..],
        &["", "yes"],
        &["12345", "yes"],
        &["123456 ", "yes"],
        &["654321", "yes"],
        &["123456", "y"],
        &["123456", "YES"],
        &["123456"],
    ] {
        let mut c = Fake::new(true, input);
        assert_eq!(
            confirm_approve(&mut c, "123456"),
            Err(Code::NotRun),
            "{input:?}"
        );
    }
    let mut c = Fake::new(true, &["123456", "yes"]);
    assert_eq!(confirm_approve(&mut c, "123456"), Ok(()));
}

/// Only `FORCE <last 4 digits>` exactly.
#[test]
fn force_needs_the_exact_phrase() {
    for typed in [
        "FORCE 0000",
        "force 0042",
        "FORCE 0042 ",
        "FORCE 42",
        "FORCE",
        "",
        "yes",
    ] {
        let mut c = Fake::new(true, &[typed]);
        assert_eq!(
            confirm_force(&mut c, "FORCE 0042"),
            Err(Code::NotRun),
            "{typed:?}"
        );
    }
    let mut c = Fake::new(true, &["FORCE 0042"]);
    assert_eq!(confirm_force(&mut c, "FORCE 0042"), Ok(()));
}

/// No confirmation from a pipe or a file, even with the right answer, and nothing is read.
#[test]
fn piped_input_is_refused() {
    let mut c = Fake::new(false, &["7"]);
    assert_eq!(confirm_unlock(&mut c, 7), Err(Code::Usage));
    assert_eq!(c.reads, 0);
    let id = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";
    let mut c = Fake::new(false, &[id]);
    assert_eq!(confirm_revoke(&mut c, id), Err(Code::Usage));
    let mut c = Fake::new(false, &["123456", "yes"]);
    assert_eq!(confirm_approve(&mut c, "123456"), Err(Code::Usage));
    let mut c = Fake::new(false, &["FORCE 0042"]);
    assert_eq!(confirm_force(&mut c, "FORCE 0042"), Err(Code::Usage));
    // The controls: the same answers at a console.
    let mut c = Fake::new(true, &["7"]);
    assert_eq!(confirm_unlock(&mut c, 7), Ok(()));
    let mut c = Fake::new(true, &["07"]);
    assert_eq!(confirm_unlock(&mut c, 7), Err(Code::NotRun));
}

/// Without a state, every line is "알 수 없음", never "unlocked" or "saved".
#[test]
fn missing_state_is_unknown() {
    let lines = render::status(None, Instant::now()).join("\n");
    assert!(lines.contains("차단 여부 알 수 없음"), "{lines}");
    assert!(lines.contains("종료 단계: 알 수 없음"), "{lines}");
    for wrong in ["해제 상태", "저장되었습니다", "정상"] {
        assert!(!lines.contains(wrong), "{lines}");
    }
}

#[test]
fn qr_renders_as_text_blocks() {
    let text = crate::run::qr_text(br#"{"v":1}"#).unwrap();
    assert!(text.contains('\u{2588}') || text.contains('\u{2580}'));
    assert!(text.lines().count() > 5);
}

/// `stop --abandon` needs the console before it connects, and exactly `ABANDON <4 digits>`.
#[test]
fn abandon_needs_the_console_and_the_phrase() {
    assert!(crate::run::needs_console(&Cmd::Abandon));
    let phrase = admin_view::abandon::abandon_phrase(42);
    assert_eq!(phrase, "ABANDON 0042");
    // From a pipe or a file: refused, nothing read, even with the right answer.
    let mut c = Fake::new(false, &["ABANDON 0042"]);
    assert_eq!(confirm_abandon(&mut c, &phrase), Err(Code::Usage));
    assert_eq!(c.reads, 0);
    for typed in [
        "ABANDON 0000",
        "abandon 0042",
        "ABANDON 0042 ",
        "ABANDON 42",
        "FORCE 0042",
        "ABANDON",
        "",
        "yes",
    ] {
        let mut c = Fake::new(true, &[typed]);
        assert_eq!(
            confirm_abandon(&mut c, &phrase),
            Err(Code::NotRun),
            "{typed:?}"
        );
    }
    let mut c = Fake::new(true, &["ABANDON 0042"]);
    assert_eq!(confirm_abandon(&mut c, &phrase), Ok(()));
}

/// The same codes as a forced shutdown, and an unsaved item points to `--force`.
#[test]
fn abandon_results_and_hints() {
    use bridge_admin::proto::NoAbandon;

    let refused = render::abandon(&AbandonOutcome::Refused(Refusal::Error(
        ErrorCode::NotStuck,
    )));
    assert_eq!(refused.code, Code::NotRun);
    let unsaved = render::abandon(&AbandonOutcome::Refused(Refusal::Error(
        ErrorCode::UnsavedChanged,
    )));
    assert!(unsaved.lines.join("\n").contains("--force"), "{unsaved:?}");
    let unconfirmed = render::abandon(&AbandonOutcome::Unconfirmed(LastAttempt::NoReply(
        Unconfirmed::TimedOut,
    )));
    assert_eq!(unconfirmed.code, Code::Unconfirmed);
    assert!(!unconfirmed.lines.join("\n").contains("실패"));
    let not_sent = render::abandon(&AbandonOutcome::NotSent(NotSentReason::Connect(
        ConnectError::UntrustedServer(UntrustedReason::WrongOwner),
    )));
    assert_eq!(not_sent.code, Code::Untrusted);
    let text = crate::run::no_abandon(NoAbandon::SomethingUnsaved);
    assert!(text.contains("shutdown --force"), "{text}");
    assert!(text.contains("아무것도 보내지 않았습니다"), "{text}");
    let text = crate::run::no_abandon(NoAbandon::NotStuck);
    assert!(text.contains("기다리세요"), "{text}");
    // The unreadable form says that nothing is known about what is unsaved.
    let mut screen = admin_view::abandon::AbandonScreenRecorder::new();
    use bridge_admin::proto::{AbandonRisk, AbandonWarningScreen, AbandonWhy};
    AbandonRisk::ALL
        .iter()
        .for_each(|r| screen.risk(*r).unwrap());
    screen.why(AbandonWhy::StateUnreadable).unwrap();
    screen.observed(None, Instant::now()).unwrap();
    let lines = crate::run::abandon_screen(&screen, Instant::now()).join("\n");
    assert!(lines.contains("상태를 읽을 수 없습니다"), "{lines}");
    assert!(lines.contains("종료 코드 5"), "{lines}");
}

/// S5-1: the configuration commands parse strictly; every change but a key import needs the
/// console, and the approval code is read only from an interactive console, six digits exactly.
#[test]
fn config_commands_parse_and_need_the_console() {
    use crate::args::{ApprovalKeyCmd, HostKeyCmd, KeyCmd, ProfileCmd};
    use crate::run::needs_console;
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    let ssh = ok(&[
        "profile",
        "create",
        "ssh",
        "--env",
        "prod",
        "--target",
        "support@host.example:22",
        "--log",
        "/var/log/app.log",
    ]);
    let Cmd::Profile(ProfileCmd::Create(spec)) = &ssh else {
        panic!("{ssh:?}");
    };
    assert_eq!(spec.logs.as_slice().len(), 1);
    assert!(needs_console(&ssh));
    let db = ok(&[
        "profile",
        "create",
        "db",
        "--env",
        "dev",
        "--target",
        "ro@[::1]:3306",
        "--database",
        "shop",
        "--read-only",
        "--tunnel",
        "jump@10.0.0.1:22",
    ]);
    let Cmd::Profile(ProfileCmd::Create(spec)) = &db else {
        panic!("{db:?}");
    };
    assert_eq!(spec.host.as_str(), "::1");
    assert_eq!(spec.dialect, Some(bridge_admin::proto::DbDialect::Mysql));
    assert!(spec.read_only && spec.tunnel.is_some());
    for bad in [
        &["profile", "create", "ssh", "--target", "u@h.example:22"][..],
        &[
            "profile",
            "create",
            "ssh",
            "--env",
            "prod",
            "--target",
            "u@h.example:0",
        ],
        &[
            "profile",
            "create",
            "ssh",
            "--env",
            "prod",
            "--target",
            "h.example:22",
        ],
        &[
            "profile",
            "create",
            "web",
            "--env",
            "prod",
            "--target",
            "u@h.example:22",
        ],
        &[
            "profile",
            "create",
            "db",
            "--env",
            "prod",
            "--target",
            "u@h:1",
            "--tls-anchor",
            "ca.der",
        ],
        &[
            "profile",
            "create",
            "db",
            "--env",
            "prod",
            "--target",
            "u@h:1",
            "--keep-tls",
        ],
        &[
            "profile", "create", "ssh", "--env", "prod", "--target", "u@h:1", "--force",
        ],
        &["profile", "disable", "prof-123"],
        &["key", "import", "k", r"relative\key"],
        &["hostkey", "approve", "h.example", "22", "SHA256:short"],
        &["approvalkey", "approve", "not-a-uuid", "sha256:x"],
    ] {
        assert!(parse(&argv(bad)).is_err(), "{bad:?}");
    }
    for (words, console) in [
        (&["profile", "list"][..], false),
        (&["key", "list"], false),
        (&["key", "import", "ops", ABS_KEY], false),
        (
            &["key", "remove", "key-0123456789abcdef0123456789abcdef"],
            true,
        ),
        (&["hostkey", "list"], false),
        (
            &[
                "hostkey",
                "approve",
                "h.example",
                "22",
                "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            ],
            true,
        ),
        (&["hostkey", "forget", "h.example", "22"], true),
        (&["approvalkey", "list"], false),
        (
            &[
                "approvalkey",
                "revoke",
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ],
            true,
        ),
    ] {
        let cmd = ok(words);
        assert_eq!(needs_console(&cmd), console, "{words:?}");
    }
    assert!(matches!(ok(&["key", "list"]), Cmd::Key(KeyCmd::List)));
    assert!(matches!(
        ok(&["hostkey", "list"]),
        Cmd::HostKey(HostKeyCmd::List)
    ));
    assert!(matches!(
        ok(&["approvalkey", "list"]),
        Cmd::ApprovalKey(ApprovalKeyCmd::List)
    ));
    // S5-2 review: rooms are listed freely; a removal needs the whole ID typed at a console.
    let list = ok(&["room", "list"]);
    assert!(matches!(list, Cmd::Room(crate::args::RoomCmd::List)));
    assert!(!needs_console(&list));
    let remove = ok(&["room", "remove", "room-0123456789abcdef0123456789abcdef"]);
    assert!(matches!(remove, Cmd::Room(crate::args::RoomCmd::Remove(_))));
    assert!(needs_console(&remove));
    for bad in [
        &["room", "remove", "room-0123"][..],
        &["room", "remove"],
        &["room", "create", "x"],
    ] {
        assert!(parse(&argv(bad)).is_err(), "{bad:?}");
    }
    // The code: never from a pipe, six digits exactly.
    let mut piped = Fake::new(false, &["123456"]);
    assert_eq!(crate::console::read_code(&mut piped), Err(Code::Usage));
    assert_eq!(piped.reads, 0);
    for wrong in ["12345", "1234567", "12345a", " 123456"] {
        let mut c = Fake::new(true, &[wrong]);
        assert_eq!(
            crate::console::read_code(&mut c),
            Err(Code::NotRun),
            "{wrong}"
        );
    }
    let mut c = Fake::new(true, &["123456"]);
    assert_eq!(
        crate::console::read_code(&mut c).unwrap().as_str(),
        "123456"
    );
}

/// `--channel-binding if-offered` (PostgreSQL only) shows the proxy warning and needs
/// `if-offered` typed before `yes`; the default asks only for `yes`.
#[test]
fn relaxing_channel_binding_needs_its_own_confirmation() {
    use crate::args::ProfileCmd;
    use crate::config_run::{CHANNEL_BINDING_WARNING, confirm_profile};
    use bridge_admin::proto::DbChannelBinding;
    let words = |extra: &[&'static str]| {
        let mut w = vec![
            "profile",
            "create",
            "db",
            "--env",
            "prod",
            "--target",
            "ro@db.example:5432",
            "--database",
            "shop",
            "--dialect",
            "postgres",
        ];
        w.extend_from_slice(extra);
        w
    };
    let spec = |extra: &[&'static str]| match parse(&argv(&words(extra))).unwrap().cmd {
        Cmd::Profile(ProfileCmd::Create(spec)) => spec,
        other => panic!("{other:?}"),
    };
    let relaxed = spec(&["--channel-binding", "if-offered"]);
    assert_eq!(relaxed.channel_binding, Some(DbChannelBinding::IfOffered));
    assert_eq!(spec(&[]).channel_binding, None);
    // Only for PostgreSQL, and only the two words.
    let mysql = [
        "profile",
        "create",
        "db",
        "--env",
        "prod",
        "--target",
        "ro@h:3306",
        "--database",
        "shop",
        "--channel-binding",
        "if-offered",
    ];
    assert!(parse(&argv(&mysql)).is_err());
    assert!(parse(&argv(&words(&["--channel-binding", "off"]))).is_err());

    for input in [
        &["yes"][..],
        &["if-offered"],
        &["IF-OFFERED", "yes"],
        &["if-offered", "no"],
    ] {
        let mut c = Fake::new(true, input);
        assert_eq!(
            confirm_profile(&mut c, &relaxed),
            Err(Code::NotRun),
            "{input:?}"
        );
    }
    let mut c = Fake::new(true, &["if-offered", "yes"]);
    assert_eq!(confirm_profile(&mut c, &relaxed), Ok(()));
    for line in CHANNEL_BINDING_WARNING {
        assert!(c.out.iter().any(|l| l == line), "{line}");
    }
    assert!(
        c.out
            .iter()
            .any(|l| l.contains("TLS를") && l.contains("Proxy"))
    );
    let mut c = Fake::new(true, &["yes"]);
    assert_eq!(confirm_profile(&mut c, &spec(&[])), Ok(()));
    assert!(!c.out.iter().any(|l| l.contains("채널 바인딩")));
    // Piped input never reaches the question.
    let mut c = Fake::new(false, &["if-offered", "yes"]);
    assert!(confirm_profile(&mut c, &relaxed).is_err());
}

/// `profile update` shows each changed field as now → after and each loosening by the daemon's
/// rule, and any loosening needs `완화` typed before `yes`; a narrowing update needs `yes` only.
/// Registered values that couldn't be read count as loosening.
#[test]
fn a_loosening_update_needs_its_own_word() {
    use crate::config_run::confirm_profile_update;
    use admin_view::profile_form::ProfileForm;
    use bridge_admin::proto::{
        DbDialect, ProfileId, ProfileKind, ProfileSpec, ProfileView, Sha256Hex,
    };
    let form = |read_only: bool| {
        let mut f = ProfileForm::new(ProfileKind::Db, DbDialect::Postgres);
        f.user = "ro".into();
        f.host = "db.example".into();
        f.database = "shop".into();
        f.read_only = read_only;
        f.validate().unwrap()
    };
    let view = |s: &ProfileSpec| ProfileView {
        profile_id: ProfileId::new(format!("prof-{}", "1".repeat(32))).unwrap(),
        kind: s.kind,
        env_label: s.env_label,
        user: s.user.clone(),
        host: s.host.clone(),
        port: s.port,
        database: s.database.clone(),
        dialect: s.dialect,
        auth_method: s.auth_method,
        key_id: s.key_id.clone(),
        read_only: s.read_only,
        tunnel: s.tunnel.clone(),
        logs: s.logs.clone(),
        tls_anchor_sha256: None,
        tls_server_name: None,
        channel_binding: s.channel_binding,
        enabled: true,
        digest: Sha256Hex::new(format!("sha256:{}", "2".repeat(64))).unwrap(),
    };
    let ro = view(&form(true));
    let id = ro.profile_id.clone();
    let loose = form(false);
    for input in [&["yes"][..], &["완화"], &["완화 ", "yes"], &["yes", "완화"]] {
        let mut c = Fake::new(true, input);
        assert_eq!(
            confirm_profile_update(&mut c, &id, Some(&ro), &loose),
            Err(Code::NotRun),
            "{input:?}"
        );
    }
    let mut c = Fake::new(true, &["완화", "yes"]);
    assert_eq!(
        confirm_profile_update(&mut c, &id, Some(&ro), &loose),
        Ok(())
    );
    assert!(
        c.out.iter().any(|l| l.contains("읽기 전용: 예 → 아니오")),
        "{:?}",
        c.out
    );
    assert!(
        c.out.iter().any(|l| l.contains("완화: 읽기 전용 해제")),
        "{:?}",
        c.out
    );
    // Unknown registered values: the word as well.
    let mut c = Fake::new(true, &["yes"]);
    assert!(confirm_profile_update(&mut c, &id, None, &form(true)).is_err());
    // Narrowing only: `yes`.
    let rw = view(&form(false));
    let mut c = Fake::new(true, &["yes"]);
    assert_eq!(
        confirm_profile_update(&mut c, &id, Some(&rw), &form(true)),
        Ok(())
    );
}

/// S8: `network` and `device permission`. Values are only parsed here; the daemon's rules are
/// checked with the saved settings (`settings_run::changed_form` and `NetworkForm::validate`).
#[test]
fn network_and_permission_commands_parse() {
    use crate::args::{NetworkChange, NetworkCmd};
    use crate::run::needs_console;
    use crate::settings_run::changed_form;
    use bridge_admin::proto::{DeviceId, LanAddress, NetworkSpec};
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    assert_eq!(ok(&["network"]), Cmd::Network(NetworkCmd::Show));
    assert_eq!(ok(&["network", "show"]), Cmd::Network(NetworkCmd::Show));
    assert!(!needs_console(&ok(&["network"])));
    let on = ok(&[
        "network",
        "set",
        "--lan",
        "on",
        "--address",
        "192.168.0.10",
        "--service-port",
        "20443",
    ]);
    let Cmd::Network(NetworkCmd::Set(change)) = &on else {
        panic!("{on:?}");
    };
    assert_eq!(
        change,
        &NetworkChange {
            lan: Some(true),
            address: Some("192.168.0.10".to_owned()),
            service_port: Some("20443".to_owned()),
            ..NetworkChange::default()
        }
    );
    assert!(
        needs_console(&on),
        "turning it on always asks for the words"
    );
    let off = ok(&["network", "set", "--lan", "off"]);
    assert!(!needs_console(&off));
    let named = ok(&[
        "network",
        "set",
        "--default-name",
        "--pairing-port",
        "20444",
    ]);
    let Cmd::Network(NetworkCmd::Set(change)) = &named else {
        panic!("{named:?}");
    };
    assert_eq!(change.name, Some(None));

    // Changed on top of the saved settings: what isn't given stays as saved.
    let saved = NetworkSpec {
        server_name: None,
        lan_access: true,
        lan_address: Some(LanAddress::new("192.168.0.10").unwrap()),
        service_port: 18443,
        pairing_port: 18444,
        external_access: false,
        external_host: None,
    };
    let form = changed_form(&saved, change);
    assert!(form.lan_access);
    assert_eq!(form.lan_address.as_deref(), Some("192.168.0.10"));
    assert_eq!(
        (form.service_port.as_str(), form.pairing_port.as_str()),
        ("18443", "20444")
    );
    assert_eq!(form.server_name, "");
    assert!(!form.external_access);

    // Internet access (owner decision 2026-12-08): its own switch and host, always the words.
    let internet = ok(&[
        "network",
        "set",
        "--internet",
        "on",
        "--external-host",
        "home.example.net",
    ]);
    let Cmd::Network(NetworkCmd::Set(change)) = &internet else {
        panic!("{internet:?}");
    };
    assert_eq!(
        change,
        &NetworkChange {
            internet: Some(true),
            external_host: Some("home.example.net".to_owned()),
            ..NetworkChange::default()
        }
    );
    assert!(needs_console(&internet));
    assert!(!needs_console(&ok(&[
        "network",
        "set",
        "--internet",
        "off"
    ])));
    let form = changed_form(&saved, change);
    assert!(form.external_access && form.lan_access);
    assert_eq!(form.external_host, "home.example.net");

    // No elevated helper subcommands any more: only Windows' netsh.exe is ever elevated
    // (`bridge_admin::firewall::apply_with_prompt`), so this program never runs as one.
    for bad in [
        &["firewall-apply"][..],
        &["firewall-apply", "18443", "18444"],
        &["firewall-remove"],
        &["firewall-apply", "18443", "18443"],
        &["firewall-apply", "80", "18444"],
        &["firewall-apply", "18443", "18444", "C:\\x.exe"],
        &["firewall-remove", "now"],
    ] {
        let argv: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
        assert!(crate::args::parse(&argv).is_err(), "{bad:?}");
    }

    let id = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";
    let grant = ok(&["device", "permission", id, "room.create", "on"]);
    assert_eq!(
        grant,
        Cmd::Permission {
            device: DeviceId::parse(id).unwrap(),
            permission: bridge_admin::proto::GrantablePermission::RoomCreate,
            granted: true
        }
    );
    let browser = ok(&["device", "permission", id, "browser.credential", "on"]);
    assert!(matches!(
        browser,
        Cmd::Permission {
            permission: bridge_admin::proto::GrantablePermission::BrowserCredential,
            granted: true,
            ..
        }
    ));
    assert!(needs_console(&browser));
    assert!(needs_console(&grant));
    let take = ok(&["device", "permission", id, "room.create", "off"]);
    assert!(!needs_console(&take));

    for bad in [
        &["network", "set"][..],
        &["network", "set", "--lan"],
        &["network", "set", "--lan", "yes"],
        &["network", "set", "--lan", "on", "--lan", "off"],
        &["network", "set", "--internet", "yes"],
        &["network", "set", "--internet", "on", "--internet", "on"],
        &[
            "network",
            "set",
            "--external-host",
            "a",
            "--external-host",
            "b",
        ],
        &["network", "set", "--address", "a", "--address", "b"],
        &["network", "set", "--name", "x", "--default-name"],
        &["network", "set", "--default-name", "--name", "x"],
        &["network", "set", "--name", ""],
        &["network", "set", "--port", "1"],
        &["network", "show", "--lan"],
        &["device", "permission", id, "room.create"],
        &["device", "permission", id, "room.read", "on"],
        &["device", "permission", id, "room.create", "yes"],
        &[
            "device",
            "permission",
            "0B7F1C2A-3D4E-4F50-8A6B-7C8D9E0F1A2B",
            "room.create",
            "on",
        ],
    ] {
        assert!(parse(&argv(bad)).is_err(), "{bad:?}");
    }
}

/// The note read again right before a transmission (S8): a loosening held back now is refused,
/// and so is a change whose setting became unclear since its dialog was built; a tightening of
/// a setting already unclear goes. After the transmission: a confirmed save clears the mark, a
/// change not sent or refused takes back only its own mark, anything else keeps it.
#[test]
fn the_note_is_checked_again_and_marked_around_the_send() {
    use bridge_admin::proto::{
        ConfigDone, ConfigSave, ConfigSaved, DeviceId, DevicePermissionSet, GrantablePermission,
        InstanceId, OkResult,
    };

    use crate::note::{Earlier, Tracked};
    use crate::settings_run::{NoteStep, note_step, recheck};

    let id = DeviceId::parse("0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b").unwrap();
    let other = DeviceId::parse("1b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b").unwrap();
    let device = Tracked::Permission(id);
    let none = Earlier::Unclear(Vec::new());
    let network = Earlier::Unclear(vec![Tracked::Network]);
    let other_device = Earlier::Unclear(vec![Tracked::Permission(other)]);
    let unreadable = Earlier::Unreadable("x".to_owned());

    // Nothing new: everything goes.
    for loosens in [true, false] {
        assert!(recheck(&none, Tracked::Network, loosens, false).is_ok());
        assert!(recheck(&none, device, loosens, false).is_ok());
    }
    // Became unclear meanwhile: a loosening is held back as before the dialog...
    assert!(recheck(&network, Tracked::Network, true, false).is_err());
    assert!(recheck(&other_device, device, true, false).is_err());
    assert!(recheck(&unreadable, device, true, true).is_err());
    // ...and a tightening is asked again (its dialog would differ).
    assert!(recheck(&network, Tracked::Network, false, false).is_err());
    assert!(recheck(&unreadable, Tracked::Network, false, false).is_err());
    // Already unclear when the dialog was built: the tightening goes.
    assert!(recheck(&network, Tracked::Network, false, true).is_ok());
    assert!(recheck(&unreadable, device, false, true).is_ok());
    // Another kind's mark doesn't concern it.
    assert!(recheck(&network, device, true, false).is_ok());
    assert!(recheck(&other_device, Tracked::Network, true, false).is_ok());
    assert!(recheck(&other_device, device, false, false).is_ok());

    let saved = ChangeOutcome::Answered {
        ok: OkResult::ConfigSaved(ConfigSaved {
            change: ConfigDone::DevicePermissionSet(DevicePermissionSet {
                device_id: id,
                permission: GrantablePermission::RoomCreate,
                granted: false,
            }),
            save: ConfigSave::Saved,
        }),
        earlier_unknown: false,
        instance_id: InstanceId::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap(),
        seq: 2,
        force_warning: None,
    };
    assert_eq!(note_step(&saved), NoteStep::Clear);
    assert_eq!(
        note_step(&ChangeOutcome::NotSent(NotSentReason::SessionClosed)),
        NoteStep::TakeBack
    );
    assert_eq!(
        note_step(&ChangeOutcome::NotRun(Refusal::Error(
            ErrorCode::ConfigNotSaved
        ))),
        NoteStep::TakeBack
    );
    for unclear in [
        ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::NoReply)),
        ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::TimedOut)),
        ChangeOutcome::AnsweredEarlier(LastAttempt::NoReply(Unconfirmed::NoReply)),
        ChangeOutcome::Answered {
            ok: OkResult::Accepted(bridge_admin::proto::Accepted {
                operation_id: bridge_admin::proto::OperationId::parse(
                    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                )
                .unwrap(),
            }),
            earlier_unknown: false,
            instance_id: InstanceId::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap(),
            seq: 2,
            force_warning: None,
        },
    ] {
        assert_eq!(note_step(&unclear), NoteStep::Keep, "{unclear:?}");
    }
}

/// S5b: `exec-profile` parses what the daemon registers, with its rules, and takes the
/// confirmation of a review only as a pair (`--confirm` and `--review`).
#[test]
fn exec_profile_commands_parse() {
    use crate::args::ExecProfileCmd;
    use crate::run::needs_console;
    let id = format!("exec-{}", "1".repeat(32));
    let digest = format!("sha256:{}", "e".repeat(64));
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    let err = |w: &[&str]| parse(&argv(w)).unwrap_err();
    let okv = |v: &[String]| parse(v).unwrap().cmd;
    let base = [
        "exec-profile",
        "create",
        "--name",
        "도우미",
        "--path",
        r"C:\Tools\ai.exe",
        "--cwd",
        r"C:\Work",
    ];
    let with = |extra: &[&str]| -> Vec<String> {
        base.iter().chain(extra).map(|w| (*w).to_owned()).collect()
    };
    let Cmd::ExecProfile(ExecProfileCmd::Create { spec, confirm }) = ok(&base) else {
        panic!("create");
    };
    assert!(confirm.is_none() && !spec.shell && spec.resume_args.is_none());
    assert_eq!(spec.approval.interaction_ttl_sec, 300);
    assert!(spec.approval.sign_allow);
    assert_eq!(
        (spec.pty_default.rows, spec.pty_default.cols),
        (40, 100),
        "ROWSxCOLS"
    );
    // Not a command that needs the console from the start: its word comes when it is asked for.
    assert!(!needs_console(&ok(&base)));
    assert!(!needs_console(&ok(&["exec-profile", "list"])));
    assert!(needs_console(&ok(&["exec-profile", "disable", &id])));

    let full = okv(&with(&[
        "--shell",
        "--arg",
        "-x",
        "--arg",
        "--flag",
        "--resume-arg",
        "--continue",
        "--cwd",
        r"C:\Other",
        "--env",
        "MODE=a=b",
        "--env-pass",
        "TOKEN",
        "--sign-allow",
        "off",
        "--detectors",
        "off",
        "--ttl",
        "600",
        "--ready",
        "first-output",
        "--pty",
        "30x120",
    ]));
    let Cmd::ExecProfile(ExecProfileCmd::Create { spec, .. }) = full else {
        panic!("create");
    };
    assert!(spec.shell);
    let args: Vec<&str> = spec.args.as_slice().iter().map(|a| a.as_str()).collect();
    assert_eq!(
        args,
        ["-x", "--flag"],
        "a value that looks like an option is a value"
    );
    assert_eq!(spec.resume_args.unwrap().as_slice().len(), 1);
    assert_eq!(spec.cwd_choices.as_slice().len(), 2, "in the order given");
    assert_eq!(spec.env_set.as_slice()[0].value.as_str(), "a=b");
    assert_eq!(spec.env_pass.as_slice()[0].as_str(), "TOKEN");
    assert!(!spec.approval.sign_allow);
    assert_eq!(
        spec.approval.detectors,
        bridge_admin::proto::ExecDetectors::Off
    );
    assert_eq!(spec.approval.interaction_ttl_sec, 600);
    assert_eq!(
        spec.readiness,
        bridge_admin::proto::ExecReadiness::FirstOutput
    );
    assert_eq!((spec.pty_default.rows, spec.pty_default.cols), (30, 120));

    // An interpreter with its entry file as the first argument.
    let py = ok(&[
        "exec-profile",
        "create",
        "--name",
        "x",
        "--path",
        r"C:\Python\python.exe",
        "--cwd",
        r"C:\W",
        "--entry",
        r"C:\App\main.py",
        "--arg",
        r"C:\App\main.py",
    ]);
    let Cmd::ExecProfile(ExecProfileCmd::Create { spec, .. }) = py else {
        panic!("create");
    };
    assert_eq!(spec.entry_files.as_slice().len(), 1);

    // The daemon's rules, before anything is sent.
    for bad in [
        &["--ttl", "29"][..],
        &["--ttl", "x"],
        &["--pty", "9x100"],
        &["--pty", "40"],
        &["--pty", "40x201"],
        &["--env", "NOEQ"],
        &["--env", "PATH=x"],
        &["--env", "NODE_OPTIONS=x"],
        &["--env-pass", "LD_PRELOAD"],
        &["--detectors", "full"],
        &["--ready", "now"],
        &["--sign-allow", "yes"],
        &["--entry", r"C:\App\main.py"],
        &["--unknown", "1"],
        &["--name", "again"],
        &["--arg"],
    ] {
        assert!(parse(&with(bad)).is_err(), "{bad:?}");
    }
    assert!(err(&["exec-profile", "create", "--name", "x", "--cwd", r"C:\W"]).contains("--path"));
    // No working folder: the group chat needs none.
    let bare = ok(&[
        "exec-profile",
        "create",
        "--name",
        "x",
        "--path",
        r"C:\T\a.exe",
    ]);
    let Cmd::ExecProfile(ExecProfileCmd::Create { spec, .. }) = bare else {
        panic!("create");
    };
    assert!(spec.cwd_choices.as_slice().is_empty());
    for path in [r"C:\T\a.cmd", r"C:\T\a", "a.exe", r"C:\T\a.exe\..\b.exe"] {
        let w = [
            "exec-profile",
            "create",
            "--name",
            "x",
            "--path",
            path,
            "--cwd",
            r"C:\W",
        ];
        assert!(parse(&argv(&w)).is_err(), "{path}");
    }

    // The confirmation: both or neither; the digest in its form.
    for half in [
        &["--confirm", "셸 실행"][..],
        &["--review", digest.as_str()],
    ] {
        assert!(parse(&with(half)).is_err(), "{half:?}");
    }
    assert!(parse(&with(&["--confirm", "셸 실행", "--review", "sha256:abc"])).is_err());
    let Cmd::ExecProfile(ExecProfileCmd::Create { confirm, .. }) = okv(&with(&[
        "--confirm",
        "셸 실행",
        "--review",
        digest.as_str(),
    ])) else {
        panic!("create");
    };
    let confirm = confirm.expect("both given");
    assert_eq!(confirm.word.as_str(), "셸 실행");
    assert_eq!(confirm.review.as_str(), digest);

    // update, reapprove, disable take the profile ID in full.
    let mut update: Vec<&str> = vec!["exec-profile", "update", &id];
    update.extend_from_slice(&base[2..]);
    let Cmd::ExecProfile(ExecProfileCmd::Update { id: got, .. }) = ok(&update) else {
        panic!("update");
    };
    assert_eq!(got.as_str(), id);
    assert!(parse(&argv(&["exec-profile", "update", "exec-1", "--name", "x"])).is_err());
    let Cmd::ExecProfile(ExecProfileCmd::Reapprove { confirm, .. }) = ok(&[
        "exec-profile",
        "reapprove",
        &id,
        "--confirm",
        "재승인",
        "--review",
        &digest,
    ]) else {
        panic!("reapprove");
    };
    assert!(confirm.is_some());
    assert!(matches!(
        ok(&["exec-profile", "reapprove", &id]),
        Cmd::ExecProfile(ExecProfileCmd::Reapprove { confirm: None, .. })
    ));
    assert!(
        parse(&argv(&[
            "exec-profile",
            "reapprove",
            &id,
            "--confirm",
            "재승인"
        ]))
        .is_err()
    );
    assert!(parse(&argv(&["exec-profile", "reapprove", &id, "--path", "x"])).is_err());
    assert!(matches!(
        ok(&["exec-profile", "disable", &id]),
        Cmd::ExecProfile(ExecProfileCmd::Disable(_))
    ));
    assert!(parse(&argv(&["exec-profile", "disable", "exec-1"])).is_err());
    assert!(parse(&argv(&["exec-profile", "enable", &id])).is_err());
    assert!(parse(&argv(&["exec-profile"])).is_err());
}

/// The review is printed as a table with its digest, and from a script it says how to confirm it.
#[test]
fn a_review_is_printed_with_how_to_confirm_it() {
    use crate::config_run::{rerun_hint, review_report};
    use bridge_admin::proto::{
        Bounded, ConfirmText, DisplayName, EnvName, EnvValue, ExecApproval, ExecArg, ExecClass,
        ExecDetectors, ExecEnvVar, ExecLooseningCode, ExecPath, ExecProfileId, ExecProfileReview,
        ExecPty, ExecReadiness, ExecReviewAction, SafeU64, Sha256Hex,
    };
    let sha = |c: char| Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap();
    let review = ExecProfileReview {
        action: ExecReviewAction::Update,
        profile_id: Some(ExecProfileId::new(format!("exec-{}", "1".repeat(32))).unwrap()),
        name: DisplayName::new("도우미").unwrap(),
        class: ExecClass::Cli,
        partial_check: false,
        requested_path: ExecPath::new(r"C:\Tools\ai.exe").unwrap(),
        canonical_path: ExecPath::new(r"C:\Real\ai.exe").unwrap(),
        file_sha256: sha('b'),
        file_size: SafeU64::new(77).unwrap(),
        old_canonical_path: Some(ExecPath::new(r"C:\Old\ai.exe").unwrap()),
        old_file_sha256: Some(sha('a')),
        cwd_choices: Bounded::new(vec![ExecPath::new(r"C:\Work").unwrap()]).unwrap(),
        entry_files: Bounded::new(vec![]).unwrap(),
        loosenings: Bounded::new(vec![
            ExecLooseningCode::FileChanged,
            ExecLooseningCode::PathChanged,
        ])
        .unwrap(),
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
        word: ConfirmText::new("재승인").unwrap(),
        review: sha('c'),
    };
    let table = review_report(&review, false).join("\n");
    for needed in [
        sha('a').as_str(),
        sha('b').as_str(),
        sha('c').as_str(),
        r"C:\Old\ai.exe",
        r"C:\Real\ai.exe",
        "77 바이트",
        "바뀌는 항목 2개",
        // Everything that the confirmation word says was read is in the table.
        "\"--model\" \"fast mode\"",
        "\"--resume\"",
        "LANG_MODE=ko",
        "API_KEY",
        "허용 답 서명 불필요 · 감지기 끔 · 승인 요청 만료 없음(유효 123초 설정은 쓰지 않음)",
        "첫 출력이 나오면",
        "33행 × 111열",
        bridge_admin::proto::EXEC_ACCESS_LABEL,
    ] {
        assert!(table.contains(needed), "{needed}: {table}");
    }
    assert!(!table.contains("내용이 바뀌었습니다. 다시 확인하세요"));
    assert!(
        review_report(&review, true)
            .join("\n")
            .contains("내용이 바뀌었습니다. 다시 확인하세요")
    );
    let hint = rerun_hint(&review).join("\n");
    assert!(
        hint.contains(&format!(
            "--confirm \"재승인\" --review {}",
            sha('c').as_str()
        )),
        "{hint}"
    );
    // The help names every sub-command and both ways to confirm.
    let help = crate::config_args::USAGE;
    for needed in [
        "exec-profile list",
        "exec-profile create",
        "exec-profile update",
        "exec-profile reapprove",
        "exec-profile disable",
        "exec-profile labels",
        "--confirm",
        "--review",
        "4 KiB",
    ] {
        assert!(help.contains(needed), "{needed}");
    }
    for word in ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"] {
        assert!(!help.to_lowercase().contains(word), "{word}");
    }
}

/// `exec-profile labels`: one `--label` per folder in order, each checked like the daemon does;
/// trailing empty ones are not sent; no `--label` clears them all. No console from the start.
#[test]
fn exec_profile_labels_parse() {
    use crate::args::ExecProfileCmd;
    use crate::run::needs_console;
    let id = format!("exec-{}", "1".repeat(32));
    let labels = |w: &[&str]| -> Vec<String> {
        let mut all = vec!["exec-profile", "labels", &id];
        all.extend_from_slice(w);
        match parse(&argv(&all)).unwrap().cmd {
            Cmd::ExecProfile(ExecProfileCmd::Labels { id: got, labels }) => {
                assert_eq!(got.as_str(), id);
                labels
                    .as_slice()
                    .iter()
                    .map(|l| l.as_str().to_owned())
                    .collect()
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        labels(&["--label", "회사 일", "--label", "", "--label", "개인"]),
        ["회사 일", "", "개인"]
    );
    assert_eq!(labels(&["--label", "회사", "--label", ""]), ["회사"]);
    assert!(labels(&[]).is_empty(), "clears them all");
    let all = parse(&argv(&["exec-profile", "labels", &id])).unwrap().cmd;
    assert!(!needs_console(&all));
    for bad in ["a/b", r"a\b", "C:", "a\nb", "a\u{202E}b", &"가".repeat(22)] {
        let e = parse(&argv(&["exec-profile", "labels", &id, "--label", bad])).unwrap_err();
        assert!(e.contains("폴더 1 이름을 쓸 수 없습니다"), "{bad:?}: {e}");
    }
    let mut many = vec!["exec-profile".to_owned(), "labels".to_owned(), id.clone()];
    for i in 0..17 {
        many.extend(["--label".to_owned(), format!("x{i}")]);
    }
    assert!(parse(&many).unwrap_err().contains("16"));
    // One label on two folders: refused before anything is sent; empty ones may repeat.
    let e = parse(&argv(&[
        "exec-profile",
        "labels",
        &id,
        "--label",
        "앱",
        "--label",
        "",
        "--label",
        "앱",
    ]))
    .unwrap_err();
    assert!(e.contains("폴더 3 이름이 폴더 1과 같습니다"), "{e}");
    assert_eq!(
        labels(&["--label", "", "--label", "", "--label", "x"]),
        ["", "", "x"]
    );
    // Look-alikes of a path are allowed as typed.
    assert_eq!(
        labels(&["--label", "a／b", "--label", ".."]),
        ["a／b", ".."]
    );
    assert!(parse(&argv(&["exec-profile", "labels", &id, "--name", "x"])).is_err());
    assert!(parse(&argv(&["exec-profile", "labels", &id, "--label"])).is_err());
    assert!(parse(&argv(&["exec-profile", "labels", "exec-1"])).is_err());
}

/// J2-J4, B5, H4, L4: the activity, ending the CLIs, a history clear, the retention periods
/// and a key replacement parse; every change but `retention set` needs the console from the
/// start (a shorter period asks for it once the saved periods are read).
#[test]
fn activity_and_housekeeping_commands_parse() {
    use crate::args::RetentionChange;
    use crate::run::needs_console;
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    let bad = |w: &[&str]| parse(&argv(w)).is_err();
    assert_eq!(ok(&["activity"]), Cmd::Activity);
    assert!(!needs_console(&ok(&["activity"])));
    assert_eq!(ok(&["cli", "end-all"]), Cmd::CliEndAll);
    assert!(needs_console(&Cmd::CliEndAll));
    let room = format!("room-{}", "1".repeat(32));
    assert!(matches!(
        ok(&["room", "history-clear", &room]),
        Cmd::HistoryClear(id) if id.as_str() == room
    ));
    assert!(needs_console(&ok(&["room", "history-clear", &room])));
    assert_eq!(ok(&["retention"]), Cmd::Retention(None));
    assert_eq!(
        ok(&["retention", "set", "--history", "30", "--audit", "default"]),
        Cmd::Retention(Some(RetentionChange {
            history: Some(Some(30)),
            audit: Some(None),
        }))
    );
    assert!(!needs_console(&ok(&["retention", "set", "--audit", "90"])));
    let key = format!("key-{}", "f".repeat(32));
    assert!(matches!(
        ok(&["key", "replace", &key, "D:/keys/new"]),
        Cmd::KeyReplace { ref id, ref path } if id.as_str() == key && path == "D:/keys/new"
    ));
    assert!(needs_console(&ok(&["key", "replace", &key, "D:/keys/new"])));
    for words in [
        &["cli"][..],
        &["cli", "stop"],
        &["room", "history-clear"],
        &["room", "history-clear", "nope"],
        &["retention", "set"],
        &["retention", "set", "--history"],
        &["retention", "set", "--history", "x"],
        &["retention", "set", "--history", "1", "--history", "2"],
        &["retention", "set", "--other", "1"],
        &["key", "replace", "nope", "D:/k"],
    ] {
        assert!(bad(words), "{words:?}");
    }
}

/// SEC-KEY-03: the server key commands parse; preparing, the switch and the CA reset ask on the
/// console, showing and renewing don't.
#[test]
fn server_key_commands_parse() {
    use crate::args::ServerKeyCmd;
    use crate::run::needs_console;
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    for (words, cmd, console) in [
        (&["server-key"][..], ServerKeyCmd::Show, false),
        (&["server-key", "show"][..], ServerKeyCmd::Show, false),
        (
            &["server-key", "cert-renew"][..],
            ServerKeyCmd::CertRenew,
            false,
        ),
        (&["server-key", "prepare"][..], ServerKeyCmd::Prepare, true),
        (&["server-key", "cancel"][..], ServerKeyCmd::Cancel, false),
        (
            &["server-key", "activate"][..],
            ServerKeyCmd::Activate,
            true,
        ),
        (&["ca-reset"][..], ServerKeyCmd::CaReset, true),
    ] {
        let parsed = ok(words);
        assert_eq!(parsed, Cmd::ServerKey(cmd), "{words:?}");
        assert_eq!(needs_console(&parsed), console, "{words:?}");
    }
    for words in [
        &["server-key", "rotate"][..],
        &["server-key", "activate", "sha256:x"][..],
        &["ca-reset", "now"][..],
    ] {
        assert!(parse(&argv(words)).is_err(), "{words:?}");
    }
}

/// L8, L5: the pattern and backup commands parse, ask for the console from the start, and never
/// take the passphrase from the command line.
#[test]
fn sensitive_and_backup_commands_parse() {
    use crate::args::BackupCmd;
    use crate::run::needs_console;
    let ok = |w: &[&str]| parse(&argv(w)).unwrap().cmd;
    let bad = |w: &[&str]| parse(&argv(w)).is_err();
    let prof = format!("prof-{}", "a".repeat(32));
    match ok(&["profile", "sensitive", "set", &prof, "password", "Token*"]) {
        Cmd::ProfileSensitive { id, patterns } => {
            assert_eq!(id.as_str(), prof);
            assert_eq!(patterns, ["password", "Token*"]);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        ok(&["profile", "sensitive", "set", &prof, "--none"]),
        Cmd::ProfileSensitive { patterns, .. } if patterns.is_empty()
    ));
    assert!(needs_console(&ok(&[
        "profile",
        "sensitive",
        "set",
        &prof,
        "x"
    ])));
    for (word, cmd) in [
        ("create", BackupCmd::Create),
        ("verify", BackupCmd::Verify),
        ("restore", BackupCmd::Restore),
    ] {
        let parsed = ok(&["backup", word, "--file", ABS_KEY]);
        assert_eq!(
            parsed,
            Cmd::Backup {
                cmd,
                file: ABS_KEY.to_owned()
            }
        );
        assert!(needs_console(&parsed), "{word}");
    }
    for words in [
        &["profile", "sensitive"][..],
        &["profile", "sensitive", "set", "nope", "x"],
        &["profile", "sensitive", "set", &prof],
        &["profile", "sensitive", "set", &prof, "x", "--none"],
        &["backup"],
        &["backup", "create"],
        &["backup", "create", ABS_KEY],
        &["backup", "export", "--file", ABS_KEY],
        // The passphrase is never an argument, a flag or an environment variable.
        &[
            "backup",
            "create",
            "--file",
            ABS_KEY,
            "--passphrase",
            "correct horse battery",
        ],
        &["backup", "restore", "--file", ABS_KEY, "--yes"],
    ] {
        assert!(bad(words), "{words:?}");
    }
}

/// A console that can hide what is typed.
struct Secret {
    terminal: bool,
    secrets: VecDeque<&'static str>,
    out: Vec<String>,
    echoed_reads: usize,
}

impl Console for Secret {
    fn stdin_is_terminal(&self) -> bool {
        self.terminal
    }
    fn stdout_is_terminal(&self) -> bool {
        self.terminal
    }
    fn print(&mut self, line: &str) {
        self.out.push(line.to_owned());
    }
    fn read_line(&mut self, _prompt: &str) -> Option<Zeroizing<String>> {
        self.echoed_reads += 1;
        None
    }
    fn read_secret(&mut self, _prompt: &str) -> Option<Zeroizing<String>> {
        self.secrets
            .pop_front()
            .map(|s| Zeroizing::new(s.to_owned()))
    }
}

#[test]
fn the_passphrase_is_read_masked_checked_and_never_printed() {
    use crate::console::read_passphrase;
    let mut c = Secret {
        terminal: true,
        secrets: ["correct horse battery", "short", ""].into(),
        out: Vec::new(),
        echoed_reads: 0,
    };
    let p = read_passphrase(&mut c, "암호:").unwrap();
    assert_eq!(p.as_str(), "correct horse battery");
    // Too short: refused, and the refusal doesn't print it.
    assert_eq!(read_passphrase(&mut c, "암호:").unwrap_err(), Code::NotRun);
    // End of input.
    assert_eq!(read_passphrase(&mut c, "암호:").unwrap_err(), Code::NotRun);
    assert_eq!(read_passphrase(&mut c, "암호:").unwrap_err(), Code::NotRun);
    assert_eq!(c.echoed_reads, 0, "never read with an echo");
    assert!(!c.out.join("\n").contains("correct horse") && !c.out.join("\n").contains("short"));
    // Not at a terminal: nothing is read.
    let mut piped = Secret {
        terminal: false,
        secrets: ["correct horse battery"].into(),
        out: Vec::new(),
        echoed_reads: 0,
    };
    assert_eq!(
        read_passphrase(&mut piped, "암호:").unwrap_err(),
        Code::Usage
    );
    assert_eq!(piped.secrets.len(), 1);
    // A console that can't hide input reads no secret (the default), and never falls back to
    // an echoed line.
    let mut plain = Fake::new(true, &["correct horse battery"]);
    assert_eq!(
        read_passphrase(&mut plain, "암호:").unwrap_err(),
        Code::NotRun
    );
    assert_eq!(plain.reads, 0);
}
