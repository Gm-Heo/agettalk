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
    };
    let form = changed_form(&saved, change);
    assert!(form.lan_access);
    assert_eq!(form.lan_address.as_deref(), Some("192.168.0.10"));
    assert_eq!(
        (form.service_port.as_str(), form.pairing_port.as_str()),
        ("18443", "20444")
    );
    assert_eq!(form.server_name, "");

    let id = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";
    let grant = ok(&["device", "permission", id, "room.create", "on"]);
    assert_eq!(
        grant,
        Cmd::Permission {
            device: DeviceId::parse(id).unwrap(),
            granted: true
        }
    );
    assert!(needs_console(&grant));
    let take = ok(&["device", "permission", id, "room.create", "off"]);
    assert!(!needs_console(&take));

    for bad in [
        &["network", "set"][..],
        &["network", "set", "--lan"],
        &["network", "set", "--lan", "yes"],
        &["network", "set", "--lan", "on", "--lan", "off"],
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
