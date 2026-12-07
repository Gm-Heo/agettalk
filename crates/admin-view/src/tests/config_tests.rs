//! The SSH/DB configuration screens: the profile form is checked as the daemon checks it,
//! every change needs its dialog's typed confirmation (the CLI's), and only the owner's click
//! on a ready dialog makes a change.

use std::time::Instant;

use bridge_admin::proto::{
    AlgorithmName, ApprovalKeyStatus, ApprovalKeyView, AuthMethod, Bounded, DbChannelBinding,
    DbDialect, DeviceId, DisplayName, ErrorCode, Fingerprint, HostKeyView, HostKeysPage, LogPath,
    ProfileId, ProfileKind, Refusal, RemoteHost, RemoteUser, RoomId, RoomView, SshFingerprint,
    SshKeyId, SshKeyView, StateLog, UnixTime,
};

use super::{Spec, fingerprint, inst, last, secs, uuid};
use crate::actions::Link;
use crate::app::AppVm;
use crate::config::{
    ConfigChange, ConfigDialog, ConfigList, ConfigLists, ConfigScreen, ConfigTarget,
    fingerprint_tail,
};
use crate::convert::ChangeOutcome;
use crate::intent::{ChangeIntent, Intent};
use crate::profile_form::{Field, ProfileForm, TlsChoice};
use crate::text;

/// An absolute path on this OS: `D:\<rel>` on Windows (the strings these tests always used),
/// `/<rel>` with `/` separators elsewhere.
fn abs(rel: &str) -> String {
    if cfg!(windows) {
        format!("D:\\{rel}")
    } else {
        format!("/{}", rel.replace('\\', "/"))
    }
}

fn ssh_form() -> ProfileForm {
    let mut f = ProfileForm::new(ProfileKind::Ssh, DbDialect::Mysql);
    f.user = "deploy".into();
    f.host = "srv.example".into();
    f.logs = "/var/log/app.log\n/var/log/syslog".into();
    f
}

fn db_form(dialect: DbDialect, database: &str) -> ProfileForm {
    let mut f = ProfileForm::new(ProfileKind::Db, dialect);
    f.user = "reader".into();
    f.host = "db.example".into();
    f.database = database.into();
    f
}

fn profile_texts(f: &ProfileForm) -> Vec<String> {
    match f.validate() {
        Ok(_) => Vec::new(),
        Err(problems) => problems.into_iter().map(|p| p.text).collect(),
    }
}

fn ssh_fp(c: char) -> String {
    format!("SHA256:{c}{}", "b".repeat(34) + "ABCD1234")
}

fn connected_vm(now: Instant) -> AppVm {
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        now,
    );
    vm.on_state(
        last(Spec::default().kind(), 1, 1, 1, now),
        &StateLog::new(),
        now,
    )
    .expect("state accepted");
    vm
}

fn dialog(target: ConfigTarget, now: Instant) -> ConfigDialog {
    ConfigDialog::open(&last(Spec::default().kind(), 1, 1, 1, now), target).expect("same run")
}

/// The run that the test lists come from (and the state's).
fn r1() -> Option<bridge_admin::proto::InstanceId> {
    Some(inst(1))
}

fn host_keys(trusted: &[HostKeyView], pending: &[HostKeyView]) -> HostKeysPage {
    HostKeysPage {
        trusted: Bounded::new(trusted.to_vec()).unwrap(),
        pending: Bounded::new(pending.to_vec()).unwrap(),
        omitted: 0,
    }
}

fn pending_host_key() -> HostKeyView {
    HostKeyView {
        host: RemoteHost::new("srv.example").unwrap(),
        port: 22,
        algorithm: AlgorithmName::new("ssh-ed25519").unwrap(),
        fingerprint: SshFingerprint::new(ssh_fp('Q')).unwrap(),
    }
}

fn approval_key(status: ApprovalKeyStatus) -> ApprovalKeyView {
    ApprovalKeyView {
        device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
        key_fingerprint: Fingerprint::new(fingerprint('K')).unwrap(),
        status,
        enrolled_at: UnixTime::from_seconds(1_767_225_600),
    }
}

fn room() -> RoomView {
    RoomView {
        room_id: RoomId::new(format!("room-{}", "ab".repeat(16))).unwrap(),
        name: DisplayName::new("운영 DB").unwrap(),
        kind: ProfileKind::Db,
        profile_id: ProfileId::new(format!("prof-{}", "cd".repeat(16))).unwrap(),
        creator_device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
        session: true,
    }
}

// ------------------------------------------------------------------ form = daemon rules

#[test]
fn form_validation_matches_the_daemon() {
    // Accepted: SSH with logs, every DB dialect, and an Oracle service name with dots.
    assert!(ssh_form().validate().is_ok());
    for d in [DbDialect::Mysql, DbDialect::Mariadb, DbDialect::Postgres] {
        assert!(db_form(d, "app_db").validate().is_ok(), "{d:?}");
    }
    let oracle = db_form(DbDialect::Oracle, "pdb1.example.com")
        .validate()
        .unwrap();
    assert_eq!(oracle.dialect, Some(DbDialect::Oracle));
    assert_eq!(oracle.database.unwrap().as_str(), "pdb1.example.com");

    let invalid = text::error_code(ErrorCode::InvalidProfile).to_owned();
    let forbidden = text::error_code(ErrorCode::ForbiddenTarget).to_owned();
    // The dialect's DB name rule comes from bridge-rooms: dots only for an Oracle service name.
    assert_eq!(
        profile_texts(&db_form(DbDialect::Mysql, "pdb1.example.com")),
        vec![invalid.clone()]
    );
    // Forbidden targets, also as the tunnel hop.
    for host in [
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
    ] {
        let mut f = ssh_form();
        f.host = host.into();
        assert_eq!(profile_texts(&f), vec![forbidden.clone()], "{host}");
    }
    let mut tunnelled = db_form(DbDialect::Postgres, "app");
    tunnelled.tunnel = true;
    tunnelled.tunnel_user = "jump".into();
    tunnelled.tunnel_host = "169.254.1.1".into();
    assert_eq!(profile_texts(&tunnelled), vec![forbidden]);
    // A DB account authenticates with a password only.
    let mut key_db = db_form(DbDialect::Mysql, "app");
    key_db.auth = AuthMethod::Key;
    key_db.key_id = Some(SshKeyId::new(format!("key-{}", "e".repeat(32))).unwrap());
    assert_eq!(profile_texts(&key_db), vec![invalid.clone()]);
    // Key auth without a key, read-only on SSH, a log that isn't normalised or appears twice.
    let mut no_key = ssh_form();
    no_key.auth = AuthMethod::Key;
    let mut ro_ssh = ssh_form();
    ro_ssh.read_only = true;
    let mut dotted_log = ssh_form();
    dotted_log.logs = "/var/log/../etc/shadow".into();
    let mut twice = ssh_form();
    twice.logs = "/var/log/a\n/var/log/a".into();
    for f in [no_key, ro_ssh, dotted_log, twice] {
        assert_eq!(profile_texts(&f), vec![invalid.clone()], "{f:?}");
    }
    // The daemon's TLS input rules: a server name needs an anchor; "keep" needs one registered.
    let mut name_only = db_form(DbDialect::Mysql, "app");
    name_only.tls_server_name = "db.internal".into();
    assert_eq!(profile_texts(&name_only), vec![invalid.clone()]);
    let mut keep_none = db_form(DbDialect::Mysql, "app");
    keep_none.update = Some(ProfileId::new(format!("prof-{}", "0".repeat(32))).unwrap());
    keep_none.tls = TlsChoice::Keep;
    assert_eq!(profile_texts(&keep_none), vec![invalid]);
    // Text rules, with the CLI's words; every problem is listed, also several at once.
    let mut bad = ssh_form();
    bad.user = "-oProxyCommand".into();
    bad.port = "0".into();
    bad.logs = "relative.log".into();
    let problems = bad.validate().unwrap_err();
    let fields: Vec<Field> = problems.iter().map(|p| p.field).collect();
    assert_eq!(fields, vec![Field::User, Field::Port, Field::Logs]);
    assert!(problems[1].text.starts_with("포트는 1~65535입니다"));
    let mut relative = db_form(DbDialect::Mysql, "app");
    relative.tls = TlsChoice::Path;
    relative.tls_path = "ca.pem".into();
    assert_eq!(
        profile_texts(&relative),
        vec![text::path_not_absolute("ca.pem")]
    );
}

#[test]
fn an_edit_form_sends_back_what_it_shows() {
    let spec = db_form(DbDialect::Postgres, "app").validate().unwrap();
    let view = bridge_admin::proto::ProfileView {
        profile_id: ProfileId::new(format!("prof-{}", "1".repeat(32))).unwrap(),
        kind: spec.kind,
        env_label: spec.env_label,
        user: RemoteUser::new("reader").unwrap(),
        host: RemoteHost::new("db.example").unwrap(),
        port: 5432,
        database: spec.database.clone(),
        dialect: spec.dialect,
        auth_method: spec.auth_method,
        key_id: None,
        read_only: true,
        tunnel: None,
        logs: Bounded::new(Vec::<LogPath>::new()).unwrap(),
        tls_anchor_sha256: None,
        tls_server_name: None,
        channel_binding: Some(DbChannelBinding::Required),
        enabled: true,
        digest: bridge_admin::proto::Sha256Hex::new(format!("sha256:{}", "2".repeat(64))).unwrap(),
    };
    let form = ProfileForm::edit(&view, r1());
    assert_eq!(form.update.as_ref(), Some(&view.profile_id));
    let again = form.validate().unwrap();
    assert!(again.read_only);
    assert_eq!(again.channel_binding, Some(DbChannelBinding::Required));
    // A disabled profile can't be disabled again (nor enabled: there is no such command).
    assert!(ConfigTarget::profile_disable(&view, r1()).is_some());
    let disabled = bridge_admin::proto::ProfileView {
        enabled: false,
        ..view
    };
    assert!(ConfigTarget::profile_disable(&disabled, r1()).is_none());
}

// ------------------------------------------------------------------ typed confirmations

/// Relaxing PostgreSQL channel binding needs the CLI's warning and `if-offered` typed, besides
/// `yes`. Keeping the default needs `yes` only.
#[test]
fn loosening_needs_its_own_typed_confirmation() {
    let t0 = Instant::now();
    let mut strict = db_form(DbDialect::Postgres, "app");
    strict.channel_binding = DbChannelBinding::Required;
    let mut d = dialog(ConfigTarget::profile_save(&strict).unwrap(), t0);
    assert!(d.warnings().is_empty());
    assert_eq!(d.prompts().len(), 1);
    d.set_typed(0, "yes");
    assert!(matches!(d.confirm(), Some(ConfigChange::ProfileCreate(_))));

    let mut loose = strict.clone();
    loose.channel_binding = DbChannelBinding::IfOffered;
    let mut d = dialog(ConfigTarget::profile_save(&loose).unwrap(), t0);
    assert_eq!(
        d.warnings(),
        text::CHANNEL_BINDING_WARNING.map(String::from)
    );
    assert_eq!(d.prompts().len(), 2);
    // `yes` alone, a case-folded or padded `if-offered`: nothing.
    d.set_typed(1, "yes");
    assert!(d.confirm().is_none());
    for wrong in ["IF-OFFERED", " if-offered", "if-offered ", "ifOffered"] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, "if-offered");
    match d.confirm() {
        Some(ConfigChange::ProfileCreate(spec)) => {
            assert_eq!(spec.channel_binding, Some(DbChannelBinding::IfOffered));
        }
        other => panic!("{other:?}"),
    }
    // An update asks the same; with no registered values known, `완화` as well.
    let view_id = ProfileId::new(format!("prof-{}", "3".repeat(32))).unwrap();
    let mut form = loose;
    form.update = Some(view_id.clone());
    form.listed_in = r1();
    let mut d = dialog(ConfigTarget::profile_save(&form).unwrap(), t0);
    assert_eq!(d.prompts().len(), 3);
    d.set_typed(0, "if-offered");
    d.set_typed(2, "yes");
    assert!(d.confirm().is_none());
    d.set_typed(1, "완화");
    assert!(matches!(d.confirm(), Some(ConfigChange::ProfileUpdate(u)) if u.profile_id == view_id));
}

#[test]
fn a_host_key_is_approved_only_with_the_last_8_characters_typed() {
    let t0 = Instant::now();
    let key = pending_host_key();
    let full = key.fingerprint.as_str().to_owned();
    let mut d = dialog(ConfigTarget::host_key_approve(&key, r1()), t0);
    // The fingerprint is shown in full.
    assert!(
        d.lines().iter().any(|l| l.contains(&full)),
        "{:?}",
        d.lines()
    );
    assert_eq!(fingerprint_tail(&full), "ABCD1234");
    for wrong in [
        "",
        "BCD1234",
        "abcd1234",
        "ABCD123",
        "SHA256:Q",
        full.as_str(),
        "yes",
    ] {
        d.set_typed(0, wrong);
        assert!(!d.ready() && d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, "ABCD1234");
    match d.confirm() {
        Some(ConfigChange::HostKeyApprove(a)) => {
            assert_eq!(a.fingerprint.as_str(), full);
            assert_eq!((a.host.as_str(), a.port), ("srv.example", 22));
        }
        other => panic!("{other:?}"),
    }
    // Forgetting needs `host:port`.
    let mut d = dialog(
        ConfigTarget::host_key_forget(&key, &host_keys(&[], std::slice::from_ref(&key)), r1()),
        t0,
    );
    d.set_typed(0, "srv.example");
    assert!(d.confirm().is_none());
    d.set_typed(0, "srv.example:22");
    assert!(matches!(d.confirm(), Some(ConfigChange::HostKeyForget(_))));
}

#[test]
fn approval_code_entry_flow() {
    let t0 = Instant::now();
    // Only a pending key can be approved; both can be revoked with the full device ID.
    assert!(
        ConfigTarget::approval_approve(&approval_key(ApprovalKeyStatus::Approved), r1()).is_none()
    );
    let pending = approval_key(ApprovalKeyStatus::Pending);
    let mut d = dialog(ConfigTarget::approval_approve(&pending, r1()).unwrap(), t0);
    // The code is never shown here, also once typed.
    d.set_typed(0, "042137");
    assert!(d.lines().iter().all(|l| !l.contains("042137")));
    for code in ["", "12345", "1234567", "12a456", "１２３４５６"] {
        d.set_typed(0, code);
        d.set_typed(1, "yes");
        assert!(d.confirm().is_none(), "{code:?}");
    }
    d.set_typed(0, "042137");
    d.set_typed(1, "y");
    assert!(d.confirm().is_none());
    d.set_typed(1, "yes");
    match d.confirm() {
        Some(ConfigChange::ApprovalKeyApprove(a)) => {
            assert_eq!(a.code.expose(), "042137");
            assert_eq!(a.device_id, pending.device_id);
        }
        other => panic!("{other:?}"),
    }
    // The limit of five wrong codes is the daemon's: its refusals are said for this screen.
    let blocked = text::config_outcome(
        ConfigScreen::ApprovalKeys,
        &ChangeOutcome::NotRun(Refusal::Error(ErrorCode::TooMany)),
    );
    assert!(blocked.contains(text::APPROVAL_CODE_BLOCKED), "{blocked}");
    let wrong = text::config_outcome(
        ConfigScreen::ApprovalKeys,
        &ChangeOutcome::NotRun(Refusal::Error(ErrorCode::CodeMismatch)),
    );
    assert!(wrong.contains("5번"), "{wrong}");
    // The 24 h expiry of a pending key.
    let at = 1_767_225_600;
    assert!(
        text::approval_expiry(UnixTime::from_seconds(at), Some(at + 3_600))
            .contains("23시간 0분 남음")
    );
    assert!(
        text::approval_expiry(UnixTime::from_seconds(at), Some(at + 86_400)).contains("만료됨")
    );
    assert!(
        text::approval_key_lines(&pending, None)
            .iter()
            .any(|l| l.contains("2026-01-02 00:00 UTC"))
    );
    // Revoke: the full device ID.
    let mut d = dialog(ConfigTarget::approval_revoke(&pending, r1()), t0);
    d.set_typed(0, &uuid(0xd1)[..8]);
    assert!(d.confirm().is_none());
    d.set_typed(0, &uuid(0xd1));
    assert!(matches!(
        d.confirm(),
        Some(ConfigChange::ApprovalKeyRevoke(_))
    ));
}

#[test]
fn room_remove_needs_the_full_room_id() {
    let t0 = Instant::now();
    let room = room();
    let id = room.room_id.as_str().to_owned();
    let mut d = dialog(ConfigTarget::room_remove(&room, r1()), t0);
    for wrong in [
        &id[..13],
        &id[..id.len() - 1],
        &id[5..],
        "yes",
        id.to_uppercase().as_str(),
    ] {
        d.set_typed(0, wrong);
        assert!(d.confirm().is_none(), "{wrong:?}");
    }
    d.set_typed(0, &id);
    assert!(matches!(d.confirm(), Some(ConfigChange::RoomRemove(r)) if r.room_id.as_str() == id));
}

#[test]
fn key_rules_are_the_clis() {
    let mut key = SshKeyView {
        key_id: SshKeyId::new(format!("key-{}", "f".repeat(32))).unwrap(),
        name: DisplayName::new("배포 키").unwrap(),
        algorithm: AlgorithmName::new("ssh-ed25519").unwrap(),
        fingerprint: SshFingerprint::new(ssh_fp('Z')).unwrap(),
        cipher: AlgorithmName::new("aes256-ctr").unwrap(),
        imported_at: UnixTime::from_seconds(0),
        in_use: true,
    };
    assert_eq!(ConfigTarget::key_remove(&key, r1()), Err(text::KEY_IN_USE));
    key.in_use = false;
    let mut d = dialog(
        ConfigTarget::key_remove(&key, r1()).unwrap(),
        Instant::now(),
    );
    d.set_typed(0, &key.key_id.as_str()[..10]);
    assert!(d.confirm().is_none());
    d.set_typed(0, key.key_id.as_str());
    assert!(matches!(d.confirm(), Some(ConfigChange::SshKeyRemove(_))));
    // Import: an absolute path only, no passphrase anywhere; the dialog asks nothing to type.
    assert_eq!(
        ConfigTarget::key_import("배포 키", "keys\\id_ed25519"),
        Err(text::path_not_absolute("keys\\id_ed25519"))
    );
    let import = ConfigTarget::key_import("배포 키", &abs("keys\\id_ed25519")).unwrap();
    let d = dialog(import, Instant::now());
    assert!(d.prompts().is_empty());
    assert!(matches!(d.confirm(), Some(ConfigChange::SshKeyImport(_))));
}

// ------------------------------------------------------------------ no change without a click

#[test]
fn nothing_is_written_without_a_confirmed_action() {
    let t0 = Instant::now();
    let mut vm = connected_vm(t0);
    let mut lists = ConfigLists::default();
    // Lists are reads.
    for screen in ConfigScreen::ALL {
        for list in lists.due(screen, Some(inst(1))) {
            let read = matches!(
                (&list, list.command()),
                (
                    ConfigList::Profiles { .. },
                    Some(bridge_admin::proto::Command::ProfilesList(_))
                ) | (
                    ConfigList::SshKeys,
                    Some(bridge_admin::proto::Command::SshKeysList(_))
                ) | (
                    ConfigList::HostKeys,
                    Some(bridge_admin::proto::Command::HostKeysList(_))
                ) | (
                    ConfigList::ApprovalKeys,
                    Some(bridge_admin::proto::Command::ApprovalKeysList(_))
                ) | (
                    ConfigList::Rooms,
                    Some(bridge_admin::proto::Command::RoomsList(_))
                ) | (
                    ConfigList::Network,
                    Some(bridge_admin::proto::Command::NetworkGet(_))
                ) | (
                    ConfigList::ExecProfiles { .. },
                    Some(bridge_admin::proto::Command::ExecProfilesList(_))
                )
            );
            assert!(read, "{list:?}");
        }
    }
    // Opening and typing give nothing; ticks give reads only.
    assert!(vm.open_config(ConfigTarget::room_remove(&room(), r1()), t0));
    assert!(
        !vm.open_config(ConfigTarget::room_remove(&room(), r1()), t0),
        "one dialog at a time"
    );
    assert!(vm.confirm_config(t0).is_none());
    vm.set_config_typed(0, room().room_id.as_str());
    for intent in vm.tick(t0 + secs(1)) {
        assert!(!intent.is_change(), "{intent:?}");
    }
    // A stale state closes the dialog: the typed ID goes with it, and nothing is sent.
    let late = t0 + secs(6);
    let _ = vm.tick(late);
    assert!(vm.dialog().is_none());
    assert!(vm.confirm_config(late).is_none());
    // A current state, a ready dialog and the click: one change, for the run it was opened in.
    let t1 = late;
    vm.on_state(
        last(Spec::default().kind(), 1, 1, 2, t1),
        &StateLog::new(),
        t1,
    )
    .unwrap();
    assert!(vm.open_config(ConfigTarget::room_remove(&room(), r1()), t1));
    vm.set_config_typed(0, room().room_id.as_str());
    match vm.confirm_config(t1) {
        Some(Intent::Change(ChangeIntent::Config {
            instance_id,
            change: ConfigChange::RoomRemove(_),
        })) => assert_eq!(instance_id, inst(1)),
        other => panic!("{other:?}"),
    }
    assert!(vm.dialog().is_none());
    assert!(vm.confirm_config(t1).is_none(), "sent once");
    // Another daemon run closes an open dialog.
    assert!(vm.open_config(ConfigTarget::room_remove(&room(), r1()), t1));
    vm.on_state(
        last(Spec::default().kind(), 2, 2, 1, t1),
        &StateLog::new(),
        t1,
    )
    .unwrap();
    assert!(vm.dialog().is_none());
}

// ------------------------------------------------------------------ sanitizing

#[test]
fn every_shown_text_reveals_bidi_and_format_characters() {
    // Bidi controls and isolates, zero width, Arabic number sign, a musical format character,
    // a tag character and the combining grapheme joiner.
    for (c, code) in [
        ('\u{202E}', "U+202E"),
        ('\u{2066}', "U+2066"),
        ('\u{200B}', "U+200B"),
        ('\u{0600}', "U+0600"),
        ('\u{1D173}', "U+1D173"),
        ('\u{E0041}', "U+E0041"),
        ('\u{034F}', "U+034F"),
    ] {
        let shown = |what: &str, lines: &[String]| {
            assert!(
                lines.iter().any(|l| l.contains(code)),
                "{what} {code}: {lines:?}"
            );
            for l in lines {
                assert!(!l.contains(c), "{what} {code}: {l}");
            }
        };
        // Log paths and PC paths take any of them on the wire: each is shown as a code point.
        let raw = format!("/var/log/a{c}b.log");
        shown("bad_log", &[text::bad_log(&raw)]);
        let path = LogPath::new(raw.as_str()).expect("the wire takes it in a log path");
        let spec = bridge_admin::proto::ProfileSpec {
            logs: Bounded::new(vec![path]).unwrap(),
            ..ssh_form().validate().unwrap()
        };
        shown(
            "profile_confirm_lines",
            &text::profile_confirm_lines(None, &spec),
        );
        let view = view_of(&spec, false);
        shown("profile_lines", &text::profile_lines(&view));
        let typed = abs(&format!("keys\\a{c}"));
        let target = ConfigTarget::key_import("키", &typed).expect("the wire takes it in a path");
        shown("key_import", &dialog(target, Instant::now()).lines());
        shown("bad_host", &[text::bad_host(&format!("h{c}"))]);

        // Names: the wire refuses the bidi controls, isolates and zero-width characters; the
        // others reach the screen, as code points.
        let named = format!("운영{c}DB");
        match DisplayName::new(named.as_str()) {
            Ok(name) => {
                let room = RoomView {
                    name: name.clone(),
                    ..room()
                };
                shown("room_line", &[text::room_line(&room)]);
                let key = SshKeyView {
                    key_id: SshKeyId::new(format!("key-{}", "f".repeat(32))).unwrap(),
                    name,
                    algorithm: AlgorithmName::new("ssh-ed25519").unwrap(),
                    fingerprint: SshFingerprint::new(ssh_fp('Z')).unwrap(),
                    cipher: AlgorithmName::new("aes256-ctr").unwrap(),
                    imported_at: UnixTime::from_seconds(0),
                    in_use: false,
                };
                shown("ssh_key_line", &[text::ssh_key_line(&key)]);
            }
            Err(_) => assert!(
                matches!(c, '\u{202E}' | '\u{2066}' | '\u{200B}' | '\u{E0041}'),
                "{code} refused in a name"
            ),
        }
        // A host key's fields are ASCII on the wire: none of them can carry one.
        assert!(RemoteHost::new(format!("h{c}")).is_err(), "{code}");
        assert!(
            AlgorithmName::new(format!("ssh-ed25519{c}")).is_err(),
            "{code}"
        );
        assert!(
            SshFingerprint::new(format!("{}{c}", ssh_fp('Q'))).is_err(),
            "{code}"
        );
    }
    let key = text::host_key_line(&pending_host_key());
    assert!(
        key.chars()
            .all(|c| c.is_ascii_graphic() || c == ' ' || c == '·'),
        "{key}"
    );
    assert!(text::room_line(&room()).contains("\"운영 DB\""));
}

// ------------------------------------------------------------------ review follow-ups

/// A registered profile as the daemon lists it, from the spec it was registered with.
fn view_of(
    spec: &bridge_admin::proto::ProfileSpec,
    anchor: bool,
) -> bridge_admin::proto::ProfileView {
    let sha =
        |c: &str| bridge_admin::proto::Sha256Hex::new(format!("sha256:{}", c.repeat(64))).unwrap();
    bridge_admin::proto::ProfileView {
        profile_id: ProfileId::new(format!("prof-{}", "4".repeat(32))).unwrap(),
        kind: spec.kind,
        env_label: spec.env_label,
        user: spec.user.clone(),
        host: spec.host.clone(),
        port: spec.port,
        database: spec.database.clone(),
        dialect: spec.dialect,
        auth_method: spec.auth_method,
        key_id: spec.key_id.clone(),
        read_only: spec.read_only,
        tunnel: spec.tunnel.clone(),
        logs: spec.logs.clone(),
        tls_anchor_sha256: anchor.then(|| sha("a")),
        tls_server_name: spec.tls_server_name.clone(),
        channel_binding: spec.channel_binding,
        enabled: true,
        digest: sha("b"),
    }
}

/// A PostgreSQL profile: read-only, with a TLS anchor and a tunnel.
fn pg_registered() -> bridge_admin::proto::ProfileView {
    let mut f = db_form(DbDialect::Postgres, "app");
    f.read_only = true;
    f.tunnel = true;
    f.tunnel_user = "jump".into();
    f.tunnel_host = "bastion.example".into();
    f.tls = TlsChoice::Path;
    f.tls_path = abs("certs\\ca.pem");
    view_of(&f.validate().unwrap(), true)
}

/// Each loosening of an update is shown as old → new and by name, and needs `완화` typed
/// besides `yes` (and `if-offered` when binding is relaxed). A narrowing update doesn't.
#[test]
fn every_loosening_is_shown_and_needs_its_own_word() {
    let t0 = Instant::now();
    let pg = pg_registered();
    let mut ssh = ssh_form();
    ssh.logs = "/var/log/app.log".into();
    let ssh_view = view_of(&ssh.validate().unwrap(), false);
    type Edit = fn(&mut ProfileForm);
    let cases: [(&bridge_admin::proto::ProfileView, Edit, &str, &str); 7] = [
        (
            &pg,
            |f| f.read_only = false,
            "읽기 전용 해제",
            "읽기 전용: 예 → 아니오",
        ),
        (
            &pg,
            |f| f.tls = TlsChoice::None,
            "TLS 인증서 제거",
            "TLS 인증서: sha256:",
        ),
        (
            &pg,
            |f| f.tunnel = false,
            "터널 제거",
            "터널: jump@bastion.example:22",
        ),
        (
            &pg,
            |f| f.tunnel_port = "2222".into(),
            "터널 변경",
            ":22 · 비밀번호 → jump@",
        ),
        (
            &pg,
            |f| f.channel_binding = DbChannelBinding::IfOffered,
            "채널 바인딩 완화",
            "채널 바인딩: required → if-offered",
        ),
        (
            &ssh_view,
            |f| f.logs = "/var/log/app.log\n/var/log/auth.log".into(),
            "로그 추가",
            "로그: /var/log/app.log → /var/log/app.log, /var/log/auth.log",
        ),
        (
            &pg,
            |f| f.host = "db2.example".into(),
            "접속 대상",
            "대상: reader@db.example:5432 → reader@db2.example:5432",
        ),
    ];
    for (view, edit, named, side_by_side) in cases {
        let mut form = ProfileForm::edit(view, r1());
        edit(&mut form);
        let mut d = dialog(ConfigTarget::profile_save(&form).unwrap(), t0);
        let warnings = d.warnings().join("\n");
        assert!(
            warnings.contains(&format!("완화: {named}")),
            "{named}: {warnings}"
        );
        let lines = d.lines().join("\n");
        assert!(lines.contains(side_by_side), "{named}: {lines}");
        assert!(d.loosens(), "{named}");
        let prompts = d.prompts();
        let word = prompts
            .iter()
            .position(|p| p.label == text::LOOSENING_PROMPT)
            .unwrap_or_else(|| panic!("{named}: no word asked"));
        for (i, p) in prompts.iter().enumerate() {
            if let crate::config::Expect::Exact(e) = &p.expect
                && i != word
            {
                d.set_typed(i, e);
            }
        }
        assert!(d.confirm().is_none(), "{named}: `yes` alone");
        d.set_typed(word, "완화 ");
        assert!(d.confirm().is_none(), "{named}: padded");
        d.set_typed(word, text::LOOSENING_WORD);
        assert!(
            matches!(d.confirm(), Some(ConfigChange::ProfileUpdate(_))),
            "{named}"
        );
    }
    // Narrowing only: no word, and allowed during the lock.
    let mut wider = pg.clone();
    wider.read_only = false;
    let mut form = ProfileForm::edit(&wider, r1());
    form.read_only = true;
    let d = dialog(ConfigTarget::profile_save(&form).unwrap(), t0);
    assert!(!d.loosens());
    assert_eq!(d.prompts().len(), 1);
    assert!(
        d.lines()
            .iter()
            .any(|l| l.contains("읽기 전용: 아니오 → 예"))
    );
}

/// A row listed from another daemon run (or from no known run) opens no dialog, also as a
/// filled-in update form. A form that names nothing listed opens for the current run.
#[test]
fn rows_of_another_run_open_no_dialog() {
    let t0 = Instant::now();
    let state = last(Spec::default().kind(), 1, 1, 1, t0);
    let other = Some(inst(2));
    for target in [
        ConfigTarget::room_remove(&room(), other),
        ConfigTarget::room_remove(&room(), None),
        ConfigTarget::host_key_approve(&pending_host_key(), other),
        ConfigTarget::approval_revoke(&approval_key(ApprovalKeyStatus::Pending), other),
    ] {
        assert!(!target.fits(&state));
        assert!(ConfigDialog::open(&state, target.clone()).is_none());
        let mut vm = connected_vm(t0);
        assert!(!vm.open_config(target, t0));
        assert!(vm.dialog().is_none());
    }
    let mut form = ProfileForm::edit(&pg_registered(), other);
    form.read_only = true;
    assert!(ConfigDialog::open(&state, ConfigTarget::profile_save(&form).unwrap()).is_none());
    let import = ConfigTarget::key_import("키", &abs("keys\\a")).unwrap();
    assert!(ConfigDialog::open(&state, import).is_some());
    assert!(ConfigDialog::open(&state, ConfigTarget::room_remove(&room(), r1())).is_some());
}

/// The phone's code is never in `Debug`, and goes with the dialog: on cancel, on a stale state
/// and on another run. A new dialog starts empty, with fields of its own.
#[test]
fn the_typed_code_is_wiped_when_the_dialog_goes() {
    let t0 = Instant::now();
    let pending = approval_key(ApprovalKeyStatus::Pending);
    let open = |vm: &mut AppVm, at| {
        assert!(vm.open_config(ConfigTarget::approval_approve(&pending, r1()).unwrap(), at));
        vm.set_config_typed(0, "042137");
        match vm.dialog() {
            Some(crate::dialog::Dialog::Config(d)) => {
                assert_eq!(d.typed(0), "042137");
                assert!(d.prompts()[0].expect.secret());
                assert!(!format!("{d:?}").contains("042137"));
                d.serial()
            }
            other => panic!("{other:?}"),
        }
    };
    let mut vm = connected_vm(t0);
    let first = open(&mut vm, t0);
    vm.cancel_dialog();
    assert!(vm.dialog().is_none());
    let second = open(&mut vm, t0);
    assert_ne!(first, second, "a new field each time");
    // A stale state closes it.
    let _ = vm.tick(t0 + secs(6));
    assert!(vm.dialog().is_none());
    // Another run closes it.
    let t1 = t0 + secs(6);
    vm.on_state(
        last(Spec::default().kind(), 1, 1, 2, t1),
        &StateLog::new(),
        t1,
    )
    .unwrap();
    open(&mut vm, t1);
    vm.on_state(
        last(Spec::default().kind(), 2, 2, 1, t1),
        &StateLog::new(),
        t1,
    )
    .unwrap();
    assert!(vm.dialog().is_none());
}

/// A reload asked for while a read is on its way drops that read (and the pages after it), and
/// the list is read again from the start: pages from before and after a change never mix.
#[test]
fn a_reload_while_waiting_reads_again_once_the_read_is_back() {
    use bridge_admin::proto::{OkResult, ProfilesPage, ReadResult, RoomsPage};
    let run = inst(1);
    let mut lists = ConfigLists::default();
    assert_eq!(lists.due(ConfigScreen::Rooms, Some(run)).len(), 1);
    lists.reload(ConfigScreen::Rooms);
    assert!(
        lists.due(ConfigScreen::Rooms, Some(run)).is_empty(),
        "one read at a time"
    );
    let page = RoomsPage {
        items: Bounded::new(vec![room()]).unwrap(),
        omitted: 0,
    };
    let reply = Ok((run, ReadResult::Answered(OkResult::Rooms(page.clone()))));
    assert!(
        lists
            .on_reply(&ConfigList::Rooms, Some(run), reply)
            .is_none()
    );
    assert!(
        lists.rooms.page.is_none(),
        "the read from before the change is dropped"
    );
    assert_eq!(
        lists.due(ConfigScreen::Rooms, Some(run)),
        vec![ConfigList::Rooms]
    );
    let reply = Ok((run, ReadResult::Answered(OkResult::Rooms(page))));
    assert!(
        lists
            .on_reply(&ConfigList::Rooms, Some(run), reply)
            .is_none()
    );
    assert!(lists.rooms.page.is_some());

    // Profiles: a reload between two pages drops both, and starts again.
    let view = pg_registered();
    let more = ProfileId::new(format!("prof-{}", "9".repeat(32))).unwrap();
    let profiles = |next: Option<ProfileId>| {
        Ok((
            run,
            ReadResult::Answered(OkResult::Profiles(ProfilesPage {
                items: Bounded::new(vec![view.clone()]).unwrap(),
                omitted: 0,
                next_after: next,
            })),
        ))
    };
    let first = lists.due(ConfigScreen::Profiles, Some(run));
    assert_eq!(first[0], ConfigList::Profiles { after: None });
    let next = lists
        .on_reply(&first[0], Some(run), profiles(Some(more.clone())))
        .expect("a second page");
    lists.reload(ConfigScreen::Profiles);
    assert!(lists.on_reply(&next, Some(run), profiles(None)).is_none());
    assert!(lists.profiles.page.is_none());
    assert_eq!(
        lists.due(ConfigScreen::Profiles, Some(run))[0],
        ConfigList::Profiles { after: None }
    );
}

/// During the emergency lock only what tightens can be opened; a loosening dialog that is open
/// when the lock comes on closes. The daemon refuses the rest anyway (`configLocked`).
#[test]
fn the_lock_turns_off_loosening_changes() {
    let t0 = Instant::now();
    let locked = Spec {
        lock: Some(bridge_admin::proto::SaveState::Saved),
        ..Spec::default()
    };
    let mut vm = connected_vm(t0);
    assert!(!vm.config_locked());
    assert!(vm.open_config(ConfigTarget::key_import("키", &abs("keys\\a")).unwrap(), t0));
    vm.on_state(last(locked.kind(), 1, 1, 2, t0), &StateLog::new(), t0)
        .unwrap();
    assert!(vm.config_locked());
    assert!(vm.dialog().is_none(), "closed by the lock");
    let mut wider = pg_registered();
    wider.read_only = false;
    let mut narrowing = ProfileForm::edit(&wider, r1());
    narrowing.read_only = true;
    let loosening = ProfileForm::edit(&pg_registered(), r1());
    let mut loosening = loosening;
    loosening.read_only = false;
    for (target, allowed) in [
        (
            ConfigTarget::key_import("키", &abs("keys\\a")).unwrap(),
            false,
        ),
        (ConfigTarget::profile_save(&ssh_form()).unwrap(), false),
        (ConfigTarget::profile_save(&loosening).unwrap(), false),
        (
            ConfigTarget::host_key_approve(&pending_host_key(), r1()),
            false,
        ),
        (
            ConfigTarget::approval_approve(&approval_key(ApprovalKeyStatus::Pending), r1())
                .unwrap(),
            false,
        ),
        (ConfigTarget::profile_save(&narrowing).unwrap(), true),
        (ConfigTarget::room_remove(&room(), r1()), true),
        (
            ConfigTarget::host_key_forget(
                &pending_host_key(),
                &host_keys(&[], &[pending_host_key()]),
                r1(),
            ),
            true,
        ),
        (
            ConfigTarget::approval_revoke(&approval_key(ApprovalKeyStatus::Approved), r1()),
            true,
        ),
    ] {
        assert_eq!(vm.open_config(target.clone(), t0), allowed, "{target:?}");
        vm.cancel_dialog();
    }
    let refused = text::config_outcome(
        ConfigScreen::Profiles,
        &ChangeOutcome::NotRun(Refusal::Error(ErrorCode::ConfigLocked)),
    );
    assert!(refused.contains("긴급 차단"), "{refused}");
}

/// The import dialog asks nothing to type: its button works only once it has been drawn and
/// 300 ms have passed, so the second click of a double click can't confirm it.
#[test]
fn an_import_dialog_arms_only_after_it_was_drawn() {
    let t0 = Instant::now();
    let mut vm = connected_vm(t0);
    assert!(vm.open_config(ConfigTarget::key_import("키", &abs("keys\\a")).unwrap(), t0));
    let ms = std::time::Duration::from_millis;
    assert!(vm.confirm_config(t0 + ms(500)).is_none(), "never drawn");
    vm.on_config_drawn(t0 + ms(10));
    vm.on_config_drawn(t0 + ms(200));
    assert!(vm.confirm_config(t0 + ms(200)).is_none());
    assert!(vm.confirm_config(t0 + ms(309)).is_none());
    assert!(matches!(
        vm.confirm_config(t0 + ms(310)),
        Some(Intent::Change(ChangeIntent::Config {
            change: ConfigChange::SshKeyImport(_),
            ..
        }))
    ));
}

/// Rejecting a pending key forgets every key of its `host:port`: a trusted one is said to go
/// too.
#[test]
fn rejecting_a_pending_key_says_that_a_trusted_one_goes_too() {
    let t0 = Instant::now();
    let pending = pending_host_key();
    let mut trusted = pending_host_key();
    trusted.host = RemoteHost::new("SRV.example").unwrap();
    trusted.fingerprint = SshFingerprint::new(ssh_fp('T')).unwrap();
    let page = host_keys(
        std::slice::from_ref(&trusted),
        std::slice::from_ref(&pending),
    );
    let d = dialog(ConfigTarget::host_key_forget(&pending, &page, r1()), t0);
    assert!(
        d.warnings()
            .iter()
            .any(|l| l.contains("신뢰된 기존 키도 함께 지워집니다"))
    );
    assert!(
        d.lines()
            .iter()
            .any(|l| l.contains("신뢰 1개, 승인 대기 1개"))
    );
    // Alone, or forgetting the trusted one itself: no such warning.
    let alone = host_keys(&[], std::slice::from_ref(&pending));
    let d = dialog(ConfigTarget::host_key_forget(&pending, &alone, r1()), t0);
    assert!(d.warnings().is_empty());
    let d = dialog(ConfigTarget::host_key_forget(&trusted, &page, r1()), t0);
    assert!(d.warnings().is_empty());
}

// ------------------------------------------------------------------ network and permissions

fn network_view(
    saved: crate::config::NetworkForm,
    candidates: &[&str],
) -> bridge_admin::proto::NetworkView {
    use bridge_admin::proto::{LanAddress, NetworkRunning, NetworkSpec};
    let saved = NetworkSpec {
        server_name: None,
        lan_access: saved.lan_access,
        lan_address: saved.lan_address.map(|a| LanAddress::new(a).unwrap()),
        service_port: saved.service_port.parse().unwrap(),
        pairing_port: saved.pairing_port.parse().unwrap(),
    };
    bridge_admin::proto::NetworkView {
        saved,
        candidates: Bounded::new(
            candidates
                .iter()
                .map(|a| LanAddress::new(*a).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap(),
        running: NetworkRunning::LoopbackOnly(bridge_admin::proto::Empty {}),
        service_port: 18443,
        pairing_port: 18444,
        restart_needed: false,
    }
}

fn off() -> crate::config::NetworkForm {
    crate::config::NetworkForm {
        server_name: String::new(),
        lan_access: false,
        lan_address: None,
        service_port: "18443".into(),
        pairing_port: "18444".into(),
    }
}

/// The network form is checked as the daemon checks it: ports from 1024 that differ, a name
/// under the name rule, and same-network access only on an address that this PC has now.
#[test]
fn the_network_form_follows_the_daemons_rules() {
    let view = network_view(off(), &["192.168.0.10"]);
    assert!(off().validate(&view).is_ok());
    let with = |f: fn(&mut crate::config::NetworkForm)| {
        let mut form = off();
        f(&mut form);
        form.validate(&view)
    };
    assert!(with(|f| f.service_port = "80".into()).is_err());
    assert!(with(|f| f.pairing_port = "x".into()).is_err());
    assert_eq!(
        with(|f| f.pairing_port = "18443".into()),
        Err(text::NETWORK_PORTS_SAME.to_owned())
    );
    assert!(with(|f| f.server_name = "a\nb".into()).is_err());
    // On, but no address, or one that this PC doesn't list now.
    assert_eq!(
        with(|f| f.lan_access = true),
        Err(text::NETWORK_ADDRESS_PICK.to_owned())
    );
    assert!(
        with(|f| {
            f.lan_access = true;
            f.lan_address = Some("192.168.0.99".into());
        })
        .is_err()
    );
    let on = with(|f| {
        f.lan_access = true;
        f.lan_address = Some("192.168.0.10".into());
        f.server_name = "거실 PC".into();
    })
    .unwrap();
    assert!(on.lan_access);
    assert_eq!(on.server_name.unwrap().as_str(), "거실 PC");
}

/// Turning same-network access on needs its own words and shows the warning; turning it off
/// is the button only. During the emergency lock, only turning it on is refused.
#[test]
fn opening_the_pc_to_the_network_needs_its_own_typed_words() {
    let t0 = Instant::now();
    let view = network_view(off(), &["192.168.0.10"]);
    let mut on = off();
    on.lan_access = true;
    on.lan_address = Some("192.168.0.10".into());
    let target = ConfigTarget::network_set(&on, &view, r1()).unwrap();
    assert!(target.loosens());
    let mut d = dialog(target, t0);
    assert_eq!(d.prompts().len(), 1);
    assert_eq!(d.prompts()[0].label, text::LAN_PROMPT);
    assert!(!d.warnings().is_empty());
    assert!(d.confirm().is_none());
    d.set_typed(0, "같은네트워크");
    assert!(d.confirm().is_none());
    d.set_typed(0, text::LAN_WORD);
    match d.confirm() {
        Some(ConfigChange::NetworkSet(spec)) => assert!(spec.lan_access),
        other => panic!("{other:?}"),
    }
    // Saved on: turning it off asks nothing, and the lock doesn't refuse it.
    let view = network_view(on.clone(), &["192.168.0.10"]);
    let target = ConfigTarget::network_set(&off(), &view, r1()).unwrap();
    assert!(!target.loosens());
    let d = dialog(target, t0);
    assert!(d.prompts().is_empty());
    assert!(d.warnings().is_empty());
    assert!(matches!(d.confirm(), Some(ConfigChange::NetworkSet(s)) if !s.lan_access));
    // Kept on with only a new name: no words, but still refused by the lock.
    let mut renamed = on.clone();
    renamed.server_name = "서재".into();
    let target = ConfigTarget::network_set(&renamed, &view, r1()).unwrap();
    assert!(target.loosens());
    assert!(dialog(target, t0).prompts().is_empty());
}

/// L3: turning same-network access off while the running Bridge listens on the network says
/// plainly that it stays reachable until the restart, and that the emergency lock cuts at once.
#[test]
fn turning_lan_off_says_it_stays_reachable_until_the_restart() {
    use bridge_admin::proto::{LanAddress, NetworkRunning};
    let t0 = Instant::now();
    let mut on = off();
    on.lan_access = true;
    on.lan_address = Some("192.168.0.10".into());
    let mut view = network_view(on, &["192.168.0.10"]);
    view.running = NetworkRunning::Lan(LanAddress::new("192.168.0.10").unwrap());
    let d = dialog(ConfigTarget::network_set(&off(), &view, r1()).unwrap(), t0);
    let warnings = d.warnings();
    for line in text::LAN_OFF_WARNING {
        assert!(warnings.iter().any(|w| w == line), "{line}");
    }
    assert!(d.prompts().is_empty(), "turning off asks for nothing");
    // The running line names the fallback after a failed bind.
    let line = text::network_running_line(
        &NetworkRunning::BindFailed(bridge_admin::proto::Empty {}),
        18443,
        18444,
    );
    assert!(
        line.contains("127.0.0.1") && line.contains("18443"),
        "{line}"
    );
}

/// L2: when the newest save's result isn't known, the listed saved values may not be on disk:
/// turning same-network access on always needs its words (never easier), and the dialog says
/// that the result was unclear.
#[test]
fn an_unclear_save_never_makes_turning_lan_on_easier() {
    let t0 = Instant::now();
    let mut on = off();
    on.lan_access = true;
    on.lan_address = Some("192.168.0.10".into());
    // Listed as on (perhaps stale): keeping it on with a new name.
    let view = network_view(on.clone(), &["192.168.0.10"]);
    let mut renamed = on.clone();
    renamed.server_name = "서재".into();
    let target = ConfigTarget::network_set(&renamed, &view, r1()).unwrap();
    assert!(dialog(target.clone(), t0).prompts().is_empty());
    let d = dialog(target.saved_unclear(), t0);
    assert_eq!(d.prompts().len(), 1);
    assert_eq!(d.prompts()[0].label, text::LAN_PROMPT);
    assert_eq!(d.lines()[0], text::NETWORK_SAVE_UNCLEAR);
    // Off again: still the button only.
    let d = dialog(
        ConfigTarget::network_set(&off(), &view, r1())
            .unwrap()
            .saved_unclear(),
        t0,
    );
    assert!(d.prompts().is_empty());
    assert!(!d.loosens());
}

/// room.create: given only to a device that isn't revoked, with `yes` typed and a warning;
/// taken with the button only. Bound to the device's full ID.
#[test]
fn room_create_is_given_with_a_typed_yes_and_taken_with_the_button() {
    use bridge_admin::proto::{
        DEVICES_PAGE_MAX, DeviceInput, DevicesPage, GrantablePermission, PageLimit, RevokedInput,
        SaveState,
    };
    let t0 = Instant::now();
    let (a, b) = (uuid(0xa1), uuid(0xb2));
    let input = |id: &'static str, revoked| DeviceInput {
        device_id: id,
        name: "Pixel",
        platform: "android",
        serial: "0a",
        device_spki_fingerprint: None,
        registered_at: 0,
        expires_at: 0,
        revoked,
        permissions: vec!["room.read"],
        connection_count: 0,
    };
    let (a, b): (&'static str, &'static str) = (a.leak(), b.leak());
    let page = DevicesPage::build(
        1,
        [
            input(a, None),
            input(
                b,
                Some(RevokedInput {
                    at: 1,
                    save: SaveState::Saved,
                }),
            ),
        ],
        None,
        PageLimit::<DEVICES_PAGE_MAX>::new(50).unwrap(),
    );
    let items = page.items.as_slice();
    let active = items.iter().find(|d| d.device_id.to_string() == a).unwrap();
    let revoked = items.iter().find(|d| d.device_id.to_string() == b).unwrap();
    assert!(ConfigTarget::permission_set(revoked, true, r1()).is_none());

    let give = ConfigTarget::permission_set(active, true, r1()).unwrap();
    assert!(give.loosens());
    let mut d = dialog(give, t0);
    assert_eq!(d.prompts().len(), 1);
    assert!(!d.warnings().is_empty());
    assert!(d.confirm().is_none());
    d.set_typed(0, "yes");
    assert_eq!(
        d.confirm(),
        Some(ConfigChange::DevicePermissionSet(
            bridge_admin::proto::DevicePermissionSet {
                device_id: active.device_id,
                permission: GrantablePermission::RoomCreate,
                granted: true,
            }
        ))
    );

    let take = ConfigTarget::permission_set(active, false, r1()).unwrap();
    assert!(!take.loosens());
    let d = dialog(take, t0);
    assert!(d.prompts().is_empty());
    assert!(matches!(
        d.confirm(),
        Some(ConfigChange::DevicePermissionSet(p)) if !p.granted
    ));
}
