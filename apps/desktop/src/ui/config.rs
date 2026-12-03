//! The SSH/DB configuration screens (`ssh-db-rooms-and-mobile.md` §7): profiles, SSH keys,
//! host keys, approval keys and rooms. Only drawing: every list is read by the control worker
//! ([`crate::model::Model::config_reads`]), every decision is `admin_view::config`'s, and every
//! change is a [`UiAction::OpenConfig`] whose dialog ([`super::config_dialog`]) asks for the
//! CLI's typed confirmation. Editing the profile form or the import fields changes nothing.
//! Every text from the daemon is made by `admin_view::text`, through `safe_name`.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use admin_view::actions::UserAction;
use admin_view::config::{ConfigScreen, ConfigTarget, Listed};
use admin_view::profile_form::{ProfileForm, TlsChoice};
use admin_view::text;
use bridge_admin::proto::{
    ApprovalKeyStatus, AuthMethod, DbChannelBinding, DbDialect, EnvLabel, ProfileKind, SshKeyId,
};
use eframe::egui::{Button, ComboBox, RichText, TextEdit, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines};
use crate::model::{ActionKind, Model};
use crate::worker::control::ChangeReport;

/// The profile form and the key import fields, kept across frames. No secret is ever in here:
/// there is no field for a password or a passphrase.
#[derive(Debug, Default)]
pub struct ConfigUi {
    pub form: Option<ProfileForm>,
    pub key_name: String,
    pub key_path: String,
    /// `Model::profiles_saved` when the form was last looked at: it closes once a creation or
    /// update is saved.
    pub profiles_saved_seen: u64,
    /// The configuration dialog whose fields were drawn last (see
    /// [`super::config_dialog::forget_fields`]).
    pub drawn_fields: super::config_dialog::DrawnFields,
}

/// Whether the owner may open a change's dialog on `screen` now: not while another dialog is
/// open, and not while the screen's last change is in flight or unconfirmed.
fn can_change(model: &Model, now: Instant, screen: ConfigScreen) -> bool {
    model.vm.allowed(UserAction::ConfigChange, now)
        && model.vm.dialog().is_none()
        && !model.config_busy(screen)
}

/// Whether the rows of `list` were read from the run of the newest state. Rows of another run
/// are drawn greyed out, and no dialog opens for them (the view-model refuses it too).
fn same_run<T>(model: &Model, list: &Listed<T>) -> bool {
    list.instance.is_some() && list.instance == model.vm.last_state().map(|l| l.instance_id)
}

/// The notes above a list's rows: another run, the last change unsettled, the lock.
fn notes(ui: &mut Ui, model: &Model, screen: ConfigScreen, fresh: bool, loosening: bool) {
    if !fresh {
        ui.label(RichText::new(text::CONFIG_OTHER_RUN).strong());
    }
    if model.config_busy(screen) {
        ui.label(RichText::new(text::CONFIG_BUSY).strong());
    }
    if loosening && model.vm.config_locked() {
        ui.label(RichText::new(text::CONFIG_LOCKED_NOTE).strong());
    }
}

/// The PC's clock, for the 24 h expiry of pending approval keys. Display only.
fn unix_now() -> Option<i64> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}

/// The newest change of this screen and the earlier ones still kept.
fn results(ui: &mut Ui, model: &Model, screen: ConfigScreen, frame: &mut Frame) {
    let kind = ActionKind::Config(screen);
    let Some(record) = model.action(kind) else {
        return;
    };
    ui.strong("마지막 변경 요청");
    match &record.report {
        Some(ChangeReport::Change(outcome, _)) => {
            ui.label(text::config_outcome(screen, outcome));
            if let Some(status) = &record.operation {
                ui.label(text::operation_status(status));
            }
        }
        _ => {
            for line in result_lines(record) {
                ui.label(line);
            }
        }
    }
    earlier_results(ui, model, kind, frame);
    ui.separator();
}

/// The common head of a list: its problem, "읽는 중", the omitted count and "다시 읽기".
fn list_head<T>(
    ui: &mut Ui,
    list: &Listed<T>,
    omitted: u32,
    screen: ConfigScreen,
    frame: &mut Frame,
) {
    if let Some(problem) = &list.problem {
        ui.label(problem);
    }
    if list.waiting {
        ui.label(text::CONFIG_LOADING);
    }
    if let Some(line) = text::config_omitted(omitted) {
        ui.label(RichText::new(line).strong());
    }
    if ui
        .add_enabled(!list.waiting, Button::new(text::CONFIG_RELOAD))
        .clicked()
    {
        frame.act(UiAction::ConfigReload(screen));
    }
}

fn open(frame: &mut Frame, target: ConfigTarget) {
    frame.act(UiAction::OpenConfig(Box::new(target)));
}

// ------------------------------------------------------------------ profiles

pub fn profiles(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    // A creation or update was saved: the form has done its job.
    if model.profiles_saved != state.profiles_saved_seen {
        state.profiles_saved_seen = model.profiles_saved;
        state.form = None;
    }
    ui.weak(text::CONFIG_PC_ONLY);
    results(ui, model, ConfigScreen::Profiles, frame);
    let list = &model.config.profiles;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, ConfigScreen::Profiles, frame);
    let change = can_change(model, now, ConfigScreen::Profiles);
    let fresh = same_run(model, list);
    notes(
        ui,
        model,
        ConfigScreen::Profiles,
        fresh || list.page.is_none(),
        true,
    );
    ui.horizontal(|ui| {
        if ui.button("새 SSH 프로필").clicked() {
            state.form = Some(ProfileForm::new(ProfileKind::Ssh, DbDialect::Mysql));
        }
        if ui.button("새 DB 프로필").clicked() {
            state.form = Some(ProfileForm::new(ProfileKind::Db, DbDialect::Mysql));
        }
    });
    if let Some(form) = &mut state.form {
        ui.separator();
        let close = profile_form(ui, form, model, change, frame);
        if close {
            state.form = None;
        }
    }
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        ui.label("등록된 접속 프로필이 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for view in items {
            ui.separator();
            let lines = text::profile_lines(view);
            for (i, line) in lines.iter().enumerate() {
                if i == 0 {
                    ui.label(RichText::new(line).strong());
                } else {
                    ui.label(line);
                }
            }
            if view.enabled {
                ui.horizontal(|ui| {
                    if ui.button("수정…").clicked() {
                        state.form = Some(ProfileForm::edit(view, list.instance));
                    }
                    if ui.add_enabled(change, Button::new("비활성화…")).clicked()
                        && let Some(target) = ConfigTarget::profile_disable(view, list.instance)
                    {
                        open(frame, target);
                    }
                });
            } else {
                ui.weak("비활성 프로필은 다시 켤 수 없습니다. 새로 등록하세요.");
            }
        }
    });
}

fn auth_choice(ui: &mut Ui, auth: &mut AuthMethod, salt: &str) {
    ui.horizontal(|ui| {
        ui.label("인증:");
        ui.push_id(salt, |ui| {
            ui.radio_value(auth, AuthMethod::Password, "비밀번호");
            ui.radio_value(
                auth,
                AuthMethod::KeyboardInteractive,
                "keyboard-interactive",
            );
            ui.radio_value(auth, AuthMethod::Key, "SSH 키");
        });
    });
}

/// The key choice: only imported keys, by name and ID. No path, no passphrase.
fn key_choice(ui: &mut Ui, key: &mut Option<SshKeyId>, model: &Model, salt: &str) {
    let keys = model.config.keys();
    let shown = key.as_ref().map_or("선택 안 함".to_owned(), |id| {
        keys.iter()
            .find(|k| &k.key_id == id)
            .map_or(text::safe_name(id.as_str()), |k| {
                format!("{} ({})", text::safe_name(k.name.as_str()), id.as_str())
            })
    });
    ComboBox::from_id_salt(salt)
        .selected_text(shown)
        .show_ui(ui, |ui| {
            ui.selectable_value(key, None, "선택 안 함");
            for k in keys {
                ui.selectable_value(
                    key,
                    Some(k.key_id.clone()),
                    format!(
                        "{} ({})",
                        text::safe_name(k.name.as_str()),
                        k.key_id.as_str()
                    ),
                );
            }
        });
    if keys.is_empty() {
        ui.weak("가져온 SSH 키가 없습니다. ‘SSH 키’ 화면에서 먼저 가져오세요.");
    }
}

/// The form. Returns whether the owner closed it.
fn profile_form(
    ui: &mut Ui,
    form: &mut ProfileForm,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.strong(match &form.update {
        Some(id) => format!("프로필 수정: {}", text::safe_name(id.as_str())),
        None => "새 프로필".to_owned(),
    });
    if form.update.is_none() {
        ui.horizontal(|ui| {
            ui.label("종류:");
            ui.radio_value(&mut form.kind, ProfileKind::Ssh, "SSH");
            ui.radio_value(&mut form.kind, ProfileKind::Db, "DB");
        });
    }
    let db = form.kind == ProfileKind::Db;
    if db {
        ui.horizontal(|ui| {
            ui.label("DB 종류:");
            for d in [
                DbDialect::Mysql,
                DbDialect::Mariadb,
                DbDialect::Postgres,
                DbDialect::Oracle,
            ] {
                ui.radio_value(&mut form.dialect, d, text::dialect(d));
            }
        });
        // A DB account authenticates with a password; there is no read-only SSH profile.
        form.auth = AuthMethod::Password;
    } else {
        form.read_only = false;
        form.tunnel = false;
    }
    ui.horizontal(|ui| {
        ui.label("구분:");
        ui.radio_value(&mut form.env, EnvLabel::Dev, "개발");
        ui.radio_value(&mut form.env, EnvLabel::Prod, "운영");
    });
    ui.horizontal(|ui| {
        ui.label("계정");
        ui.add(TextEdit::singleline(&mut form.user).desired_width(120.0));
        ui.label("@ 호스트");
        ui.add(TextEdit::singleline(&mut form.host).desired_width(200.0));
        ui.label(": 포트");
        ui.add(TextEdit::singleline(&mut form.port).desired_width(60.0));
    });
    if db {
        ui.horizontal(|ui| {
            ui.label(if form.dialect == DbDialect::Oracle {
                "서비스 이름(예: pdb1.example.com)"
            } else {
                "DB 이름"
            });
            ui.add(TextEdit::singleline(&mut form.database).desired_width(220.0));
        });
        ui.label("인증: 비밀번호 (연결할 때마다 휴대폰에서 입력, 저장하지 않음)");
        ui.checkbox(&mut form.read_only, "읽기 전용 계정");
        if form.read_only {
            ui.weak(
                "DB 계정 자체도 읽기 전용이어야 안전합니다(Bridge는 계정 권한을 확인하지 못함).",
            );
        }
        ui.checkbox(&mut form.tunnel, "SSH 터널을 거쳐 연결");
        if form.tunnel {
            ui.horizontal(|ui| {
                ui.label("터널 계정");
                ui.add(TextEdit::singleline(&mut form.tunnel_user).desired_width(120.0));
                ui.label("@ 호스트");
                ui.add(TextEdit::singleline(&mut form.tunnel_host).desired_width(200.0));
                ui.label(": 포트");
                ui.add(TextEdit::singleline(&mut form.tunnel_port).desired_width(60.0));
            });
            auth_choice(ui, &mut form.tunnel_auth, "tunnel-auth");
            if form.tunnel_auth == AuthMethod::Key {
                key_choice(ui, &mut form.tunnel_key_id, model, "tunnel-key");
            }
        }
        ui.horizontal(|ui| {
            ui.label("TLS 인증서:");
            ui.radio_value(&mut form.tls, TlsChoice::None, "없음");
            if form.update.is_some() && form.has_anchor {
                ui.radio_value(&mut form.tls, TlsChoice::Keep, "등록된 것 유지");
            }
            ui.radio_value(&mut form.tls, TlsChoice::Path, "PC의 인증서 파일");
        });
        if form.tls == TlsChoice::Path {
            ui.add(
                TextEdit::singleline(&mut form.tls_path)
                    .hint_text("D:\\certs\\db-ca.pem")
                    .desired_width(360.0),
            );
            ui.weak("DER 또는 PEM 인증서 하나. Bridge가 파일을 직접 읽습니다(링크·바로가기 거부).");
        }
        ui.horizontal(|ui| {
            ui.label("TLS 서버 이름(선택)");
            ui.add(TextEdit::singleline(&mut form.tls_server_name).desired_width(200.0));
        });
        if form.dialect == DbDialect::Postgres {
            ui.horizontal(|ui| {
                ui.label("채널 바인딩:");
                ui.radio_value(
                    &mut form.channel_binding,
                    DbChannelBinding::Required,
                    "required (기본)",
                );
                ui.radio_value(
                    &mut form.channel_binding,
                    DbChannelBinding::IfOffered,
                    "if-offered (완화)",
                );
            });
            if form.channel_binding == DbChannelBinding::IfOffered {
                ui.label(RichText::new(text::CHANNEL_BINDING_WARNING[0]).strong());
            }
        }
    } else {
        auth_choice(ui, &mut form.auth, "auth");
        ui.label("등록할 로그 파일(한 줄에 하나, /로 시작하는 절대 경로):");
        ui.add(TextEdit::multiline(&mut form.logs).desired_rows(3));
    }
    if form.auth == AuthMethod::Key {
        key_choice(ui, &mut form.key_id, model, "key");
    }
    ui.weak("링크 로컬·클라우드 메타데이터 주소는 Bridge가 거부합니다.");
    let checked = ConfigTarget::profile_save(form);
    if let Err(problems) = &checked {
        for p in problems {
            ui.label(RichText::new(format!("▲ {}", p.text)).strong());
        }
    }
    // An update filled from a list of another run: never sent (the view-model refuses it too).
    let other_run =
        form.update.is_some() && form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(RichText::new(text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        // During the lock, only a narrowing update can be sent.
        let ready = change
            && !other_run
            && checked
                .as_ref()
                .is_ok_and(|t| !(t.loosens() && model.vm.config_locked()));
        if ui.add_enabled(ready, Button::new("확인…")).clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
        if ui.button("닫기").clicked() {
            close = true;
        }
    });
    close
}

// ------------------------------------------------------------------ SSH keys

pub fn ssh_keys(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    ui.weak(text::KEY_IMPORT_NOTE);
    results(ui, model, ConfigScreen::SshKeys, frame);
    let change = can_change(model, now, ConfigScreen::SshKeys);
    let locked = model.vm.config_locked();
    ui.strong("가져오기 (이 PC의 파일)");
    for rule in text::KEY_PATH_RULES {
        ui.weak(rule);
    }
    ui.horizontal(|ui| {
        ui.label("이름");
        ui.add(TextEdit::singleline(&mut state.key_name).desired_width(140.0));
        ui.label("파일");
        ui.add(
            TextEdit::singleline(&mut state.key_path)
                .hint_text("D:\\keys\\id_ed25519")
                .desired_width(320.0),
        );
    });
    let checked = ConfigTarget::key_import(&state.key_name, &state.key_path);
    if let (Err(problem), false) = (&checked, state.key_path.is_empty()) {
        ui.label(RichText::new(format!("▲ {problem}")).strong());
    }
    if ui
        .add_enabled(
            change && !locked && checked.is_ok(),
            Button::new("가져오기…"),
        )
        .clicked()
        && let Ok(target) = checked
    {
        open(frame, target);
    }
    ui.separator();
    let list = &model.config.ssh_keys;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, ConfigScreen::SshKeys, frame);
    let fresh = same_run(model, list);
    notes(
        ui,
        model,
        ConfigScreen::SshKeys,
        fresh || list.page.is_none(),
        true,
    );
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        ui.label("가져온 SSH 키가 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for key in items {
            ui.separator();
            ui.label(text::ssh_key_line(key));
            ui.weak(format!("ID {}", key.key_id.as_str()));
            match ConfigTarget::key_remove(key, list.instance) {
                Ok(target) => {
                    if ui.add_enabled(change, Button::new("지우기…")).clicked() {
                        open(frame, target);
                    }
                }
                Err(why) => {
                    ui.add_enabled(false, Button::new("지우기…"))
                        .on_disabled_hover_text(why);
                    ui.weak(why);
                }
            }
        }
    });
}

// ------------------------------------------------------------------ host keys

pub fn host_keys(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    ui.weak("연결이 처음 본 호스트 키는 승인 대기에 들어가며, 승인하기 전에는 아무것도 그 키로 연결하지 않습니다.");
    results(ui, model, ConfigScreen::HostKeys, frame);
    let change = can_change(model, now, ConfigScreen::HostKeys);
    let locked = model.vm.config_locked();
    let list = &model.config.host_keys;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, ConfigScreen::HostKeys, frame);
    let Some(page) = &list.page else {
        return;
    };
    let fresh = same_run(model, list);
    notes(ui, model, ConfigScreen::HostKeys, fresh, true);
    let run = list.instance;
    ui.add_enabled_ui(fresh, |ui| {
        ui.strong("승인 대기");
        if page.pending.as_slice().is_empty() {
            ui.label("승인 대기 중인 호스트 키가 없습니다.");
        }
        for key in page.pending.as_slice() {
            ui.separator();
            ui.label(text::host_key_line(key));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(change && !locked, Button::new("신뢰…"))
                    .clicked()
                {
                    open(frame, ConfigTarget::host_key_approve(key, run));
                }
                if ui.add_enabled(change, Button::new("거절(잊기)…")).clicked() {
                    open(frame, ConfigTarget::host_key_forget(key, page, run));
                }
            });
        }
        ui.separator();
        ui.strong("신뢰함");
        if page.trusted.as_slice().is_empty() {
            ui.label("신뢰한 호스트 키가 없습니다.");
        }
        for key in page.trusted.as_slice() {
            ui.separator();
            ui.label(text::host_key_line(key));
            if ui.add_enabled(change, Button::new("잊기…")).clicked() {
                open(frame, ConfigTarget::host_key_forget(key, page, run));
            }
        }
    });
}

// ------------------------------------------------------------------ approval keys

pub fn approval_keys(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    ui.weak("휴대폰이 등록한 승인 키는 이 PC에서 휴대폰의 6자리 코드를 입력해야 쓸 수 있습니다. 대기 키는 등록 24시간 뒤 만료됩니다.");
    results(ui, model, ConfigScreen::ApprovalKeys, frame);
    let change = can_change(model, now, ConfigScreen::ApprovalKeys);
    let locked = model.vm.config_locked();
    let list = &model.config.approval_keys;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, ConfigScreen::ApprovalKeys, frame);
    let fresh = same_run(model, list);
    notes(
        ui,
        model,
        ConfigScreen::ApprovalKeys,
        fresh || list.page.is_none(),
        true,
    );
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        ui.label("승인 키가 없습니다.");
    }
    let clock = unix_now();
    let run = list.instance;
    ui.add_enabled_ui(fresh, |ui| {
        for key in items {
            ui.separator();
            for line in text::approval_key_lines(key, clock) {
                ui.label(line);
            }
            ui.horizontal(|ui| {
                if key.status == ApprovalKeyStatus::Pending
                    && let Some(target) = ConfigTarget::approval_approve(key, run)
                    && ui
                        .add_enabled(change && !locked, Button::new("승인…"))
                        .clicked()
                {
                    open(frame, target);
                }
                if ui.add_enabled(change, Button::new("폐기…")).clicked() {
                    open(frame, ConfigTarget::approval_revoke(key, run));
                }
            });
        }
    });
}

// ------------------------------------------------------------------ rooms

pub fn rooms(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    ui.weak("휴대폰이 만든 SSH·DB 방입니다. 이 PC에서는 지우기만 합니다. 이름은 휴대폰이 보낸 것이며 확인되지 않았습니다.");
    results(ui, model, ConfigScreen::Rooms, frame);
    let change = can_change(model, now, ConfigScreen::Rooms);
    let list = &model.config.rooms;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, ConfigScreen::Rooms, frame);
    let fresh = same_run(model, list);
    notes(
        ui,
        model,
        ConfigScreen::Rooms,
        fresh || list.page.is_none(),
        false,
    );
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        ui.label("방이 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for (i, room) in items.iter().enumerate() {
            ui.separator();
            ui.label(text::room_line(room));
            ui.weak(format!("방 ID {}", room.room_id.as_str()));
            let remove = ui.add_enabled(change, Button::new("지우기…"));
            if i == 0 {
                frame.probe(Probe::ConfigRow, &remove);
            }
            if remove.clicked() {
                open(frame, ConfigTarget::room_remove(room, list.instance));
            }
        }
    });
}
