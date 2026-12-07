//! The SSH/DB configuration screens (`ssh-db-rooms-and-mobile.md` §7): profiles, SSH keys,
//! host keys, approval keys and rooms. Only drawing: every list is read by the control worker
//! ([`crate::model::Model::config_reads`]), every decision is `admin_view::config`'s, and every
//! change is a [`UiAction::OpenConfig`] whose dialog ([`super::config_dialog`]) asks for the
//! CLI's typed confirmation. Editing the profile form or the import fields changes nothing.
//! Every text from the daemon is made by `admin_view::text`, through `safe_name`.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use admin_view::actions::UserAction;
use admin_view::config::{ConfigScreen, ConfigTarget, Listed, NetworkForm};
use admin_view::exec_profile::{ExecForm, ExecLabelsForm};
use admin_view::profile_form::{ProfileForm, TlsChoice};
use admin_view::text;
use bridge_admin::proto::{
    ApprovalKeyStatus, AuthMethod, DbChannelBinding, DbDialect, EnvLabel, ExecDetectors,
    ExecReadiness, ExecState, NetworkSpec, ProfileKind, SshKeyId,
};
use eframe::egui::{ComboBox, RichText, TextEdit, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines, theme};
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
    /// The network form, and the saved settings it was filled from: filled again when the
    /// saved settings read differ (after a save, or another run).
    pub network_form: Option<NetworkForm>,
    pub network_seen: Option<NetworkSpec>,
    /// The AI CLI profile form. Closes once a registration or update is saved
    /// (`Model::exec_saved`).
    pub exec_form: Option<ExecForm>,
    pub exec_saved_seen: u64,
    /// The folder-label form of one profile. Closes once its labels are saved
    /// (`Model::exec_labels_saved`).
    pub exec_labels: Option<ExecLabelsForm>,
    pub exec_labels_saved_seen: u64,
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
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    if model.config_busy(screen) {
        ui.label(theme::attention(ui, text::CONFIG_BUSY).strong());
    }
    if loosening && model.vm.config_locked() {
        ui.label(theme::attention(ui, text::CONFIG_LOCKED_NOTE).strong());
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
    theme::section(ui, "마지막 변경 요청", |ui| {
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
    });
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
        ui.label(theme::attention(ui, problem));
    }
    if let Some(line) = text::config_omitted(omitted) {
        ui.label(theme::attention(ui, line).strong());
    }
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!list.waiting, theme::button(text::CONFIG_RELOAD))
            .clicked()
        {
            frame.act(UiAction::ConfigReload(screen));
        }
        if list.waiting {
            ui.weak(text::CONFIG_LOADING);
        }
    });
    ui.add_space(4.0);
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
    theme::caption(ui, text::CONFIG_PC_ONLY);
    ui.add_space(4.0);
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
    ui.horizontal_wrapped(|ui| {
        if ui.add(theme::button("새 SSH 프로필")).clicked() {
            state.form = Some(ProfileForm::new(ProfileKind::Ssh, DbDialect::Mysql));
        }
        if ui.add(theme::button("새 DB 프로필")).clicked() {
            state.form = Some(ProfileForm::new(ProfileKind::Db, DbDialect::Mysql));
        }
    });
    ui.add_space(8.0);
    if let Some(form) = &mut state.form {
        let close = theme::card(ui, |ui| profile_form(ui, form, model, change, frame));
        if close {
            state.form = None;
        }
    }
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        empty_with_backdrop(ui, model, "등록된 접속 프로필이 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for view in items {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                let lines = text::profile_lines(view);
                for (i, line) in lines.iter().enumerate() {
                    if i == 0 {
                        ui.label(RichText::new(line).size(16.0).strong());
                    } else {
                        ui.weak(line);
                    }
                }
                ui.add_space(8.0);
                if view.enabled {
                    ui.horizontal(|ui| {
                        if ui.add(theme::button("수정…")).clicked() {
                            state.form = Some(ProfileForm::edit(view, list.instance));
                        }
                        if ui
                            .add_enabled(change, theme::danger(ui, "비활성화…"))
                            .clicked()
                            && let Some(target) = ConfigTarget::profile_disable(view, list.instance)
                        {
                            open(frame, target);
                        }
                    });
                } else {
                    ui.weak("비활성 프로필은 다시 켤 수 없습니다. 새로 등록하세요.");
                }
            });
        }
    });
}

fn auth_choice(ui: &mut Ui, auth: &mut AuthMethod, salt: &str) {
    ui.horizontal_wrapped(|ui| {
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
    ui.label(theme::section_title(&match &form.update {
        Some(id) => format!("프로필 수정: {}", text::safe_name(id.as_str())),
        None => "새 프로필".to_owned(),
    }));
    if form.update.is_none() {
        ui.horizontal_wrapped(|ui| {
            ui.label("종류:");
            ui.radio_value(&mut form.kind, ProfileKind::Ssh, "SSH");
            ui.radio_value(&mut form.kind, ProfileKind::Db, "DB");
        });
    }
    let db = form.kind == ProfileKind::Db;
    if db {
        ui.horizontal_wrapped(|ui| {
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
    ui.horizontal_wrapped(|ui| {
        ui.label("구분:");
        ui.radio_value(&mut form.env, EnvLabel::Dev, "개발");
        ui.radio_value(&mut form.env, EnvLabel::Prod, "운영");
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("계정");
        ui.add(TextEdit::singleline(&mut form.user).desired_width(120.0));
        ui.label("@ 호스트");
        ui.add(TextEdit::singleline(&mut form.host).desired_width(200.0));
        ui.label(": 포트");
        ui.add(TextEdit::singleline(&mut form.port).desired_width(60.0));
    });
    if db {
        ui.horizontal_wrapped(|ui| {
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
            ui.horizontal_wrapped(|ui| {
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
        ui.horizontal_wrapped(|ui| {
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
        ui.horizontal_wrapped(|ui| {
            ui.label("TLS 서버 이름(선택)");
            ui.add(TextEdit::singleline(&mut form.tls_server_name).desired_width(200.0));
        });
        if form.dialect == DbDialect::Postgres {
            ui.horizontal_wrapped(|ui| {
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
                ui.label(theme::attention(ui, text::CHANNEL_BINDING_WARNING[0]).strong());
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
            ui.label(theme::attention(ui, format!("▲ {}", p.text)));
        }
    }
    // An update filled from a list of another run: never sent (the view-model refuses it too).
    let other_run =
        form.update.is_some() && form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        // During the lock, only a narrowing update can be sent.
        let ready = change
            && !other_run
            && checked
                .as_ref()
                .is_ok_and(|t| !(t.loosens() && model.vm.config_locked()));
        if ui.add_enabled(ready, theme::primary(ui, "확인…")).clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
        if ui.add(theme::button("닫기")).clicked() {
            close = true;
        }
    });
    close
}

// ------------------------------------------------------------------ AI CLI profiles

/// A multi-line input with its caption: one element per line.
fn lines_input(ui: &mut Ui, caption: &str, value: &mut String, rows: usize) {
    ui.label(caption);
    ui.add(
        TextEdit::multiline(value)
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    );
}

/// The AI CLI profiles (design `ai-cli-rooms.md` §3): every profile with its state, the files
/// the daemon measured, and the one access label that is true for all of them. Registering,
/// editing, approving again and disabling go through the configuration dialog; a review of a
/// change that needs the owner's word opens as that dialog too.
pub fn exec_profiles(
    ui: &mut Ui,
    state: &mut ConfigUi,
    model: &Model,
    now: Instant,
    frame: &mut Frame,
) {
    if model.exec_saved != state.exec_saved_seen {
        state.exec_saved_seen = model.exec_saved;
        state.exec_form = None;
    }
    if model.exec_labels_saved != state.exec_labels_saved_seen {
        state.exec_labels_saved_seen = model.exec_labels_saved;
        state.exec_labels = None;
    }
    let screen = ConfigScreen::ExecProfiles;
    theme::caption(ui, text::EXEC_NOTE);
    ui.add_space(4.0);
    results(ui, model, screen, frame);
    let list = &model.config.exec_profiles;
    let omitted = list.page.as_ref().map_or(0, |p| p.omitted);
    list_head(ui, list, omitted, screen, frame);
    let change = can_change(model, now, screen);
    let fresh = same_run(model, list);
    notes(ui, model, screen, fresh || list.page.is_none(), true);
    if ui.add(theme::button("새 AI CLI 프로필")).clicked() {
        state.exec_form = Some(ExecForm::new());
    }
    ui.add_space(8.0);
    if let Some(form) = &mut state.exec_form {
        let close = theme::card(ui, |ui| exec_form(ui, form, model, change, frame));
        if close {
            state.exec_form = None;
        }
    }
    if let Some(form) = &mut state.exec_labels {
        let close = theme::card(ui, |ui| exec_labels_form(ui, form, model, change, frame));
        if close {
            state.exec_labels = None;
        }
    }
    let items = list.page.as_ref().map_or(&[][..], |p| p.items.as_slice());
    if list.page.is_some() && items.is_empty() {
        empty_with_backdrop(ui, model, text::EXEC_NO_PROFILES);
    }
    if list.page.as_ref().is_some_and(|p| p.more.is_some()) {
        ui.weak(text::EXEC_MORE);
    }
    ui.add_enabled_ui(fresh, |ui| {
        for (i, view) in items.iter().enumerate() {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(text::exec_profile_title(view))
                            .size(16.0)
                            .strong(),
                    );
                    let badge = text::exec_state(view.state);
                    match view.state {
                        ExecState::Approved => {
                            ui.label(RichText::new(badge).strong());
                        }
                        ExecState::NeedsReapproval => {
                            ui.label(theme::attention(ui, badge).strong());
                        }
                        ExecState::Disabled => {
                            ui.weak(badge);
                        }
                    }
                    if view.partial_check {
                        ui.weak("부분 확인");
                    }
                });
                for line in text::exec_profile_detail(view) {
                    if view.state == ExecState::NeedsReapproval && line.starts_with('▲') {
                        ui.label(theme::attention(ui, line).strong());
                    } else {
                        ui.weak(line);
                    }
                }
                ui.add_space(8.0);
                if view.state == ExecState::Disabled {
                    ui.weak(text::EXEC_DISABLED_NOTE);
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.add(theme::button("수정…")).clicked() {
                        state.exec_form = Some(ExecForm::edit(view, list.instance));
                    }
                    let labels = ui.add(theme::button("폴더 이름…"));
                    if i == 0 {
                        frame.probe(Probe::ExecLabels, &labels);
                    }
                    if labels.clicked() {
                        state.exec_labels = Some(ExecLabelsForm::new(view, list.instance));
                    }
                    let reapprove = ui.add_enabled(change, theme::primary(ui, "다시 승인…"));
                    if i == 0 {
                        frame.probe(Probe::ConfigRow, &reapprove);
                    }
                    if reapprove.clicked()
                        && let Some(target) = ConfigTarget::exec_reapprove(view, list.instance)
                    {
                        open(frame, target);
                    }
                    if ui
                        .add_enabled(change, theme::danger(ui, "비활성화…"))
                        .clicked()
                        && let Some(target) = ConfigTarget::exec_disable(view, list.instance)
                    {
                        open(frame, target);
                    }
                });
            });
        }
    });
}

/// The registration and edit form. Returns whether the owner closed it.
fn exec_form(
    ui: &mut Ui,
    form: &mut ExecForm,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&match &form.update {
        Some(id) => format!("AI CLI 프로필 수정: {}", text::safe_name(id.as_str())),
        None => "새 AI CLI 프로필".to_owned(),
    }));
    ui.spacing_mut().item_spacing.y = 6.0;
    theme::row(ui, "이름", |ui| {
        ui.add(TextEdit::singleline(&mut form.name).desired_width(240.0));
    });
    theme::row(ui, "실행 파일", |ui| {
        ui.add(
            TextEdit::singleline(&mut form.path)
                .hint_text("C:\\Tools\\ai-cli.exe")
                .desired_width(360.0),
        );
    });
    ui.checkbox(&mut form.shell, "셸로 등록(이름이 셸이 아니어도 셸로 다룸)");
    if form.runs_as_shell() == Some(true) {
        ui.label(theme::attention(ui, text::EXEC_SHELL_WARNING).strong());
    }
    lines_input(
        ui,
        "진입 파일(인터프리터일 때만, 한 줄에 하나)",
        &mut form.entry_files,
        2,
    );
    lines_input(ui, "인자(한 줄에 하나)", &mut form.args, 3);
    ui.checkbox(&mut form.resume, "이어서 시작 인자를 따로 쓰기");
    if form.resume {
        lines_input(
            ui,
            "이어서 시작 인자(한 줄에 하나)",
            &mut form.resume_args,
            2,
        );
    }
    lines_input(
        ui,
        "작업 폴더(1~16개, 한 줄에 하나, 절대 경로. 휴대폰은 번호로 고름)",
        &mut form.cwd_choices,
        3,
    );
    lines_input(
        ui,
        "환경 변수(이름=값, 한 줄에 하나. 비밀 값은 쓰지 마세요)",
        &mut form.env_set,
        2,
    );
    lines_input(
        ui,
        "Bridge 환경에서 넘겨받을 변수(이름만, 한 줄에 하나. 값은 저장하지 않음)",
        &mut form.env_pass,
        2,
    );
    ui.checkbox(&mut form.sign_allow, "허용 답에는 휴대폰의 서명을 요구");
    ui.horizontal_wrapped(|ui| {
        ui.label("승인 요청 감지기:");
        ui.radio_value(&mut form.detectors, ExecDetectors::Basic, "기본");
        ui.radio_value(&mut form.detectors, ExecDetectors::Off, "끔");
        ui.label("유효 시간(초)");
        ui.add(TextEdit::singleline(&mut form.ttl).desired_width(60.0));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("준비 확인:");
        ui.radio_value(
            &mut form.readiness,
            ExecReadiness::UserConfirm,
            text::exec_readiness(ExecReadiness::UserConfirm),
        );
        ui.radio_value(
            &mut form.readiness,
            ExecReadiness::FirstOutput,
            text::exec_readiness(ExecReadiness::FirstOutput),
        );
        ui.label("화면 크기 행");
        ui.add(TextEdit::singleline(&mut form.pty_rows).desired_width(40.0));
        ui.label("× 열");
        ui.add(TextEdit::singleline(&mut form.pty_cols).desired_width(40.0));
    });
    ui.weak(bridge_admin::proto::EXEC_ACCESS_LABEL);
    let checked = ConfigTarget::exec_save(form);
    if let Err(problems) = &checked {
        for p in problems {
            ui.label(theme::attention(ui, format!("▲ {}", p.text)));
        }
    }
    // An update filled from a list of another run: never sent (the view-model refuses it too).
    let other_run =
        form.update.is_some() && form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        let ready = change
            && !other_run
            && checked
                .as_ref()
                .is_ok_and(|t| !(t.loosens() && model.vm.config_locked()));
        if ui.add_enabled(ready, theme::primary(ui, "확인…")).clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
        if ui.add(theme::button("닫기")).clicked() {
            close = true;
        }
    });
    close
}

/// The folder-label form of one listed profile: one line per folder, shown with its path. The
/// labels go to the phone, so the form says so and asks for no secret. Returns whether the owner
/// closed it.
fn exec_labels_form(
    ui: &mut Ui,
    form: &mut ExecLabelsForm,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&format!(
        "작업 폴더 이름: {}",
        text::exec_profile_title(&form.profile)
    )));
    ui.spacing_mut().item_spacing.y = 6.0;
    theme::caption(ui, text::EXEC_LABELS_NOTE);
    ui.label(theme::attention(ui, text::EXEC_LABELS_WARNING).strong());
    let folders: Vec<String> = form
        .profile
        .cwd_choices
        .as_slice()
        .iter()
        .map(|c| text::safe_name(c.as_str()))
        .collect();
    for (i, folder) in folders.iter().enumerate() {
        let Some(label) = form.labels.get_mut(i) else {
            break;
        };
        let key = format!("폴더 {}", i + 1);
        theme::row(ui, &key, |ui| {
            ui.add(
                TextEdit::singleline(label)
                    .hint_text(key.as_str())
                    .desired_width(200.0),
            );
            ui.weak(folder.as_str());
        });
    }
    let checked = ConfigTarget::exec_labels(form);
    if let Err(problems) = &checked {
        for (_, p) in problems {
            ui.label(theme::attention(ui, format!("▲ {p}")));
        }
    }
    // Filled from a list of another run: never sent (the view-model refuses it too).
    let other_run = form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        let ready = change
            && !other_run
            && checked
                .as_ref()
                .is_ok_and(|t| !(t.loosens() && model.vm.config_locked()));
        if ui.add_enabled(ready, theme::primary(ui, "확인…")).clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
        if ui.add(theme::button("닫기")).clicked() {
            close = true;
        }
    });
    close
}

// ------------------------------------------------------------------ SSH keys

/// An empty list's line, in a card of its own.
fn empty(ui: &mut Ui, line: &str) {
    theme::empty_state(ui, line, false);
}

/// An empty list's line with the stippled backdrop (Mono Dusk): only for lists that aren't
/// about keys or approvals, and never under a dialog.
fn empty_with_backdrop(ui: &mut Ui, model: &Model, line: &str) {
    theme::empty_state(ui, line, model.vm.dialog().is_none());
}

pub fn ssh_keys(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(ui, text::KEY_IMPORT_NOTE);
    ui.add_space(4.0);
    results(ui, model, ConfigScreen::SshKeys, frame);
    let change = can_change(model, now, ConfigScreen::SshKeys);
    let locked = model.vm.config_locked();
    theme::section(ui, "가져오기 (이 PC의 파일)", |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        for rule in text::KEY_PATH_RULES {
            ui.weak(rule);
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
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
            ui.label(theme::attention(ui, format!("▲ {problem}")));
        }
        ui.add_space(4.0);
        if ui
            .add_enabled(
                change && !locked && checked.is_ok(),
                theme::primary(ui, "가져오기…"),
            )
            .clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
    });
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
        empty(ui, "가져온 SSH 키가 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for key in items {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.label(RichText::new(text::ssh_key_line(key)).strong());
                ui.weak(RichText::new(format!("ID {}", key.key_id.as_str())).monospace());
                ui.add_space(8.0);
                match ConfigTarget::key_remove(key, list.instance) {
                    Ok(target) => {
                        if ui
                            .add_enabled(change, theme::danger(ui, "지우기…"))
                            .clicked()
                        {
                            open(frame, target);
                        }
                    }
                    Err(why) => {
                        ui.add_enabled(false, theme::danger(ui, "지우기…"))
                            .on_disabled_hover_text(why);
                        ui.weak(why);
                    }
                }
            });
        }
    });
}

// ------------------------------------------------------------------ host keys

pub fn host_keys(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(
        ui,
        "연결이 처음 본 호스트 키는 승인 대기에 들어가며, 승인하기 전에는 아무것도 그 키로 연결하지 않습니다.",
    );
    ui.add_space(4.0);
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
        theme::section(ui, "승인 대기", |ui| {
            if page.pending.as_slice().is_empty() {
                ui.weak("승인 대기 중인 호스트 키가 없습니다.");
            }
            for (i, key) in page.pending.as_slice().iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                ui.label(RichText::new(text::host_key_line(key)).monospace());
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(change && !locked, theme::primary(ui, "신뢰…"))
                        .clicked()
                    {
                        open(frame, ConfigTarget::host_key_approve(key, run));
                    }
                    if ui
                        .add_enabled(change, theme::danger(ui, "거절(잊기)…"))
                        .clicked()
                    {
                        open(frame, ConfigTarget::host_key_forget(key, page, run));
                    }
                });
            }
        });
        theme::section(ui, "신뢰함", |ui| {
            if page.trusted.as_slice().is_empty() {
                ui.weak("신뢰한 호스트 키가 없습니다.");
            }
            for (i, key) in page.trusted.as_slice().iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                ui.label(RichText::new(text::host_key_line(key)).monospace());
                if ui.add_enabled(change, theme::danger(ui, "잊기…")).clicked() {
                    open(frame, ConfigTarget::host_key_forget(key, page, run));
                }
            }
        });
    });
}

// ------------------------------------------------------------------ approval keys

pub fn approval_keys(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(
        ui,
        "휴대폰이 등록한 승인 키는 이 PC에서 휴대폰의 6자리 코드를 입력해야 쓸 수 있습니다. 대기 키는 등록 24시간 뒤 만료됩니다.",
    );
    ui.add_space(4.0);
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
        empty(ui, "승인 키가 없습니다.");
    }
    let clock = unix_now();
    let run = list.instance;
    ui.add_enabled_ui(fresh, |ui| {
        for key in items {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for (i, line) in text::approval_key_lines(key, clock).into_iter().enumerate() {
                    if i == 0 {
                        ui.label(RichText::new(line).strong());
                    } else {
                        ui.label(line);
                    }
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if key.status == ApprovalKeyStatus::Pending
                        && let Some(target) = ConfigTarget::approval_approve(key, run)
                        && ui
                            .add_enabled(change && !locked, theme::primary(ui, "승인…"))
                            .clicked()
                    {
                        open(frame, target);
                    }
                    if ui.add_enabled(change, theme::danger(ui, "폐기…")).clicked() {
                        open(frame, ConfigTarget::approval_revoke(key, run));
                    }
                });
            });
        }
    });
}

// ------------------------------------------------------------------ rooms

pub fn rooms(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(
        ui,
        "휴대폰이 만든 SSH·DB 방입니다. 이 PC에서는 지우기만 합니다. 이름은 휴대폰이 보낸 것이며 확인되지 않았습니다.",
    );
    ui.add_space(4.0);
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
        empty_with_backdrop(ui, model, "방이 없습니다.");
    }
    ui.add_enabled_ui(fresh, |ui| {
        for (i, room) in items.iter().enumerate() {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.label(RichText::new(text::room_line(room)).strong());
                ui.weak(RichText::new(format!("방 ID {}", room.room_id.as_str())).monospace());
                ui.add_space(8.0);
                let remove = ui.add_enabled(change, theme::danger(ui, "지우기…"));
                if i == 0 {
                    frame.probe(Probe::ConfigRow, &remove);
                }
                if remove.clicked() {
                    open(frame, ConfigTarget::room_remove(room, list.instance));
                }
            });
        }
    });
}

// ------------------------------------------------------------------ network

/// The network settings (gap audit P0 #1): server name, same-network access on one private
/// address of this PC, and the ports. Saved only through its dialog; applied at the next start.
pub fn network(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(ui, text::NETWORK_INTRO);
    ui.add_space(4.0);
    results(ui, model, ConfigScreen::Network, frame);
    // Turning access off may be sent again after an unclear answer; turning it on may not.
    let change = |loosens| {
        model.vm.allowed(UserAction::ConfigChange, now)
            && model.vm.dialog().is_none()
            && !model.config_blocks(ConfigScreen::Network, loosens)
    };
    let locked = model.vm.config_locked();
    let list = &model.config.network;
    list_head(ui, list, 0, ConfigScreen::Network, frame);
    let Some(view) = &list.page else {
        return;
    };
    let fresh = same_run(model, list);
    let unclear = model.network_unclear(list.instance);
    let lan_now = matches!(view.running, bridge_admin::proto::NetworkRunning::Lan(_));
    notes(ui, model, ConfigScreen::Network, fresh, true);
    theme::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let running =
            text::network_running_line(&view.running, view.service_port, view.pairing_port);
        if matches!(
            view.running,
            bridge_admin::proto::NetworkRunning::AddressMissing(_)
                | bridge_admin::proto::NetworkRunning::Refused(_)
                | bridge_admin::proto::NetworkRunning::BindFailed(_)
        ) {
            ui.label(theme::attention(ui, running).strong());
        } else {
            ui.label(running);
        }
        if view.restart_needed {
            ui.label(theme::attention(ui, text::NETWORK_RESTART_NEEDED));
        }
        if unclear {
            ui.label(theme::attention(ui, text::NETWORK_SAVE_UNCLEAR).strong());
        }
    });
    // Filled from what is saved, again whenever that changes.
    if state.network_seen.as_ref() != Some(&view.saved) || state.network_form.is_none() {
        state.network_seen = Some(view.saved.clone());
        state.network_form = Some(NetworkForm::from_saved(&view.saved));
    }
    let Some(form) = state.network_form.as_mut() else {
        return;
    };
    ui.add_enabled_ui(fresh, |ui| {
        theme::section(ui, "설정", |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            theme::row(ui, "서버 이름", |ui| {
                ui.add(
                    TextEdit::singleline(&mut form.server_name)
                        .hint_text("비우면 기본 이름")
                        .desired_width(240.0),
                );
            });
            theme::row(ui, "서비스 포트", |ui| {
                ui.add(TextEdit::singleline(&mut form.service_port).desired_width(80.0));
            });
            theme::row(ui, "페어링 포트", |ui| {
                ui.add(TextEdit::singleline(&mut form.pairing_port).desired_width(80.0));
            });
            ui.add_space(4.0);
            ui.checkbox(
                &mut form.lan_access,
                "같은 네트워크(집 공유기)의 휴대폰 접속 받기",
            );
            let candidates = view.candidates.as_slice();
            if candidates.is_empty() {
                ui.label(theme::attention(ui, text::NETWORK_NO_CANDIDATES));
            }
            theme::row(ui, "이 PC의 사설 주소", |ui| {
                ui.vertical(|ui| {
                    for a in candidates {
                        let picked = form.lan_address.as_deref() == Some(a.as_str());
                        if ui.radio(picked, text::safe_name(a.as_str())).clicked() {
                            form.lan_address = Some(a.as_str().to_owned());
                        }
                    }
                    // A saved address that this PC no longer has: shown, never picked silently.
                    if let Some(saved) = form.lan_address.as_deref()
                        && !candidates.iter().any(|a| a.as_str() == saved)
                    {
                        ui.label(theme::attention(
                            ui,
                            format!("{} (지금 이 PC에 없음)", text::safe_name(saved)),
                        ));
                    }
                });
            });
            if form.lan_access {
                for line in text::LAN_WARNING {
                    ui.label(theme::attention(ui, line));
                }
            } else if lan_now {
                // Off only from the next start: until then the network still reaches it.
                for line in text::LAN_OFF_WARNING {
                    ui.label(theme::attention(ui, line).strong());
                }
            }
            theme::caption(ui, text::NETWORK_FIREWALL_NOTE);
            theme::caption(ui, text::NETWORK_NAT_NOTE);
            theme::caption(ui, text::NETWORK_RESTART_NOTE);
            ui.add_space(4.0);
            let checked = ConfigTarget::network_set(form, view, list.instance)
                .map(|t| if unclear { t.saved_unclear() } else { t });
            // After an unclear save, the listed values may not be on disk: saving with access
            // off is offered again even if they look the same.
            let unchanged = form.validate(view).ok().as_ref() == Some(&view.saved)
                && !(unclear && !form.lan_access);
            match &checked {
                Err(problem) => {
                    ui.label(theme::attention(ui, format!("▲ {problem}")));
                }
                Ok(_) if unchanged => {
                    ui.weak(text::NETWORK_FORM_UNCHANGED);
                }
                Ok(_) => {}
            }
            // During the emergency lock, same-network access can't be turned on (or kept on).
            let refused_by_lock = locked && form.lan_access;
            if ui
                .add_enabled(
                    change(form.lan_access)
                        && fresh
                        && !refused_by_lock
                        && !unchanged
                        && checked.is_ok(),
                    theme::primary(ui, "저장…"),
                )
                .clicked()
                && let Ok(target) = checked
            {
                open(frame, target);
            }
        });
    });
}
