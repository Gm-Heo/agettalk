//! The SSH/DB configuration screens (`ssh-db-rooms-and-mobile.md` §7): profiles, SSH keys,
//! host keys, approval keys and rooms. Only drawing: every list is read by the control worker
//! ([`crate::model::Model::config_reads`]), every decision is `admin_view::config`'s, and every
//! change is a [`UiAction::OpenConfig`] whose dialog ([`super::config_dialog`]) asks for the
//! CLI's typed confirmation. Editing the profile form or the import fields changes nothing.
//! Every text from the daemon is made by `admin_view::text`, through `safe_name`.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use admin_view::actions::{Link, UserAction};
use admin_view::ai_group::{AgentForm, IconShown, ModelForm, PathInput, icon_shown};
use admin_view::config::{ConfigList, ConfigScreen, ConfigTarget, Listed, NetworkForm};
use admin_view::convert::ChangeOutcome;
use admin_view::exec_profile::{ExecForm, ExecLabelsForm, is_advanced};
use admin_view::mcp::ModelListForm;
use admin_view::profile_form::{ProfileForm, TlsChoice};
use admin_view::text;
use bridge_admin::proto::{
    AgentIconRef, AiAdapterKind, AiCwdPolicy, AiModelCatalog, AiParticipantView, ApprovalKeyStatus,
    AuthMethod, BackupSummaryView, ConfigDone, DbChannelBinding, DbDialect, EnvLabel,
    ExecDetectors, ExecReadiness, ExecState, McpAdapter, NetworkSpec, OkResult, ProfileKind,
    RetentionSpec, SshKeyId,
};
use eframe::egui::{Checkbox, ComboBox, RichText, TextEdit, Ui};

use super::pick::{Pick, browse};
use super::{Frame, Probe, UiAction, agent_icon, earlier_results, result_lines, theme};
use crate::cli_detect::CliScan;
use crate::model::{ActionKind, Model};
use crate::worker::control::{ActionId, ChangeReport};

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
    /// The installed AI CLIs found for the form (`crate::cli_detect`): one scan, started when a
    /// new form first opens, kept until "다시 찾기".
    pub exec_scan: Option<CliScan>,
    /// The form's "고급 설정" part is open.
    pub exec_advanced: bool,
    /// The folder-label form of one profile. Closes once its labels are saved
    /// (`Model::exec_labels_saved`).
    pub exec_labels: Option<ExecLabelsForm>,
    pub exec_labels_saved_seen: u64,
    /// The key whose replacement file is being typed (L4), and the path.
    pub replace_key: Option<SshKeyId>,
    pub replace_path: String,
    /// The retention fields (days, empty for the built-in limit) and the saved periods they
    /// were filled from (filled again when those differ).
    pub retention_history: String,
    pub retention_audit: String,
    pub retention_seen: Option<RetentionSpec>,
    /// The start at sign-in (B1) as last read from the Run key; `None`: not read yet.
    #[cfg(windows)]
    pub autostart: Option<Result<crate::autostart::AutoStart, String>>,
    /// The backup screen's file path (L5). The passphrase is never here: it is typed in the
    /// dialog's masked field and wiped with it.
    pub backup_path: String,
    /// The path that the newest "파일 검사" was sent for, until its answer is seen.
    pub backup_asked: Option<String>,
    /// The newest change record of the profile screen's kind that was looked at for a backup
    /// answer (so that one answer is taken once).
    pub backup_seen: Option<ActionId>,
    /// What the last inspected file held (its counts and SHA-256) and the path it was read
    /// from: the restore is for exactly this.
    pub backup_inspected: Option<(String, BackupSummaryView)>,
    /// The AI chat screen's new root folder, as typed. Emptied once a root change is saved
    /// (`Model::ai_root_saved`).
    pub ai_root_path: String,
    pub ai_root_saved_seen: u64,
    /// The agent forms of the AI CLI profile screen (one of each at a time). They close once an
    /// agent change is saved (`Model::ai_agent_saved`).
    pub ai_agent: Option<AgentForm>,
    pub ai_model: Option<ModelForm>,
    /// A PNG icon's path as typed. Never printed (`PathInput`), emptied when the form goes.
    pub ai_icon_path: PathInput,
    pub ai_agent_saved_seen: u64,
    /// The "MCP 연결과 모델 목록" step of one agent. Closes with the other agent forms.
    pub ai_model_list: Option<ModelListForm>,
    /// The MCP screen's port field, and the verified-version fields (`None`: the first CLI).
    pub mcp_port: String,
    pub mcp_adapter: Option<McpAdapter>,
    pub mcp_version: String,
    /// The saved-login form (step 5). Never a value: those are typed in the dialog.
    pub browser_site: Option<super::browser_sites::SiteFormUi>,
}

/// Whether the owner may open a change's dialog on `screen` now: not while another dialog is
/// open, and not while the screen's last change is in flight or unconfirmed.
pub(super) fn can_change(model: &Model, now: Instant, screen: ConfigScreen) -> bool {
    model.vm.allowed(UserAction::ConfigChange, now)
        && model.vm.dialog().is_none()
        && !model.config_busy(screen)
}

/// Whether the rows of `list` were read from the run of the newest state. Rows of another run
/// are drawn greyed out, and no dialog opens for them (the view-model refuses it too).
pub(super) fn same_run<T>(model: &Model, list: &Listed<T>) -> bool {
    list.instance.is_some() && list.instance == model.vm.last_state().map(|l| l.instance_id)
}

/// The notes above a list's rows: another run, the last change unsettled, the lock.
pub(super) fn notes(
    ui: &mut Ui,
    model: &Model,
    screen: ConfigScreen,
    fresh: bool,
    loosening: bool,
) {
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
pub(super) fn results(ui: &mut Ui, model: &Model, screen: ConfigScreen, frame: &mut Frame) {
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
pub(super) fn list_head<T>(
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

/// The line in place of a list that has no rows yet: "읽는 중…" only while a read can be on its
/// way; with no Bridge session, that it can be read once the Bridge runs.
pub(super) fn not_read<T>(ui: &mut Ui, model: &Model, list: &Listed<T>) {
    let connected = matches!(model.vm.link(), Link::Connected { .. });
    ui.weak(text::config_not_read(connected, list.problem.is_some()));
}

pub(super) fn open(frame: &mut Frame, target: ConfigTarget) {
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
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut form.tls_path)
                        .hint_text("D:\\certs\\db-ca.pem")
                        .desired_width(360.0),
                );
                let kind = Pick::File {
                    name: "인증서",
                    exts: &["pem", "cer", "crt", "der"],
                };
                browse(ui, "tls", &mut form.tls_path, kind);
            });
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
    // The agent area (handle, kind, icon, model) closes its forms in `ai_agents`.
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
        state.exec_advanced = false;
        if state.exec_scan.is_none() {
            state.exec_scan = Some(CliScan::start(ui.ctx()));
        }
    }
    ui.add_space(8.0);
    if let Some(form) = &mut state.exec_form {
        let mut extra = ExecExtra {
            scan: &mut state.exec_scan,
            advanced: &mut state.exec_advanced,
        };
        let close = theme::card(ui, |ui| {
            exec_form(ui, form, &mut extra, model, change, frame)
        });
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
                        state.exec_advanced = false;
                    }
                    // Folder names only for an older profile that has folders.
                    if !view.cwd_choices.as_slice().is_empty() {
                        let labels = ui.add(theme::button("폴더 이름…"));
                        if i == 0 {
                            frame.probe(Probe::ExecLabels, &labels);
                        }
                        if labels.clicked() {
                            state.exec_labels = Some(ExecLabelsForm::new(view, list.instance));
                        }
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
    ai_agents(ui, state, model, now, frame);
}

/// The form's state that is not the profile itself (kept in [`ConfigUi`]).
struct ExecExtra<'a> {
    scan: &'a mut Option<CliScan>,
    advanced: &'a mut bool,
}

/// What the PC app found (a new profile only): one line per AI CLI, and a button that fills
/// the form with it. Filling only edits the form.
fn exec_detected(ui: &mut Ui, form: &mut ExecForm, extra: &mut ExecExtra<'_>) {
    ui.label(RichText::new(text::EXEC_DETECT_TITLE).strong());
    ui.weak(text::EXEC_DETECT_NOTE);
    let found = extra.scan.as_ref().map(|s| s.result().map(<[_]>::to_vec));
    match found {
        Some(None) => {
            ui.weak(text::EXEC_DETECT_RUNNING);
        }
        Some(Some(list)) if list.is_empty() => {
            ui.weak(text::EXEC_DETECT_NONE);
        }
        Some(Some(list)) => {
            for cli in &list {
                ui.horizontal(|ui| {
                    if ui.add(theme::button(text::EXEC_DETECT_FILL)).clicked() {
                        form.fill_detected(cli);
                    }
                    ui.vertical(|ui| {
                        let [title, path] = text::exec_detected_lines(cli);
                        ui.label(title);
                        ui.weak(RichText::new(path).monospace());
                    });
                });
            }
        }
        None => {}
    }
    let searching = matches!(extra.scan.as_ref().map(CliScan::result), Some(None));
    if ui
        .add_enabled(!searching, theme::button(text::EXEC_DETECT_AGAIN))
        .clicked()
    {
        *extra.scan = Some(CliScan::start(ui.ctx()));
    }
}

/// The registration and edit form. Returns whether the owner closed it. Name and executable are
/// shown; everything else is in "고급 설정", which opens by itself while one of its inputs has a
/// problem. There is no working-folder input: the group chat runs in the AI root folder or a
/// project below it, and an older profile's folders are kept as they were.
fn exec_form(
    ui: &mut Ui,
    form: &mut ExecForm,
    extra: &mut ExecExtra<'_>,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&match &form.update {
        Some(id) => format!("AI CLI 프로필 수정: {}", text::safe_name(id.as_str())),
        None => "새 AI CLI 프로필".to_owned(),
    }));
    ui.spacing_mut().item_spacing.y = 6.0;
    if form.update.is_none() {
        exec_detected(ui, form, extra);
        ui.separator();
    }
    theme::row(ui, "이름", |ui| {
        ui.add(TextEdit::singleline(&mut form.name).desired_width(240.0));
    });
    theme::row(ui, "실행 파일", |ui| {
        ui.add(
            TextEdit::singleline(&mut form.path)
                .hint_text(if cfg!(windows) {
                    "C:\\Tools\\ai-cli.exe"
                } else {
                    "/usr/local/bin/ai-cli"
                })
                .desired_width(360.0),
        );
        let kind = Pick::File {
            name: "실행 파일",
            exts: &[],
        };
        browse(ui, "exec", &mut form.path, kind);
    });
    ui.weak(text::EXEC_PATH_NOTE);
    if form.runs_as_shell() == Some(true) {
        ui.label(theme::attention(ui, text::EXEC_SHELL_WARNING).strong());
    }

    // A problem in a hidden input opens the part it is in.
    let forced = ConfigTarget::exec_save(form)
        .err()
        .is_some_and(|ps| ps.iter().any(|p| is_advanced(p.field)));
    let shown = *extra.advanced || forced;
    let toggle = if shown {
        text::EXEC_ADVANCED_HIDE
    } else {
        text::EXEC_ADVANCED_SHOW
    };
    if ui.add(theme::button(toggle)).clicked() {
        *extra.advanced = !shown;
    }
    if forced && !*extra.advanced {
        ui.label(theme::attention(ui, text::EXEC_ADVANCED_OPENED));
    }
    if shown {
        theme::card(ui, |ui| exec_advanced(ui, form));
    }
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

/// The "고급 설정" inputs, each with one line on what it is and when it is needed.
fn exec_advanced(ui: &mut Ui, form: &mut ExecForm) {
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.weak(text::EXEC_ADVANCED_NOTE);
    ui.add_space(4.0);
    lines_input(
        ui,
        "진입 파일(인터프리터일 때만, 한 줄에 하나)",
        &mut form.entry_files,
        2,
    );
    ui.weak(text::EXEC_HELP_ENTRY);
    lines_input(ui, "인자(한 줄에 하나)", &mut form.args, 2);
    ui.weak(text::EXEC_HELP_ARGS);
    ui.checkbox(&mut form.resume, "이어서 시작 인자를 따로 쓰기");
    ui.weak(text::EXEC_HELP_RESUME);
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
        "환경 변수(이름=값, 한 줄에 하나. 비밀 값은 쓰지 마세요)",
        &mut form.env_set,
        2,
    );
    ui.weak(text::EXEC_HELP_ENV_SET);
    lines_input(
        ui,
        "Bridge 환경에서 넘겨받을 변수(이름만, 한 줄에 하나. 값은 저장하지 않음)",
        &mut form.env_pass,
        2,
    );
    ui.weak(text::EXEC_HELP_ENV_PASS);
    ui.checkbox(&mut form.shell, "셸로 등록(이름이 셸이 아니어도 셸로 다룸)");
    ui.weak(text::EXEC_HELP_SHELL);
    ui.checkbox(&mut form.sign_allow, "허용 답에는 휴대폰의 서명을 요구");
    ui.weak(text::EXEC_HELP_SIGN);
    ui.horizontal_wrapped(|ui| {
        ui.label("승인 요청 감지기:");
        ui.radio_value(&mut form.detectors, ExecDetectors::Basic, "기본");
        ui.radio_value(&mut form.detectors, ExecDetectors::Off, "끔");
        ui.label("유효 시간(초, 쓰지 않음)");
        ui.add(TextEdit::singleline(&mut form.ttl).desired_width(60.0));
    });
    ui.weak(text::EXEC_HELP_DETECTORS);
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
    });
    ui.weak(text::EXEC_HELP_READINESS);
    ui.horizontal_wrapped(|ui| {
        ui.label("화면 크기 행");
        ui.add(TextEdit::singleline(&mut form.pty_rows).desired_width(40.0));
        ui.label("× 열");
        ui.add(TextEdit::singleline(&mut form.pty_cols).desired_width(40.0));
    });
    ui.weak(text::EXEC_HELP_PTY);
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
            let kind = Pick::File {
                name: "키 파일",
                exts: &[],
            };
            browse(ui, "key", &mut state.key_path, kind);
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
                for line in text::key_impact_lines(key) {
                    ui.weak(line);
                }
                ui.add_space(8.0);
                // L4: a new file under the same ID. The dialog shows what it touches.
                if state.replace_key.as_ref() == Some(&key.key_id) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("새 키 파일");
                        ui.add(
                            TextEdit::singleline(&mut state.replace_path)
                                .hint_text("D:\\keys\\id_ed25519_new")
                                .desired_width(320.0),
                        );
                        let kind = Pick::File {
                            name: "키 파일",
                            exts: &[],
                        };
                        browse(ui, "key-replace", &mut state.replace_path, kind);
                    });
                    let checked =
                        ConfigTarget::key_replace(key, &state.replace_path, list.instance);
                    if let (Err(problem), false) = (&checked, state.replace_path.is_empty()) {
                        ui.label(theme::attention(ui, format!("▲ {problem}")));
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                change && !locked && checked.is_ok(),
                                theme::primary(ui, "바꾸기…"),
                            )
                            .clicked()
                            && let Ok(target) = checked
                        {
                            open(frame, target);
                        }
                        if ui.add(theme::button("취소")).clicked() {
                            state.replace_key = None;
                            state.replace_path.clear();
                        }
                    });
                } else if ui
                    .add_enabled(change && !locked, theme::button("키 파일 바꾸기…"))
                    .clicked()
                {
                    state.replace_key = Some(key.key_id.clone());
                    state.replace_path.clear();
                }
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

// ------------------------------------------------------------------ activity, retention

/// What runs and what was refused (J2, J3, B5), from the Bridge's memory: every AI room with its
/// phase, since when and waiting approvals, and the refused connections. Ending every CLI (J4),
/// clearing a room's history and the retention periods (H4) go through their dialogs.
pub fn activity(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(ui, text::ACTIVITY_NOTE);
    ui.add_space(4.0);
    results(ui, model, ConfigScreen::Activity, frame);
    let change = can_change(model, now, ConfigScreen::Activity);
    let list = &model.config.activity;
    list_head(
        ui,
        list,
        list.page.as_ref().map_or(0, |a| a.ai_omitted),
        ConfigScreen::Activity,
        frame,
    );
    let fresh = same_run(model, list);
    notes(
        ui,
        model,
        ConfigScreen::Activity,
        fresh || list.page.is_none(),
        false,
    );
    if let Some(a) = &list.page {
        ui.add_enabled_ui(fresh, |ui| {
            theme::section(ui, "AI 방", |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                if !a.ai_enabled {
                    ui.weak(text::AI_OFF);
                } else if a.ai_rooms.as_slice().is_empty() {
                    ui.weak("AI 방이 없습니다.");
                }
                for room in a.ai_rooms.as_slice().iter() {
                    theme::card(ui, |ui| {
                        ui.label(RichText::new(text::ai_room_line(room)).strong());
                        ui.weak(
                            RichText::new(format!("방 ID {}", room.room_id.as_str())).monospace(),
                        );
                        match ConfigTarget::history_clear(room, list.instance) {
                            Ok(target) => {
                                if ui
                                    .add_enabled(change, theme::danger(ui, "대화 기록 지우기…"))
                                    .clicked()
                                {
                                    open(frame, target);
                                }
                            }
                            Err(why) => {
                                ui.add_enabled(false, theme::danger(ui, "대화 기록 지우기…"))
                                    .on_disabled_hover_text(why);
                            }
                        }
                    });
                }
                ui.add_space(4.0);
                let running = a.ai_rooms.as_slice().iter().any(|r| r.phase.is_running());
                if ui
                    .add_enabled(
                        change && running,
                        theme::danger(ui, "실행 중인 AI CLI 모두 종료…"),
                    )
                    .clicked()
                {
                    open(frame, ConfigTarget::cli_end_all(a, list.instance));
                }
                ui.weak(
                    "긴급 차단과는 다릅니다: 기기 접속은 그대로이고 방은 다시 시작할 수 있습니다.",
                );
            });
            theme::section(ui, "거부된 연결", |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.weak(text::failure_totals_line(&a.failure_totals));
                if a.failures.as_slice().is_empty() {
                    ui.weak(text::NO_FAILURES);
                }
                for f in a.failures.as_slice().iter() {
                    ui.label(text::failure_line(f));
                }
            });
        });
    }
    retention(ui, state, model, now, frame);
    autostart(ui, state);
}

/// The opt-in start at sign-in (B1): Windows only, this user only. The Run key is read when the
/// screen is first drawn and after each change; nothing else writes it.
#[cfg(windows)]
fn autostart(ui: &mut Ui, state: &mut ConfigUi) {
    use crate::autostart::{self, AUTOSTART_NOTES, AutoStart, RegistryRunKey};
    let exe = crate::launch::bridge_exe();
    theme::section(ui, "Windows 로그인 때 Bridge 시작", |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let Some(exe) = exe else {
            ui.weak("이 GUI 옆에 agettalk-bridge.exe가 없어 설정할 수 없습니다.");
            return;
        };
        let read = state.autostart.get_or_insert_with(|| {
            autostart::state(&RegistryRunKey, &exe).map_err(|e| e.to_string())
        });
        let now = match read {
            Ok(s) => s.clone(),
            Err(e) => {
                ui.label(theme::attention(
                    ui,
                    format!("▲ 자동 시작 설정을 읽지 못했습니다: {e}"),
                ));
                AutoStart::Off
            }
        };
        if now == AutoStart::Other {
            ui.label(theme::attention(
                ui,
                "▲ 다른 위치의 Bridge를 시작하는 자동 시작 값이 있습니다. 켜면 이 설치로 바꿉니다.",
            ));
        }
        let mut on = now == AutoStart::On;
        if ui
            .checkbox(&mut on, "로그인하면 Bridge 시작(이 사용자만)")
            .changed()
        {
            let result = autostart::set(&RegistryRunKey, &exe, on);
            state.autostart = Some(match result {
                Ok(()) => autostart::state(&RegistryRunKey, &exe).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            });
        }
        for note in AUTOSTART_NOTES {
            ui.weak(note);
        }
    });
}

#[cfg(not(windows))]
fn autostart(_ui: &mut Ui, _state: &mut ConfigUi) {}

/// The retention periods (H4): days for the AI rooms' history and the audit log.
fn retention(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    results(ui, model, ConfigScreen::Retention, frame);
    let change = can_change(model, now, ConfigScreen::Retention);
    let list = &model.config.retention;
    if let Some(saved) = &list.page
        && state.retention_seen.as_ref() != Some(saved)
    {
        state.retention_seen = Some(*saved);
        state.retention_history = saved
            .history_days
            .map(|d| d.to_string())
            .unwrap_or_default();
        state.retention_audit = saved.audit_days.map(|d| d.to_string()).unwrap_or_default();
    }
    theme::section(ui, "보관 기간", |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        let Some(saved) = list.page else {
            not_read(ui, model, list);
            return;
        };
        ui.weak(format!("지금: {}", text::retention_summary(&saved)));
        ui.weak(text::RETENTION_NOTE);
        ui.horizontal_wrapped(|ui| {
            ui.label("대화 기록(일)");
            ui.add(TextEdit::singleline(&mut state.retention_history).desired_width(60.0));
            ui.label("감사 기록(일)");
            ui.add(TextEdit::singleline(&mut state.retention_audit).desired_width(60.0));
        });
        let checked = ConfigTarget::retention_set(
            &state.retention_history,
            &state.retention_audit,
            Some(&saved),
            list.instance,
        );
        if let Err(problem) = &checked {
            ui.label(theme::attention(ui, format!("▲ {problem}")));
        }
        let fresh = same_run(model, list);
        if ui
            .add_enabled(
                change && fresh && checked.is_ok(),
                theme::primary(ui, "저장…"),
            )
            .clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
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
    let external_now = matches!(
        view.running,
        bridge_admin::proto::NetworkRunning::External(_)
    );
    notes(ui, model, ConfigScreen::Network, fresh, true);
    theme::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let running =
            text::network_running_line(&view.running, view.service_port, view.pairing_port);
        // The connection address and TLS status (what phones pin), from the newest state.
        let server = model.vm.status(now).server;
        ui.weak(text::network_tls_line(
            server.addr.as_deref(),
            server.fingerprint.as_deref(),
        ));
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
            ui.add_space(4.0);
            // Internet access (owner decision 2026-12-08): off by default, its own words.
            ui.checkbox(
                &mut form.external_access,
                "인터넷(공유기 밖)의 휴대폰 접속 받기",
            );
            theme::row(ui, "외부 주소", |ui| {
                ui.add(
                    TextEdit::singleline(&mut form.external_host)
                        .hint_text("공인 IP나 DDNS 이름 (예: home.example.net)")
                        .desired_width(240.0),
                );
            });
            if form.external_access {
                for line in text::EXTERNAL_WARNING {
                    ui.label(theme::attention(ui, line));
                }
            } else if external_now {
                for line in text::EXTERNAL_OFF_WARNING {
                    ui.label(theme::attention(ui, line).strong());
                }
            }
            theme::caption(ui, text::NETWORK_FIREWALL_NOTE);
            if cfg!(windows) {
                if let Some(line) = &model.firewall_line {
                    ui.label(line.as_str());
                }
                if model.firewall_busy {
                    ui.weak(text::FIREWALL_RUNNING);
                } else if ui
                    .add_enabled(
                        fresh && !unclear && change(false),
                        theme::button(text::FIREWALL_RETRY),
                    )
                    .clicked()
                {
                    frame.act(UiAction::FirewallRetry);
                }
            }
            theme::caption(ui, text::NETWORK_NAT_NOTE);
            theme::caption(ui, text::NETWORK_RESTART_NOTE);
            ui.add_space(4.0);
            let checked = ConfigTarget::network_set(form, view, list.instance)
                .map(|t| if unclear { t.saved_unclear() } else { t });
            // After an unclear save, the listed values may not be on disk: saving with access
            // off is offered again even if they look the same.
            let opens = form.lan_access || form.external_access;
            let unchanged =
                form.validate(view).ok().as_ref() == Some(&view.saved) && !(unclear && !opens);
            match &checked {
                Err(problem) => {
                    ui.label(theme::attention(ui, format!("▲ {problem}")));
                }
                Ok(_) if unchanged => {
                    ui.weak(text::NETWORK_FORM_UNCHANGED);
                }
                Ok(_) => {}
            }
            // During the emergency lock, same-network or internet access can't be turned on (or
            // kept on).
            let refused_by_lock = locked && opens;
            if ui
                .add_enabled(
                    change(opens) && fresh && !refused_by_lock && !unchanged && checked.is_ok(),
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

// ------------------------------------------------------------------ server key and Device CA

/// The server key, its certificate and the Device CA (SEC-KEY-*), under the network settings.
/// Every change goes through its dialog with its typed word.
pub fn server_keys(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let screen = ConfigScreen::ServerKeys;
    results(ui, model, screen, frame);
    let change = can_change(model, now, screen);
    let list = &model.config.server_keys;
    theme::section(ui, text::SERVER_KEYS_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::SERVER_KEYS_NOTE);
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        let Some(view) = &list.page else {
            not_read(ui, model, list);
            return;
        };
        for (i, line) in text::server_keys_lines(view).into_iter().enumerate() {
            if i == 1 && view.cert.renew_due {
                ui.label(theme::attention(ui, format!("▲ {line}")).strong());
            } else {
                ui.label(RichText::new(line).small());
            }
        }
        let fresh = same_run(model, list);
        let run = list.instance;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    change && fresh,
                    theme::button(text::SERVER_CERT_RENEW_BUTTON),
                )
                .clicked()
            {
                open(frame, ConfigTarget::server_cert_renew(Some(view), run));
            }
            match ConfigTarget::server_key_prepare(view, run) {
                Ok(target) => {
                    if ui
                        .add_enabled(
                            change && fresh,
                            theme::button(text::SERVER_KEY_PREPARE_BUTTON),
                        )
                        .clicked()
                    {
                        open(frame, target);
                    }
                }
                Err(_) => {
                    if let Ok(target) = ConfigTarget::server_key_activate(view, run)
                        && ui
                            .add_enabled(
                                change && fresh,
                                theme::danger(ui, text::SERVER_KEY_ACTIVATE_BUTTON),
                            )
                            .clicked()
                    {
                        open(frame, target);
                    }
                    if let Ok(target) = ConfigTarget::server_key_cancel(view, run)
                        && ui
                            .add_enabled(
                                change && fresh,
                                theme::button(text::SERVER_KEY_CANCEL_BUTTON),
                            )
                            .clicked()
                    {
                        open(frame, target);
                    }
                }
            }
        });
        ui.add_space(4.0);
        if ui
            .add_enabled(
                change && fresh,
                theme::danger(ui, text::DEVICE_CA_RESET_BUTTON),
            )
            .clicked()
        {
            open(frame, ConfigTarget::device_ca_reset(None, run));
        }
    });
}

// ------------------------------------------------------------------ backup (L5)

/// Takes the answer of the newest change of the profile screen's kind once: the summary of an
/// inspected backup file is kept with the path it was asked for (the restore is for exactly
/// that file); a finished restore drops it (the owner inspects again before another one).
fn take_backup_answer(state: &mut ConfigUi, model: &Model) {
    let Some(record) = model.action(ActionKind::Config(ConfigScreen::Profiles)) else {
        return;
    };
    if state.backup_seen == Some(record.id) {
        return;
    }
    let Some(ChangeReport::Change(
        ChangeOutcome::Answered {
            ok: OkResult::ConfigSaved(saved),
            ..
        },
        _,
    )) = &record.report
    else {
        return;
    };
    match &saved.change {
        ConfigDone::BackupInspected(summary) => {
            state.backup_seen = Some(record.id);
            state.backup_inspected = state
                .backup_asked
                .take()
                .map(|path| (path, BackupSummaryView::clone(summary)));
        }
        ConfigDone::BackupRestored(_) => {
            state.backup_seen = Some(record.id);
            state.backup_inspected = None;
        }
        _ => {}
    }
}

/// The encrypted backup of the profiles and the SSH key files. Only the path is typed here;
/// every button opens its dialog, which asks for the passphrase (masked, wiped with the
/// dialog, never logged) and, for a restore, the typed word. The restore is offered only for
/// the file that "파일 검사" has just shown, and carries the SHA-256 that was shown.
pub fn backup(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    take_backup_answer(state, model);
    theme::caption(ui, text::CONFIG_PC_ONLY);
    ui.add_space(4.0);
    results(ui, model, ConfigScreen::Profiles, frame);
    let screen = ConfigScreen::Profiles;
    let change = can_change(model, now, screen);
    let locked = model.vm.config_locked();
    let list = &model.config.profiles;
    let fresh = same_run(model, list);
    let run = list.instance;
    notes(ui, model, screen, fresh || list.page.is_none(), false);
    if locked {
        ui.label(theme::attention(ui, text::BACKUP_LOCKED_NOTE).strong());
    }
    theme::section(ui, text::BACKUP_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        for line in text::BACKUP_CONTENT_NOTE {
            ui.weak(line);
        }
        ui.add_space(4.0);
        ui.label(text::BACKUP_PATH_LABEL);
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut state.backup_path)
                    .hint_text(r"D:\backups\agettalk.agtbak")
                    .desired_width(420.0),
            );
            // A save dialog: it also picks a backup that exists (to inspect it).
            let kind = Pick::Save {
                name: "백업 파일",
                exts: &["agtbak"],
            };
            browse(ui, "backup", &mut state.backup_path, kind);
        });
        ui.weak(text::BACKUP_PASSPHRASE_NOTE);
        let create = ConfigTarget::backup_create(&state.backup_path, run);
        let inspect = ConfigTarget::backup_inspect(&state.backup_path, run);
        if let (Err(problem), false) = (&inspect, state.backup_path.is_empty()) {
            ui.label(theme::attention(ui, format!("▲ {problem}")));
        }
        // The restore only for the file that was inspected, as it was shown.
        let same_file = state
            .backup_inspected
            .as_ref()
            .filter(|(path, _)| *path == state.backup_path);
        let restore = same_file
            .map(|(_, summary)| ConfigTarget::backup_restore(&state.backup_path, summary, run));
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    change && fresh && !locked && create.is_ok(),
                    theme::primary(ui, text::BACKUP_CREATE_BUTTON),
                )
                .clicked()
                && let Ok(target) = create
            {
                open(frame, target);
            }
            if ui
                .add_enabled(
                    change && fresh && inspect.is_ok(),
                    theme::button(text::BACKUP_INSPECT_BUTTON),
                )
                .clicked()
                && let Ok(target) = inspect
            {
                state.backup_asked = Some(state.backup_path.clone());
                open(frame, target);
            }
            let restorable = matches!(restore, Some(Ok(_)));
            if ui
                .add_enabled(
                    change && fresh && !locked && restorable,
                    theme::danger(ui, text::BACKUP_RESTORE_BUTTON),
                )
                .clicked()
                && let Some(Ok(target)) = restore
            {
                open(frame, target);
            }
        });
        if same_file.is_none() {
            ui.weak(if state.backup_inspected.is_some() {
                text::BACKUP_RESTORE_OTHER_FILE
            } else {
                text::BACKUP_RESTORE_NEEDS_INSPECT
            });
        }
    });
    if let Some((path, summary)) = &state.backup_inspected {
        theme::section(ui, text::BACKUP_INSPECTED_TITLE, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(format!("백업 파일: {}", text::safe_name(path)));
            for line in text::backup_summary_lines(summary) {
                ui.label(line);
            }
            for line in text::BACKUP_RESTORE_WARNING {
                ui.weak(line);
            }
        });
    }
}

// ------------------------------------------------------------------ AI chat settings (G6)

/// An agent's icon as a small preview: the preset's shape (the one for its kind if it has no
/// icon), or a grey ring with the words for a custom PNG (the PC does not draw that one).
fn agent_preview(ui: &mut Ui, icon: Option<&AgentIconRef>, kind: AiAdapterKind, size: f32) {
    match icon_shown(icon) {
        IconShown::Preset(id) => {
            agent_icon::draw(ui, &id, size);
        }
        IconShown::None => {
            agent_icon::draw(ui, agent_icon::default_for(kind), size);
        }
        shown @ (IconShown::Custom { .. } | IconShown::Unknown) => {
            agent_icon::placeholder(ui, size, &text::ai_icon_text(&shown));
        }
    }
}

/// The AI chat settings: the root folder (checked by Bridge before it is saved), the project
/// folders under it by name, and the agents' overview. Choosing the agents' handles, kinds,
/// icons and models is on the AI CLI profile screen; inviting them to a chat is done on the
/// phone.
pub fn ai_chat(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    // A root change was saved: the typed path has done its job.
    if model.ai_root_saved != state.ai_root_saved_seen {
        state.ai_root_saved_seen = model.ai_root_saved;
        state.ai_root_path.clear();
    }
    let screen = ConfigScreen::AiChat;
    theme::caption(ui, text::AI_CHAT_NOTE);
    ui.add_space(4.0);
    results(ui, model, screen, frame);
    let change = can_change(model, now, screen);
    let locked = model.vm.config_locked();
    let settings = &model.config.ai_settings;
    list_head(ui, settings, 0, screen, frame);
    let fresh = same_run(model, settings);
    notes(ui, model, screen, fresh || settings.page.is_none(), true);
    theme::section(ui, text::AI_ROOT_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        for note in text::AI_ROOT_NOTES {
            ui.weak(note);
        }
        // The one label that every screen that starts an agent keeps.
        ui.label(RichText::new(text::AI_ACCESS_LABEL).strong());
        if locked {
            ui.label(theme::attention(ui, text::AI_ROOT_LOCKED_NOTE).strong());
        }
        let Some(view) = &settings.page else {
            not_read(ui, model, settings);
            return;
        };
        match &view.root_path {
            Some(path) => {
                ui.label(
                    RichText::new(text::ai_root_current(path.as_str(), view.revision.get()))
                        .monospace(),
                );
            }
            None => {
                ui.label(text::AI_ROOT_NONE);
            }
        }
        ui.add_enabled_ui(fresh, |ui| {
            ui.add_space(4.0);
            ui.label(text::AI_ROOT_PATH_LABEL);
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut state.ai_root_path)
                        .hint_text(if cfg!(windows) {
                            r"D:\ai"
                        } else {
                            "/home/me/ai"
                        })
                        .desired_width(420.0),
                );
                browse(ui, "ai-root", &mut state.ai_root_path, Pick::Folder);
            });
            let checked = ConfigTarget::ai_root_set(&state.ai_root_path, view, settings.instance);
            if let (Err(problem), false) = (&checked, state.ai_root_path.trim().is_empty()) {
                ui.label(theme::attention(ui, format!("▲ {problem}")));
            }
            let button = ui.add_enabled(
                change && !locked && checked.is_ok(),
                theme::primary(ui, text::AI_ROOT_CHANGE_BUTTON),
            );
            frame.probe(Probe::AiRootChange, &button);
            if button.clicked()
                && let Ok(target) = checked
            {
                open(frame, target);
            }
        });
    });
    ai_projects(ui, model);
    ai_participants(ui, model);
}

/// The project folders directly under the root: names only.
fn ai_projects(ui: &mut Ui, model: &Model) {
    let list = &model.config.ai_projects;
    theme::section(ui, text::AI_PROJECTS_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::AI_PROJECTS_NOTE);
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        let Some(page) = &list.page else {
            not_read(ui, model, list);
            return;
        };
        let names_shown = page.root_set && page.refused.is_none();
        for line in text::ai_projects_lines(page) {
            if names_shown {
                ui.label(RichText::new(line).monospace());
            } else {
                ui.label(theme::attention(ui, line));
            }
        }
    });
}

/// The agents, read only: handle, name, kind, state ("알 수 없음" while Bridge doesn't track it),
/// and whether the agent is in the chat group.
fn ai_participants(ui: &mut Ui, model: &Model) {
    let list = &model.config.ai_participants;
    theme::section(ui, text::AI_PARTICIPANTS_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::AI_PARTICIPANTS_NOTE);
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        let Some(page) = &list.page else {
            not_read(ui, model, list);
            return;
        };
        if let Some(line) = text::ai_participants_omitted(page.omitted) {
            ui.label(theme::attention(ui, line).strong());
        }
        if page.items.as_slice().is_empty() {
            ui.weak(text::AI_PARTICIPANTS_EMPTY);
        }
        for view in page.items.as_slice() {
            theme::card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    agent_preview(ui, view.icon.as_ref(), view.adapter_kind, 24.0);
                    ui.label(
                        RichText::new(text::ai_participant_title(view))
                            .size(16.0)
                            .strong(),
                    );
                });
                for line in text::ai_participant_lines(view) {
                    ui.weak(line);
                }
            });
        }
    });
}

/// The agent area of the AI CLI profile screen: for each listed agent its handle, kind, icon,
/// folder policy, model and template, with the two forms. The handle, kind and icon are saved
/// without a new approval; the model and folder policy are reviewed first. Every save goes
/// through its dialog.
fn ai_agents(ui: &mut Ui, state: &mut ConfigUi, model: &Model, now: Instant, frame: &mut Frame) {
    if model.ai_agent_saved != state.ai_agent_saved_seen {
        state.ai_agent_saved_seen = model.ai_agent_saved;
        state.ai_agent = None;
        state.ai_model = None;
        state.ai_model_list = None;
        state.ai_icon_path.0.clear();
    }
    let change = can_change(model, now, ConfigScreen::ExecProfiles);
    let locked = model.vm.config_locked();
    let list = &model.config.ai_participants;
    let fresh = same_run(model, list);
    let catalogs = model.config.ai_models.page.as_ref();
    theme::section(ui, text::AI_AGENTS_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.weak(text::AI_AGENTS_NOTE);
        ui.weak(text::AI_ACCESS_LABEL);
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        if locked {
            ui.label(theme::attention(ui, text::CONFIG_LOCKED_NOTE).strong());
        }
        let Some(page) = &list.page else {
            not_read(ui, model, list);
            return;
        };
        if let Some(line) = text::ai_participants_omitted(page.omitted) {
            ui.label(theme::attention(ui, line).strong());
        }
        let items = page.items.as_slice();
        if items.is_empty() {
            ui.weak(text::AI_AGENTS_EMPTY);
            return;
        }
        if let Some(form) = &mut state.ai_agent {
            let close = theme::card(ui, |ui| {
                ai_agent_form(
                    ui,
                    form,
                    &mut state.ai_icon_path,
                    items,
                    model,
                    change,
                    frame,
                )
            });
            if close {
                state.ai_agent = None;
                state.ai_icon_path.0.clear();
            }
        }
        if let Some(form) = &mut state.ai_model {
            let catalog = catalogs.and_then(|c| c.of(form.view.adapter_kind));
            let close = theme::card(ui, |ui| {
                ai_model_form(ui, form, catalog, model, change, frame)
            });
            if close {
                state.ai_model = None;
            }
        }
        if let Some(form) = &mut state.ai_model_list {
            let catalog = catalogs.and_then(|c| c.of(form.view.adapter_kind));
            let close = theme::card(ui, |ui| {
                ai_model_list(ui, form, catalog, model, change, frame)
            });
            if close {
                state.ai_model_list = None;
            }
        }
        ui.add_enabled_ui(fresh, |ui| {
            for (i, view) in items.iter().enumerate() {
                theme::card(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal(|ui| {
                        agent_preview(ui, view.icon.as_ref(), view.adapter_kind, 24.0);
                        ui.label(
                            RichText::new(text::ai_participant_title(view))
                                .size(16.0)
                                .strong(),
                        );
                    });
                    for line in text::ai_participant_lines(view) {
                        ui.weak(line);
                    }
                    // MCP off (a profile from before MCP was on by default): said plainly, with
                    // one click to the usual reviewed change (the owner types the word).
                    if !view.mcp.on {
                        ui.label(theme::attention(ui, text::AI_MCP_OFF_NOTE).strong());
                        let checked = ConfigTarget::ai_mcp_on(view, list.instance);
                        let mcp_on = ui.add_enabled(
                            change && !locked && checked.is_ok(),
                            theme::primary(ui, text::AI_MCP_ON_BUTTON),
                        );
                        if mcp_on.clicked()
                            && let Ok(target) = checked
                        {
                            open(frame, target);
                        }
                    }
                    // The agent browser off: one click to the same reviewed change with MCP
                    // and the browser on (owner decision 2026-12-17); the review lists the
                    // switches it turns on too.
                    // Also while the browser is on but a switch it needs is off: the same
                    // button offers the switches again (a review that lists them).
                    let browser_on = view.mcp.on && view.mcp.browser;
                    let switches_off =
                        admin_view::mcp::browser_switches_off(model.config.mcp.page.as_ref());
                    if browser_on && switches_off {
                        ui.label(theme::attention(ui, text::AI_BROWSER_SWITCHES_OFF));
                    }
                    if (!browser_on || switches_off)
                        && view.adapter_kind != bridge_admin::proto::AiAdapterKind::Generic
                    {
                        let checked = ConfigTarget::ai_browser_on(view, list.instance);
                        let browser_on = ui.add_enabled(
                            change && !locked && checked.is_ok(),
                            theme::button(text::AI_BROWSER_ON_BUTTON),
                        );
                        if browser_on.clicked()
                            && let Ok(target) = checked
                        {
                            open(frame, target);
                        }
                    }
                    // The desktop VM: the same one-step change (MCP, the desktop VM and its
                    // switches, reviewed with 재승인).
                    let desktop_on = view.mcp.on && view.mcp.desktop;
                    let desktop_off =
                        admin_view::mcp::desktop_switches_off(model.config.mcp.page.as_ref());
                    if desktop_on && desktop_off {
                        ui.label(theme::attention(ui, text::AI_DESKTOP_SWITCHES_OFF));
                    }
                    if (!desktop_on || desktop_off)
                        && view.adapter_kind != bridge_admin::proto::AiAdapterKind::Generic
                    {
                        let checked = ConfigTarget::ai_desktop_on(view, list.instance);
                        let desktop_on = ui.add_enabled(
                            change && !locked && checked.is_ok(),
                            theme::button(text::AI_DESKTOP_ON_BUTTON),
                        );
                        if desktop_on.clicked()
                            && let Ok(target) = checked
                        {
                            open(frame, target);
                        }
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        let edit = ui.add(theme::button(text::AI_AGENT_EDIT_BUTTON));
                        let set_model = ui.add(theme::button(text::AI_MODEL_BUTTON));
                        // Optional: detection (a read) and the static model list.
                        let list_step = ui.add(theme::button(text::AI_MODEL_LIST_BUTTON));
                        if i == 0 {
                            frame.probe(Probe::AiAgentEdit, &edit);
                            frame.probe(Probe::AiModelEdit, &set_model);
                            frame.probe(Probe::AiModelList, &list_step);
                        }
                        if list_step.clicked() {
                            let form = ModelListForm::new(view, list.instance);
                            if form.adapter().is_some() {
                                frame.act(UiAction::ConfigRead(ConfigList::McpDetect {
                                    profile_id: view.profile_id.clone(),
                                }));
                            }
                            state.ai_model_list = Some(form);
                        }
                        if edit.clicked() {
                            state.ai_agent = Some(AgentForm::new(view, list.instance));
                            state.ai_icon_path.0.clear();
                        }
                        if set_model.clicked() {
                            state.ai_model = Some(ModelForm::new(view, list.instance));
                        }
                    });
                });
            }
        });
    });
}

/// The handle, kind and icon of one agent. Returns whether the owner closed it.
fn ai_agent_form(
    ui: &mut Ui,
    form: &mut AgentForm,
    icon_path: &mut PathInput,
    all: &[AiParticipantView],
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&format!(
        "에이전트 정보: {}",
        text::ai_participant_title(&form.view)
    )));
    ui.spacing_mut().item_spacing.y = 6.0;
    let locked = model.vm.config_locked();
    theme::row(ui, text::AI_HANDLE_LABEL, |ui| {
        ui.add(
            TextEdit::singleline(&mut form.handle)
                .hint_text(text::AI_HANDLE_HINT)
                .desired_width(260.0),
        );
    });
    theme::row(ui, text::AI_KIND_LABEL, |ui| {
        ui.horizontal_wrapped(|ui| {
            for kind in AiAdapterKind::ALL {
                ui.radio_value(&mut form.kind, *kind, text::ai_kind(*kind));
            }
        });
    });
    theme::row(ui, text::AI_ICON_LABEL, |ui| {
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                agent_preview(ui, form.icon.as_ref(), form.kind, 28.0);
                ui.label(text::ai_icon_text(&icon_shown(form.icon.as_ref())));
            });
            ui.horizontal_wrapped(|ui| {
                for look in agent_icon::PRESET_LOOKS.iter() {
                    let selected = form.icon.as_ref().is_some_and(|i| i.as_str() == look.id);
                    if agent_icon::pick(ui, look.id, 26.0, selected).clicked() {
                        form.set_preset(look.id);
                    }
                }
            });
            if ui.add(theme::button(text::AI_ICON_NONE_BUTTON)).clicked() {
                form.icon = None;
            }
        });
    });
    let other_run = form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let checked = ConfigTarget::ai_agent_set(form, all);
    if !form.changed() {
        ui.weak(text::AI_AGENT_UNCHANGED);
    } else if let Err(problems) = &checked {
        for p in problems {
            ui.label(theme::attention(ui, format!("▲ {p}")));
        }
    }
    let mut close = false;
    ui.horizontal(|ui| {
        let ready = change && !locked && !other_run && checked.is_ok();
        if ui
            .add_enabled(ready, theme::primary(ui, text::AI_AGENT_SAVE_BUTTON))
            .clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
        if ui.add(theme::button("닫기")).clicked() {
            close = true;
        }
    });
    // A PNG file: its own dialog. The path is only in this field, never printed.
    ui.add_space(4.0);
    theme::row(ui, text::AI_ICON_PATH_LABEL, |ui| {
        ui.add(
            TextEdit::singleline(&mut icon_path.0)
                .hint_text(if cfg!(windows) {
                    r"D:\icons\agent.png"
                } else {
                    "/home/me/agent.png"
                })
                .desired_width(360.0),
        );
        let kind = Pick::File {
            name: "PNG 그림",
            exts: &["png"],
        };
        browse(ui, "icon", &mut icon_path.0, kind);
    });
    ui.weak(text::AI_ICON_FILE_RULES);
    let file = ConfigTarget::ai_icon_file(&form.view, &icon_path.0, form.listed_in);
    if let (Err(problem), false) = (&file, icon_path.0.trim().is_empty()) {
        ui.label(theme::attention(ui, format!("▲ {problem}")));
    }
    if ui
        .add_enabled(
            change && !locked && !other_run && file.is_ok(),
            theme::button(text::AI_ICON_APPLY_BUTTON),
        )
        .clicked()
        && let Ok(target) = file
    {
        open(frame, target);
    }
    close
}

/// The "MCP 연결과 모델 목록" step of one agent: the version detection (a read, nothing run),
/// the static suggestion list of its kind (not from the CLI, unverified) and a free field, and
/// the chosen default model saved like the model form (reviewed). Returns whether it was closed.
fn ai_model_list(
    ui: &mut Ui,
    form: &mut ModelListForm,
    catalog: Option<&AiModelCatalog>,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&format!(
        "{}: {}",
        text::AI_MODEL_LIST_TITLE,
        text::ai_participant_title(&form.view)
    )));
    ui.spacing_mut().item_spacing.y = 6.0;
    for note in text::AI_MODEL_LIST_NOTES {
        ui.weak(note);
    }
    let locked = model.vm.config_locked();
    // The detection: only the answer about this agent.
    let detect = &model.config.mcp_detect;
    match form.adapter() {
        None => {
            ui.weak(text::AI_MODEL_LIST_NO_ADAPTER);
        }
        Some(_) => {
            if let Some(problem) = &detect.problem {
                ui.label(theme::attention(ui, problem));
            }
            match detect
                .page
                .as_ref()
                .filter(|d| d.profile_id == form.view.profile_id)
            {
                Some(d) => {
                    for line in text::mcp_detected_lines(d) {
                        if line.starts_with('▲') {
                            ui.label(theme::attention(ui, line));
                        } else {
                            ui.weak(line);
                        }
                    }
                }
                None if detect.waiting => {
                    ui.weak(text::CONFIG_LOADING);
                }
                None => {}
            }
            if ui
                .add_enabled(
                    !detect.waiting,
                    theme::button(text::AI_MODEL_LIST_DETECT_AGAIN),
                )
                .clicked()
            {
                frame.act(UiAction::ConfigRead(ConfigList::McpDetect {
                    profile_id: form.view.profile_id.clone(),
                }));
            }
        }
    }
    // The static list of this kind, if Bridge has one; the free field always.
    let names = form.suggestions(catalog);
    if !names.is_empty() {
        theme::row(ui, text::AI_MODEL_LIST_PICK, |ui| {
            ui.horizontal_wrapped(|ui| {
                for name in names {
                    let selected = form.typed == name.as_str();
                    if ui
                        .selectable_label(selected, text::safe_name(name.as_str()))
                        .clicked()
                    {
                        form.pick(name);
                    }
                }
            });
        });
    }
    theme::row(ui, text::AI_MODEL_LIST_FREE, |ui| {
        ui.add(
            TextEdit::singleline(&mut form.typed)
                .hint_text(text::AI_MODEL_HINT)
                .desired_width(260.0),
        );
    });
    if let Some(c) = catalog {
        for line in text::ai_catalog_lines(c) {
            if line.starts_with('▲') {
                ui.label(theme::attention(ui, line));
            } else {
                ui.weak(line);
            }
        }
    }
    let checked = ConfigTarget::ai_model_default(form);
    if let Err(problems) = &checked {
        for p in problems {
            if p == text::AI_MODEL_UNCHANGED {
                ui.weak(p.as_str());
            } else {
                ui.label(theme::attention(ui, format!("▲ {p}")));
            }
        }
    }
    let other_run = form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        let ready = change && !locked && !other_run && checked.is_ok();
        let save = ui.add_enabled(ready, theme::primary(ui, text::AI_MODEL_LIST_SAVE));
        frame.probe(Probe::AiModelListSave, &save);
        if save.clicked()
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

/// The folder policy, model and template of one agent. Returns whether the owner closed it.
fn ai_model_form(
    ui: &mut Ui,
    form: &mut ModelForm,
    catalog: Option<&AiModelCatalog>,
    model: &Model,
    change: bool,
    frame: &mut Frame,
) -> bool {
    ui.label(theme::section_title(&format!(
        "{}: {}",
        text::AI_MODEL_TITLE,
        text::ai_participant_title(&form.view)
    )));
    ui.spacing_mut().item_spacing.y = 6.0;
    let locked = model.vm.config_locked();
    theme::row(ui, text::AI_CWD_LABEL, |ui| {
        ui.vertical(|ui| {
            for policy in [AiCwdPolicy::Choices, AiCwdPolicy::Root] {
                ui.radio_value(&mut form.cwd_policy, policy, text::ai_cwd_policy(policy));
            }
        });
    });
    theme::row(ui, text::AI_MODEL_LABEL, |ui| {
        ui.add(
            TextEdit::singleline(&mut form.model)
                .hint_text(text::AI_MODEL_HINT)
                .desired_width(260.0),
        );
    });
    // Suggestions, if Bridge has any (it has none that were checked against a real CLI).
    if let Some(c) = catalog
        && !c.suggested_models.as_slice().is_empty()
    {
        ui.horizontal_wrapped(|ui| {
            for name in c.suggested_models.as_slice() {
                if ui
                    .add(theme::button(text::safe_name(name.as_str())))
                    .clicked()
                {
                    form.model = name.as_str().to_owned();
                }
            }
        });
    }
    ui.weak(text::AI_MODEL_NOTE);
    // MCP: on or off (there is no read-only mode since 2026-12-10).
    let on = ui.checkbox(&mut form.mcp_on, text::AI_MCP_ON_LABEL);
    frame.probe(Probe::AiMcpOn, &on);
    ui.weak(text::AI_MCP_NOTE);
    // The agent browser (owner decision 2026-12-17): one box; the daemon's review lists the
    // switches it also turns on. Only with MCP on, for a CLI agent.
    if !form.mcp_on {
        form.browser_on = false;
        form.desktop_on = false;
    }
    let allowed = form.browser_allowed();
    ui.add_enabled(
        allowed,
        Checkbox::new(&mut form.browser_on, text::AI_BROWSER_ON_LABEL),
    );
    ui.weak(text::AI_BROWSER_NOTE);
    ui.add_enabled(
        allowed,
        Checkbox::new(&mut form.desktop_on, text::AI_DESKTOP_ON_LABEL),
    );
    ui.weak(text::AI_DESKTOP_NOTE);
    if form.args_editable() {
        lines_input(ui, text::AI_ARGS_GENERIC_LABEL, &mut form.args, 4);
    } else {
        ui.label(text::AI_ARGS_DEFAULT_LABEL);
        let shown = text::ai_model_args_text(
            catalog
                .and_then(|c| c.default_model_args.as_ref())
                .map(|a| a.as_slice()),
        );
        ui.label(RichText::new(shown).monospace());
        ui.weak(text::AI_ARGS_KEPT_NOTE);
    }
    match catalog {
        Some(c) => {
            for line in text::ai_catalog_lines(c) {
                if line.starts_with('▲') {
                    ui.label(theme::attention(ui, line));
                } else {
                    ui.weak(line);
                }
            }
        }
        None => {
            ui.weak(text::CONFIG_LOADING);
        }
    }
    // Asking the CLI itself for its models is not connected yet: never run automatically.
    ui.add_enabled(false, theme::button(text::AI_CATALOG_REFRESH_BUTTON))
        .on_disabled_hover_text(text::AI_CATALOG_REFRESH_WHY);
    ui.weak(text::AI_CATALOG_REFRESH_WHY);
    let checked = ConfigTarget::ai_model_set(form);
    if let Err(problems) = &checked {
        for p in problems {
            if p == text::AI_MODEL_UNCHANGED {
                ui.weak(p.as_str());
            } else {
                ui.label(theme::attention(ui, format!("▲ {p}")));
            }
        }
    }
    let other_run = form.listed_in != model.vm.last_state().map(|l| l.instance_id);
    if other_run {
        ui.label(theme::attention(ui, text::CONFIG_OTHER_RUN).strong());
    }
    let mut close = false;
    ui.horizontal(|ui| {
        let ready = change && !locked && !other_run && checked.is_ok();
        if ui
            .add_enabled(ready, theme::primary(ui, text::AI_MODEL_BUTTON))
            .clicked()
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
