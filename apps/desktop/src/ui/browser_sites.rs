//! The "저장된 로그인" screen (design `agent-browser.md` step 5): the agent browser's saved
//! logins and the remembered phone approvals. Only drawing; the rules and the texts are
//! `admin_view`'s ([`admin_view::browser_site`], `admin_view::text`).
//!
//! The form holds no value: the user name and the password are typed in the dialog's masked
//! fields ([`admin_view::config::Expect::SiteSecret`]), which are new widgets for every dialog
//! and are wiped with it (`config_dialog::forget_fields`). Saving loosens, so it is off during
//! the emergency lock; removing and revoking are not.

use std::time::Instant;

use admin_view::browser_site::{self, SiteForm};
use admin_view::config::{ConfigScreen, ConfigTarget};
use admin_view::text;
use bridge_admin::proto::{BrowserSiteId, ExecProfileId};
use eframe::egui::{Button, RichText, TextEdit, Ui};

use super::config::{can_change, list_head, not_read, notes, open, results, same_run};
use super::{Frame, theme};
use crate::model::Model;

/// The form being filled: a new login (`site` `None`) or a listed one.
#[derive(Debug, Clone, Default)]
pub struct SiteFormUi {
    pub site: Option<BrowserSiteId>,
    pub form: SiteForm,
    pub new_username: bool,
    pub new_password: bool,
}

pub fn draw(
    ui: &mut Ui,
    state: &mut Option<SiteFormUi>,
    model: &Model,
    now: Instant,
    frame: &mut Frame,
) {
    let screen = ConfigScreen::BrowserSites;
    results(ui, model, screen, frame);
    let list = &model.config.browser_sites;
    list_head(ui, list, 0, screen, frame);
    let fresh = same_run(model, list);
    notes(ui, model, screen, fresh || list.page.is_none(), true);
    for note in text::BROWSER_SITES_NOTES {
        theme::caption(ui, note);
    }
    ui.add_space(4.0);
    let Some(page) = &list.page else {
        not_read(ui, model, list);
        return;
    };
    if !page.credentials_on {
        ui.label(theme::attention(ui, text::BROWSER_SITES_OFF).strong());
    }
    let run = list.instance;
    let change = fresh && can_change(model, now, screen);
    let locked = model.vm.config_locked();
    let agents: Vec<(ExecProfileId, String)> = model
        .config
        .ai_participants
        .page
        .as_ref()
        .map(|p| {
            p.items
                .as_slice()
                .iter()
                .map(|a| (a.profile_id.clone(), a.name.as_str().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let name_of = |id: &ExecProfileId| {
        agents
            .iter()
            .find(|(a, _)| a == id)
            .map_or_else(|| id.as_str().to_owned(), |(_, n)| n.clone())
    };
    theme::section(ui, text::BROWSER_SITES_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        if page.sites.as_slice().is_empty() {
            ui.weak(text::BROWSER_SITES_EMPTY);
        }
        for site in page.sites.as_slice() {
            theme::card(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · 판 {}",
                        text::safe_name(site.label.as_str()),
                        site.revision
                    ))
                    .strong(),
                );
                for o in site.origins.as_slice() {
                    ui.weak(format!("주소 {}", o.as_str()));
                }
                for o in site.also_allow_origins.as_slice() {
                    ui.weak(format!("입력 뒤 허용 {}", o.as_str()));
                }
                ui.weak(format!(
                    "에이전트 {}",
                    site.allowed_agents
                        .as_slice()
                        .iter()
                        .map(|a| text::safe_name(&name_of(a)))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                ui.weak(format!(
                    "사용자 이름 {} · 비밀번호 {}{}",
                    if site.has_username {
                        "있음"
                    } else {
                        "없음"
                    },
                    if site.has_password {
                        "있음"
                    } else {
                        "없음"
                    },
                    if site.headed { " · 창 띄움" } else { "" }
                ));
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(change && !locked && state.is_none(), Button::new("수정…"))
                        .clicked()
                    {
                        *state = Some(SiteFormUi {
                            site: Some(site.site_id.clone()),
                            form: SiteForm::of(site),
                            new_username: false,
                            new_password: false,
                        });
                    }
                    if ui.add_enabled(change, Button::new("삭제…")).clicked() {
                        open(frame, ConfigTarget::browser_site_remove(site, run));
                    }
                });
            });
        }
        if state.is_none()
            && ui
                .add_enabled(change && !locked, theme::button("로그인 추가…"))
                .clicked()
        {
            *state = Some(SiteFormUi::default());
        }
    });
    if let Some(f) = state.as_mut() {
        let mut close = false;
        theme::section(
            ui,
            if f.site.is_some() {
                "로그인 수정"
            } else {
                "로그인 추가"
            },
            |ui| {
                ui.label("이름");
                ui.add(TextEdit::singleline(&mut f.form.label).desired_width(360.0));
                ui.label("주소(한 줄에 하나, https://로 시작; *.example.com은 하위 도메인만)");
                ui.add(
                    TextEdit::multiline(&mut f.form.origins)
                        .desired_rows(3)
                        .desired_width(360.0),
                );
                ui.label("입력 뒤에도 열 수 있는 주소(선택, 한 줄에 하나)");
                ui.add(
                    TextEdit::multiline(&mut f.form.also_allow)
                        .desired_rows(2)
                        .desired_width(360.0),
                );
                ui.label("쓸 수 있는 에이전트");
                if agents.is_empty() {
                    ui.weak("AI 채팅 설정에서 에이전트를 먼저 읽어야 합니다.");
                }
                for (id, name) in &agents {
                    let mut on = f.form.agents.contains(id);
                    if ui.checkbox(&mut on, text::safe_name(name)).changed() {
                        if on {
                            f.form.agents.push(id.clone());
                        } else {
                            f.form.agents.retain(|a| a != id);
                        }
                    }
                }
                ui.checkbox(&mut f.form.headed, "창을 띄워 열기(headed)");
                if f.site.is_some() {
                    ui.checkbox(&mut f.new_username, "사용자 이름 새로 입력");
                    ui.checkbox(&mut f.new_password, "비밀번호 새로 입력");
                } else {
                    ui.weak("사용자 이름과 비밀번호는 다음 확인 창에서 가려서 입력합니다.");
                }
                ui.checkbox(
                    &mut f.form.tos_checked,
                    "이 사이트의 약관이 자동 로그인을 허용하는지 확인했습니다",
                );
                let checked = browser_site::check(&f.form);
                if let Err(problems) = &checked {
                    for p in problems {
                        ui.weak(p);
                    }
                }
                if let Ok(d) = &checked {
                    for w in &d.warnings {
                        ui.label(theme::attention(ui, w));
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    let ok = checked.is_ok() && change && !locked;
                    if ui.add_enabled(ok, theme::button("저장…")).clicked()
                        && let Ok(draft) = checked.clone()
                    {
                        let names = draft.agents.iter().map(&name_of).collect();
                        let target = match &f.site {
                            None => Some(ConfigTarget::browser_site_add(draft, names, run)),
                            Some(id) => {
                                page.sites.as_slice().iter().find(|s| s.site_id == *id).map(
                                    |view| {
                                        ConfigTarget::browser_site_edit(
                                            view,
                                            draft,
                                            names,
                                            f.new_username,
                                            f.new_password,
                                            run,
                                        )
                                    },
                                )
                            }
                        };
                        if let Some(t) = target {
                            open(frame, t);
                            close = true;
                        }
                    }
                    if ui.button("닫기").clicked() {
                        close = true;
                    }
                });
            },
        );
        if close {
            *state = None;
        }
    }
    theme::section(ui, text::BROWSER_APPROVALS_TITLE, |ui| {
        if page.approvals.as_slice().is_empty() {
            ui.weak("기억된 승인이 없습니다.");
        }
        for a in page.approvals.as_slice() {
            ui.horizontal_wrapped(|ui| {
                let site = page
                    .sites
                    .as_slice()
                    .iter()
                    .find(|s| s.site_id == a.site_id)
                    .map_or_else(
                        || a.site_id.as_str().to_owned(),
                        |s| text::safe_name(s.label.as_str()),
                    );
                ui.label(format!(
                    "{site} · {} · 만료 {}",
                    text::safe_name(&name_of(&a.agent_id)),
                    text::unix_time(a.expires_at)
                ));
                if ui.add_enabled(change, Button::new("승인 취소…")).clicked() {
                    open(frame, ConfigTarget::browser_approval_revoke(a, run));
                }
            });
        }
    });
}
