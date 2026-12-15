//! The "저장된 로그인" screen (design `agent-browser.md` step 5): the agent browser's saved
//! logins, added, edited and removed on the PC only, and the phone approvals that remember them.
//!
//! What the owner types in the form (a name, origins, agents) is checked here with the same
//! origin rules as the daemon (`bridge_browser::origin`): https only, `*.domain` for subdomains
//! and never for a public suffix. A host with punycode labels is shown in both forms, with a
//! stronger warning when its scripts look mixed. The user name and the password are never in the
//! form: they are typed masked in the dialog ([`crate::config::Expect::SiteSecret`]), kept only
//! in its wiped buffers, and sent once. The PC never shows a stored value.

use bridge_admin::proto::{
    BROWSER_SITE_AGENTS_MAX, BROWSER_SITE_ORIGINS_MAX, BrowserApprovalView, BrowserSiteView,
    ExecProfileId, SiteLabel, SiteOrigin,
};
use bridge_browser::origin::{HostWarning, Origin, Scheme, SitePattern, host_warning};

/// What the owner typed in the form (no value: those are typed in the dialog).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteForm {
    pub label: String,
    /// One origin per line: `https://login.example.com` or `https://*.example.com`.
    pub origins: String,
    /// One origin per line, allowed after a fill (an identity provider, a CDN).
    pub also_allow: String,
    pub agents: Vec<ExecProfileId>,
    pub headed: bool,
    /// The owner checked that the site's terms allow an automated login.
    pub tos_checked: bool,
}

impl SiteForm {
    /// The form of a listed site, to edit it.
    pub fn of(view: &BrowserSiteView) -> Self {
        let lines = |v: &[SiteOrigin]| {
            v.iter()
                .map(|o| o.as_str().to_owned())
                .collect::<Vec<_>>()
                .join("\n")
        };
        SiteForm {
            label: view.label.as_str().to_owned(),
            origins: lines(view.origins.as_slice()),
            also_allow: lines(view.also_allow_origins.as_slice()),
            agents: view.allowed_agents.as_slice().to_vec(),
            headed: view.headed,
            tos_checked: false,
        }
    }
}

/// A form that passes the rules: what is sent, and what the dialog shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDraft {
    pub label: SiteLabel,
    /// Normalised (ASCII, punycode).
    pub origins: Vec<SiteOrigin>,
    pub also_allow: Vec<SiteOrigin>,
    pub agents: Vec<ExecProfileId>,
    pub headed: bool,
    /// One line per origin: the ASCII form, and the Unicode form next to it where it differs.
    pub shown: Vec<String>,
    pub warnings: Vec<String>,
}

fn non_empty_lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines().map(str::trim).filter(|l| !l.is_empty())
}

fn warning_of(o: &Origin, ascii: &str) -> Option<String> {
    match host_warning(o.host())? {
        HostWarning::Punycode { unicode } => Some(format!(
            "{ascii}: 국제화 도메인입니다({unicode}). 철자가 맞는지 확인하세요."
        )),
        HostWarning::MixedScript { unicode } => Some(format!(
            "{ascii}: 여러 문자 체계가 섞인 주소입니다({unicode}). 비슷하게 생긴 가짜 주소일 수 있습니다."
        )),
    }
}

/// The form, checked. `Err`: every problem, in the form's order.
pub fn check(form: &SiteForm) -> Result<SiteDraft, Vec<String>> {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let label = form.label.trim();
    let label = match SiteLabel::new(label.to_owned()) {
        Ok(l) if bridge_rooms::browser_cred::label_ok(label) => Some(l),
        _ => {
            problems.push(
                "이름은 1~128바이트이고 제어 문자나 보이지 않는 문자가 없어야 합니다.".to_owned(),
            );
            None
        }
    };
    let mut origins = Vec::new();
    let mut shown = Vec::new();
    for line in non_empty_lines(&form.origins) {
        match SitePattern::parse(line) {
            Ok(p) => {
                let ascii = p.to_string();
                if origins.iter().any(|o: &SiteOrigin| o.as_str() == ascii) {
                    problems.push(format!("{ascii}: 두 번 적었습니다."));
                    continue;
                }
                let unicode = p.unicode_display();
                shown.push(if unicode == ascii {
                    ascii.clone()
                } else {
                    format!("{ascii} ({unicode})")
                });
                if p.is_wildcard() {
                    warnings.push(format!(
                        "{ascii}: 이 도메인의 모든 하위 도메인에 입력됩니다(도메인 자체는 제외)."
                    ));
                }
                if let Some(w) = warning_of(p.origin(), &ascii) {
                    warnings.push(w);
                }
                match SiteOrigin::new(ascii) {
                    Ok(o) => origins.push(o),
                    Err(_) => problems.push(format!("{line}: 너무 깁니다.")),
                }
            }
            Err(e) => problems.push(format!("{line}: {}", origin_problem(&e))),
        }
    }
    if origins.is_empty() && problems.is_empty() {
        problems.push("주소를 하나 이상 적으세요(https://로 시작).".to_owned());
    }
    if origins.len() > BROWSER_SITE_ORIGINS_MAX {
        problems.push(format!("주소는 {BROWSER_SITE_ORIGINS_MAX}개까지입니다."));
    }
    let mut also_allow = Vec::new();
    for line in non_empty_lines(&form.also_allow) {
        match Origin::of_page(line) {
            Ok(o) if o.scheme() == Scheme::Https => {
                let ascii = o.to_string();
                if let Some(w) = warning_of(&o, &ascii) {
                    warnings.push(w);
                }
                match SiteOrigin::new(ascii) {
                    Ok(s) if !also_allow.contains(&s) => also_allow.push(s),
                    Ok(_) => problems.push(format!("{line}: 두 번 적었습니다.")),
                    Err(_) => problems.push(format!("{line}: 너무 깁니다.")),
                }
            }
            _ => problems.push(format!(
                "{line}: 입력 뒤 허용할 주소는 https:// 주소 하나씩이어야 합니다(와일드카드 없음)."
            )),
        }
    }
    if also_allow.len() > BROWSER_SITE_ORIGINS_MAX {
        problems.push(format!(
            "입력 뒤 허용할 주소는 {BROWSER_SITE_ORIGINS_MAX}개까지입니다."
        ));
    }
    if form.agents.is_empty() {
        problems.push("이 로그인을 쓸 에이전트를 하나 이상 고르세요.".to_owned());
    }
    if form.agents.len() > BROWSER_SITE_AGENTS_MAX {
        problems.push(format!("에이전트는 {BROWSER_SITE_AGENTS_MAX}개까지입니다."));
    }
    if !form.tos_checked {
        problems
            .push("이 사이트의 약관이 자동 로그인을 허용하는지 확인하고 체크하세요.".to_owned());
    }
    match label {
        Some(label) if problems.is_empty() => Ok(SiteDraft {
            label,
            origins,
            also_allow,
            agents: form.agents.clone(),
            headed: form.headed,
            shown,
            warnings,
        }),
        _ => Err(problems),
    }
}

fn origin_problem(e: &bridge_browser::origin::OriginError) -> &'static str {
    use bridge_browser::origin::OriginError as E;
    match e {
        E::NotHttps => "https:// 주소만 저장할 수 있습니다.",
        E::PublicSuffixWildcard => {
            "공개 접미사(.com, .co.kr 같은 곳)에는 와일드카드를 쓸 수 없습니다."
        }
        E::BadWildcard => {
            "와일드카드는 맨 앞의 *. 하나만 쓸 수 있습니다(예: https://*.example.com)."
        }
        E::QueryOrFragment => "주소에 ?나 #을 넣을 수 없습니다.",
        E::TooLong => "주소가 너무 깁니다.",
        _ => "주소를 읽을 수 없습니다(https://호스트[:포트] 형식).",
    }
}

/// The dialog's lines for saving `draft` (an edit: `old` is the listed site).
/// `agent_names`: what to show for each of `draft.agents` (the same order).
pub fn save_lines(
    draft: &SiteDraft,
    old: Option<&BrowserSiteView>,
    agent_names: &[String],
) -> Vec<String> {
    let mut out = vec![format!(
        "이름: {}",
        crate::text::safe_name(draft.label.as_str())
    )];
    out.push("주소(이 주소의 로그인 칸에만 입력):".to_owned());
    out.extend(draft.shown.iter().map(|l| format!("  {l}")));
    if !draft.also_allow.is_empty() {
        out.push("입력 뒤에도 열 수 있는 주소:".to_owned());
        out.extend(draft.also_allow.iter().map(|o| format!("  {}", o.as_str())));
    }
    out.push(format!(
        "쓸 수 있는 에이전트: {}",
        draft
            .agents
            .iter()
            .enumerate()
            .map(|(i, a)| agent_names
                .get(i)
                .map_or_else(|| a.as_str().to_owned(), |n| crate::text::safe_name(n)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if draft.headed {
        out.push("이 사이트는 창을 띄워 엽니다(headed).".to_owned());
    }
    if let Some(old) = old {
        out.push(format!("판 {} → {}", old.revision, old.revision + 1));
        out.push(
            "주소나 에이전트를 바꾸면 기억된 휴대폰 승인은 취소되고 다음에 다시 승인해야 합니다."
                .to_owned(),
        );
    } else {
        out.push("처음 쓸 때 휴대폰에서 승인해야 합니다(최대 30일 기억).".to_owned());
    }
    out.push(
        "사용자 이름과 비밀번호는 PC에서도 다시 보이지 않고, 백업에도 들어가지 않습니다."
            .to_owned(),
    );
    out
}

pub fn remove_lines(view: &BrowserSiteView) -> Vec<String> {
    vec![
        format!(
            "로그인 삭제: {} ({})",
            crate::text::safe_name(view.label.as_str()),
            view.site_id.as_str()
        ),
        "저장된 사용자 이름·비밀번호와 이 로그인의 휴대폰 승인이 함께 지워집니다.".to_owned(),
    ]
}

pub fn revoke_lines(view: &BrowserApprovalView) -> Vec<String> {
    vec![
        format!(
            "승인 취소: {} (사이트 {}, 에이전트 {})",
            view.approval_id.as_str(),
            view.site_id.as_str(),
            view.agent_id.as_str()
        ),
        "다음에 이 에이전트가 로그인하려면 휴대폰에서 다시 승인해야 합니다.".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(origins: &str) -> SiteForm {
        SiteForm {
            label: "Bank".into(),
            origins: origins.into(),
            also_allow: String::new(),
            agents: vec![ExecProfileId::new("exec-0123456789abcdef0123456789abcdef").unwrap()],
            headed: false,
            tos_checked: true,
        }
    }

    #[test]
    fn origins_follow_the_daemon_rules() {
        let d = check(&form(
            "https://Login.Example.com/path\nhttps://*.id.example.net",
        ))
        .unwrap();
        let o: Vec<_> = d.origins.iter().map(|o| o.as_str()).collect();
        assert_eq!(o, ["https://login.example.com", "https://*.id.example.net"]);
        assert!(d.warnings.iter().any(|w| w.contains("하위 도메인")));
        for bad in [
            "http://login.example.com",
            "https://*.com",
            "https://*.co.kr",
            "https://a.*.example.com",
            "https://x.example.com/?q=1",
            "",
        ] {
            assert!(check(&form(bad)).is_err(), "{bad}");
        }
        let mut no_tos = form("https://a.example");
        no_tos.tos_checked = false;
        assert!(check(&no_tos).is_err());
    }

    #[test]
    fn punycode_is_shown_in_both_forms_with_a_warning() {
        let d = check(&form("https://bänk.example")).unwrap();
        assert_eq!(d.origins[0].as_str(), "https://xn--bnk-qla.example");
        assert_eq!(
            d.shown[0],
            "https://xn--bnk-qla.example (https://bänk.example)"
        );
        assert!(d.warnings.iter().any(|w| w.contains("국제화")));
        // Latin with a Cyrillic "а": a look-alike.
        let d = check(&form("https://b\u{430}nk.example")).unwrap();
        assert!(
            d.warnings.iter().any(|w| w.contains("가짜")),
            "{:?}",
            d.warnings
        );
    }
}
