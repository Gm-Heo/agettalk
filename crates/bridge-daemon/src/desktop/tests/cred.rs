//! `desktop_list_sites` and `desktop_fill_credential` with a fake helper, a fake guest program and
//! a fake saved-login backend: what goes to the guest, what the agent and the audit get, the
//! masking afterwards, and that nothing is ever typed another way.

use bridge_browser::origin::{Origin, SitePattern};
use bridge_vm::guest_proto::{
    CredKind, ExecState, FillRefusal, GuestErrorCode, GuestRequest, GuestResponse,
};
use zeroize::Zeroizing;

use super::*;
use crate::browser::cred::{
    CredBackend, CredRefusal, FillPlan, FillResult, SiteSummary,
};
use crate::browser::engine::BoxFut;
use crate::mcp::browser_tools::CredField;

const SITE: &str = "site-00112233445566778899aabbccddeeff";
const USER: &str = "owner.name@example.com";
const SECRET: &str = "Pw-7781-zebra";

#[derive(Default)]
struct FakeCred {
    refuse: Mutex<Option<CredRefusal>>,
    audits: Mutex<Vec<String>>,
}

impl CredBackend for FakeCred {
    fn list(&self, _c: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
        // The browser's list: never asked by the VM's tools.
        Box::pin(std::future::ready(Err(CredRefusal::Unavailable)))
    }
    fn prepare(
        &self,
        _c: Arc<Binding>,
        _site: String,
        _field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
        Box::pin(std::future::ready(Err(CredRefusal::Unavailable)))
    }
    fn finished(&self, _c: &Binding, _r: FillResult<'_>) {
        self.audits.lock().unwrap().push("browser".into());
    }
    fn list_vm(&self, _c: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
        Box::pin(std::future::ready(Ok(vec![SiteSummary {
            id: SITE.into(),
            label: "Google".into(),
            origins: vec!["https://accounts.google.com".into()],
        }])))
    }
    fn prepare_vm(
        &self,
        _c: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
        let refuse = *self.refuse.lock().unwrap();
        Box::pin(async move {
            if let Some(r) = refuse {
                return Err(r);
            }
            if site != SITE {
                return Err(CredRefusal::UnknownSite);
            }
            let value = match field {
                CredField::Username => USER,
                CredField::Password => SECRET,
            };
            Ok(FillPlan {
                site_id: site,
                sites: vec![SitePattern::parse("https://accounts.google.com").unwrap()],
                also_allow: vec![Origin::of_page("https://accounts.youtube.com/").unwrap()],
                http_ok: false,
                value: Zeroizing::new(value.into()),
                secrets: vec![Zeroizing::new(USER.into()), Zeroizing::new(SECRET.into())],
            })
        })
    }
    fn finished_vm(&self, _c: &Binding, r: FillResult<'_>) {
        self.audits.lock().unwrap().push(format!(
            "site={} field={} origin={} ok={}",
            r.site_id,
            r.field.as_str(),
            r.origin.unwrap_or("-"),
            r.refused.unwrap_or("1")
        ));
    }
}

fn answer(r: GuestResponse) -> Result<Response, CallError> {
    Ok(Response::Guest {
        body: serde_json::to_string(&r).unwrap(),
    })
}

/// A fake helper whose guest program answers `cred.fill` with `fill` and echoes `exec.start`'s
/// command as its output.
fn with_guest(fill: GuestResponse) -> Arc<Fake> {
    let fake = Arc::new(Fake::default());
    fake.version.store(4, Ordering::SeqCst);
    *fake.guest.lock().unwrap() = Some(Arc::new(move |req: &GuestRequest| match req {
        GuestRequest::CredFill { .. } => answer(fill.clone()),
        GuestRequest::ExecStart { command, .. } => answer(GuestResponse::Exec(ExecState {
            job_id: 1,
            running: false,
            exit_code: Some(0),
            output: command.clone(),
            next: 1,
            dropped: false,
        })),
        _ => answer(GuestResponse::Done {}),
    }));
    fake
}

fn manager(fake: &Arc<Fake>) -> (Arc<DesktopManager>, Arc<FakeCred>) {
    let m = DesktopManager::new(fake.clone());
    let cred = Arc::new(FakeCred::default());
    m.set_cred_backend(cred.clone());
    (m, cred)
}

fn fill(field: CredField) -> DesktopCall {
    DesktopCall::FillCredential {
        site: SITE.into(),
        field,
    }
}

fn fills(f: &Fake) -> Vec<GuestRequest> {
    f.seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|r| match r {
            Request::Guest { body } => serde_json::from_str(body).ok(),
            _ => None,
        })
        .filter(|g| matches!(g, GuestRequest::CredFill { .. }))
        .collect()
}

fn shows(o: &ToolOutcome, value: &str) -> bool {
    o.text.contains(value) || o.structured.as_ref().is_some_and(|s| s.to_string().contains(value))
}

#[tokio::test]
async fn a_saved_login_is_typed_by_the_guest_and_never_shown() {
    let fake = with_guest(GuestResponse::Filled {
        origin: "https://accounts.google.com".into(),
    });
    let (m, cred) = manager(&fake);
    let a = caller("lane-a", "agent-a");
    let o = run(&m, &a, fill(CredField::Username)).await;
    assert!(!o.is_error, "{o:?}");
    let o2 = run(&m, &a, fill(CredField::Password)).await;
    assert!(!o2.is_error, "{o2:?}");
    for o in [&o, &o2] {
        assert!(!shows(o, SECRET) && !shows(o, USER), "{o:?}");
        assert!(o.text.contains("Enter"), "{}", o.text);
    }
    // The guest got the value, the field and the site's own entry (not its extra origins).
    let sent = fills(&fake);
    assert_eq!(sent.len(), 2);
    match &sent[1] {
        GuestRequest::CredFill {
            field,
            sites,
            value,
        } => {
            assert_eq!(*field, CredKind::Password);
            assert_eq!(sites, &vec!["https://accounts.google.com".to_owned()]);
            assert_eq!(value.expose(), SECRET);
        }
        other => panic!("{other:?}"),
    }
    // Nothing went to the VM keyboard; the overlay says only that something was done.
    assert!(fake.inputs().is_empty());
    assert!(m.lock().action_pending);
    assert_eq!(
        *cred.audits.lock().unwrap(),
        vec![
            format!("site={SITE} field=username origin=https://accounts.google.com ok=1"),
            format!("site={SITE} field=password origin=https://accounts.google.com ok=1"),
        ]
    );
    // The lease is the caller's, as for any VM call.
    assert_eq!(
        m.holder_for_test(),
        Some(("lane-a".to_owned(), "agent-a".to_owned()))
    );
    // From now on, every text from the VM has the site's values masked.
    let run_cmd = DesktopCall::Guest(GuestRequest::ExecStart {
        command: format!("echo {SECRET} {USER} {}", SECRET.to_uppercase()),
        shell: bridge_vm::guest_proto::Shell::Cmd,
        args: Vec::new(),
        cwd: None,
        wait_ms: 100,
    });
    let o = run(&m, &a, run_cmd).await;
    assert!(!o.is_error, "{o:?}");
    assert!(!o.text.contains(SECRET) && !o.text.contains(USER), "{}", o.text);
    assert!(!o.text.contains(&SECRET.to_uppercase()), "{}", o.text);
    assert!(o.text.contains(bridge_browser::redact::MASK), "{}", o.text);
}

#[tokio::test]
async fn the_guests_refusals_have_their_own_codes() {
    for (r, want) in [
        (FillRefusal::NotBrowser, "desktop.cred_not_browser"),
        (FillRefusal::NoFocus, "desktop.cred_no_focus"),
        (FillRefusal::NotInPage, "desktop.cred_not_in_page"),
        (FillRefusal::NotHttps, "desktop.cred_not_https"),
        (FillRefusal::WrongSite, "desktop.cred_wrong_site"),
        (FillRefusal::WrongField, "desktop.cred_wrong_field"),
        (FillRefusal::FocusMoved, "desktop.cred_focus_moved"),
    ] {
        let fake = with_guest(GuestResponse::FillRefused { reason: r });
        let (m, cred) = manager(&fake);
        let o = run(&m, &caller("lane-a", "agent-a"), fill(CredField::Password)).await;
        assert_eq!(code(&o), Some(want), "{o:?}");
        assert!(!shows(&o, SECRET));
        assert!(!m.lock().action_pending, "nothing was filled");
        assert_eq!(
            *cred.audits.lock().unwrap(),
            vec![format!("site={SITE} field=password origin=- ok={want}")]
        );
    }
    // Every refusal of the protocol is covered.
    assert_eq!(FillRefusal::ALL.len(), 7);
}

/// An old program, an old helper, no program, a VM that is off: refused, never the VM keyboard.
#[tokio::test]
async fn no_other_way_to_type_it() {
    let a = caller("lane-a", "agent-a");
    // A program of protocol 1 does not know `cred.fill`.
    let fake = with_guest(GuestResponse::Error {
        code: GuestErrorCode::Unsupported,
        message: "this guest program version does not know the operation".into(),
    });
    let (m, cred) = manager(&fake);
    let o = run(&m, &a, fill(CredField::Password)).await;
    assert_eq!(code(&o), Some("desktop.guest_outdated"));
    assert!(o.text.contains("Never type the password yourself"), "{}", o.text);
    assert!(fake.inputs().is_empty());
    assert_eq!(
        *cred.audits.lock().unwrap(),
        vec![format!("site={SITE} field=password origin=- ok=desktop.guest_outdated")]
    );

    // A helper older than protocol 3 (no guest relay).
    let fake = Arc::new(Fake::default());
    let (m, _) = manager(&fake);
    let o = run(&m, &a, fill(CredField::Password)).await;
    assert_eq!(code(&o), Some("desktop.helper_outdated"));
    assert!(fake.inputs().is_empty());

    // The VM is off: it is started, nothing is typed.
    let fake = with_guest(GuestResponse::Filled {
        origin: "https://accounts.google.com".into(),
    });
    fake.off.store(true, Ordering::SeqCst);
    let (m, _) = manager(&fake);
    let o = run(&m, &a, fill(CredField::Password)).await;
    assert_eq!(code(&o), Some("desktop.starting"), "{o:?}");
    assert!(fake.inputs().is_empty());
    assert!(!m.lock().action_pending);
}

#[tokio::test]
async fn the_backend_decides_before_the_vm_is_touched() {
    let a = caller("lane-a", "agent-a");
    for (r, want, audited) in [
        (CredRefusal::Off, "feature.disabled", true),
        (CredRefusal::Locked, "emergency.locked", true),
        (CredRefusal::Unavailable, "browser.cred_unavailable", true),
        (CredRefusal::UnknownSite, "browser.cred_unknown_site", false),
    ] {
        let fake = with_guest(GuestResponse::Filled {
            origin: "https://accounts.google.com".into(),
        });
        let (m, cred) = manager(&fake);
        *cred.refuse.lock().unwrap() = Some(r);
        let o = run(&m, &a, fill(CredField::Username)).await;
        assert_eq!(code(&o), Some(want));
        assert!(fake.seen.lock().unwrap().is_empty(), "the VM was not asked");
        assert_eq!(m.holder_for_test(), None, "no lease taken");
        assert_eq!(cred.audits.lock().unwrap().len(), usize::from(audited));
    }
    // Another agent holds the VM: refused, audited, nothing sent.
    let fake = with_guest(GuestResponse::Filled {
        origin: "https://accounts.google.com".into(),
    });
    let (m, cred) = manager(&fake);
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    let o = run(&m, &caller("lane-b", "agent-b"), fill(CredField::Username)).await;
    assert_eq!(code(&o), Some("desktop.busy"));
    assert!(fills(&fake).is_empty());
    assert_eq!(
        *cred.audits.lock().unwrap(),
        vec![format!("site={SITE} field=username origin=- ok=desktop.busy")]
    );
    // No backend: no site.
    let m = DesktopManager::new(fake.clone());
    let o = run(&m, &a, fill(CredField::Username)).await;
    assert_eq!(code(&o), Some("browser.cred_unknown_site"));
}

#[tokio::test]
async fn the_list_has_ids_names_and_origins_only() {
    let fake = with_guest(GuestResponse::Done {});
    let (m, _) = manager(&fake);
    let o = run(&m, &caller("lane-a", "agent-a"), DesktopCall::ListSites).await;
    assert!(!o.is_error);
    assert!(o.text.contains(SITE) && o.text.contains("https://accounts.google.com"));
    assert!(!shows(&o, USER) && !shows(&o, SECRET));
    assert_eq!(o.structured.as_ref().unwrap()["sites"][0]["id"], SITE);
    assert!(fake.seen.lock().unwrap().is_empty(), "the VM is not used");
    let m = DesktopManager::new(fake.clone());
    let o = run(&m, &caller("lane-a", "agent-a"), DesktopCall::ListSites).await;
    assert_eq!(o.structured, Some(json!({"sites": []})));
}

/// A user name that is also a field name or a tag (`name`, `id`, `edit`, `page`) is masked in
/// the texts only: the answer stays readable and its keys, tag and closed enums stay.
#[test]
fn masking_touches_texts_only() {
    use bridge_vm::guest_proto::{Link, Page, Rect, UiNode, UiTree, WindowInfo, WindowState};
    let mut r = bridge_browser::redact::Redactor::new();
    for s in ["name", "id", "edit", "page", "normal"] {
        r.add_secret(s);
    }
    let mask = bridge_browser::redact::MASK;
    let tree = GuestResponse::Tree(UiTree {
        nodes: vec![UiNode {
            node: "e1".into(),
            depth: 0,
            role: "edit".into(),
            name: "user name".into(),
            value: Some("name".into()),
            states: vec!["focused".into()],
            rect: Some(Rect::default()),
        }],
        truncated: false,
    });
    match super::super::cred::mask_response(&r, tree) {
        GuestResponse::Tree(t) => {
            let n = &t.nodes[0];
            assert_eq!(n.role, mask);
            assert_eq!(n.name, format!("user {mask}"));
            assert_eq!(n.value.as_deref(), Some(mask));
            assert_eq!(n.states, vec!["focused".to_owned()]);
            assert_eq!(n.depth, 0);
        }
        other => panic!("{other:?}"),
    }
    let page = GuestResponse::Page(Page {
        title: "page".into(),
        url: Some("https://a.example/?id=1".into()),
        text: "hi name".into(),
        links: vec![Link {
            name: "id".into(),
            url: "https://b.example/".into(),
        }],
        truncated: false,
    });
    let GuestResponse::Page(p) = super::super::cred::mask_response(&r, page) else {
        panic!("still a page");
    };
    assert_eq!(p.title, mask);
    assert_eq!(p.text, format!("hi {mask}"));
    assert_eq!(p.links[0].name, mask);
    assert!(!p.url.unwrap().contains("id="));
    // A closed enum whose word is a value stays (`normal`), the window's texts are masked.
    let w = GuestResponse::Windows {
        windows: vec![WindowInfo {
            id: 7,
            title: "name - Notepad".into(),
            process: "notepad.exe".into(),
            pid: 1,
            rect: Rect::default(),
            state: WindowState::Normal,
            focused: true,
        }],
    };
    let GuestResponse::Windows { windows } = super::super::cred::mask_response(&r, w) else {
        panic!("still windows");
    };
    assert_eq!(windows[0].state, WindowState::Normal);
    assert_eq!(windows[0].title, format!("{mask} - Notepad"));
    // Errors keep their code; refusals and transfers are untouched.
    let e = GuestResponse::Error {
        code: GuestErrorCode::NotFound,
        message: "no name here".into(),
    };
    assert_eq!(
        super::super::cred::mask_response(&r, e),
        GuestResponse::Error {
            code: GuestErrorCode::NotFound,
            message: format!("no {mask} here"),
        }
    );
    let refused = GuestResponse::FillRefused {
        reason: FillRefusal::WrongField,
    };
    assert_eq!(super::super::cred::mask_response(&r, refused.clone()), refused);
}
