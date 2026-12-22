//! `cred.fill`'s decision (no COM, tested everywhere): what UI Automation saw right before
//! typing ([`Probe`], made by `crate::win::uia`) against the request. The caller types only on
//! `Ok`, at once, and never any other way (design `agent-desktop-vm.md` D4).

use bridge_vm::guest_proto::{CredKind, FillRefusal, fill_origin};

/// The browsers whose web pages may get a saved login (exe names, any case).
pub const BROWSERS: &[&str] = &[
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "whale.exe",
    "opera.exe",
    "vivaldi.exe",
    "chromium.exe",
];

/// The UI Automation control types a field may be (`UIA_EditControlTypeId`,
/// `UIA_ComboBoxControlTypeId`: an `<input>` with a suggestion list).
pub const EDIT: i32 = 50004;
pub const COMBO_BOX: i32 = 50003;

/// What UI Automation saw of the foreground window and the focused element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    /// The foreground window's process (exe name); empty if none.
    pub foreground_exe: String,
    /// An element has the keyboard focus and it is inside the foreground window.
    pub focus_in_foreground: bool,
    /// The focused element's control type.
    pub control_type: i32,
    pub is_password: bool,
    pub enabled: bool,
    pub read_only: bool,
    /// The addresses (`ValuePattern` values; empty if none) of every `document` element the
    /// focused element is in, the **nearest first**, the outermost (the browser's own root web
    /// area of the tab) last. Empty when it is in none (the address bar, the browser's own UI).
    /// At most [`MAX_DOCUMENTS`] are kept; more is refused.
    pub documents: Vec<String>,
}

/// More nested documents than this around a field is refused (`notInPage`): nobody's login page.
pub const MAX_DOCUMENTS: usize = 16;

/// Whether the foreground process is a known browser.
pub fn is_browser(exe: &str) -> bool {
    BROWSERS.iter().any(|b| b.eq_ignore_ascii_case(exe))
}

/// `Ok(origin)`: type the value now. The checks go from the window to the field, so the
/// refusal names the first thing that is wrong.
///
/// The page: a web page can make `document` elements of its own (ARIA `role="document"`) and
/// may give them any value, so the nearest document alone proves nothing. The **outermost**
/// one is the tab's root web area, which the browser makes and whose value is the address it
/// loaded (a page can only nest elements inside it). So both the nearest (the frame the field
/// is in: a frame of another site inside the saved site's page is refused) and the outermost
/// must be https and of the site, and any document between them that has a value must be too
/// (a value that names another address is a frame, or a lie). An empty value on the nearest or
/// the outermost is refused (`notHttps`): fail closed.
pub fn decide(p: &Probe, field: CredKind, sites: &[String]) -> Result<String, FillRefusal> {
    if !is_browser(&p.foreground_exe) {
        return Err(FillRefusal::NotBrowser);
    }
    if !p.focus_in_foreground {
        return Err(FillRefusal::NoFocus);
    }
    let (Some(nearest), Some(outermost)) = (p.documents.first(), p.documents.last()) else {
        return Err(FillRefusal::NotInPage);
    };
    if p.documents.len() > MAX_DOCUMENTS {
        return Err(FillRefusal::NotInPage);
    }
    let origin = fill_origin(nearest, sites)?;
    fill_origin(outermost, sites)?;
    let n = p.documents.len();
    let inner = p.documents.get(1..n.saturating_sub(1)).unwrap_or_default();
    for url in inner.iter().filter(|u| !u.is_empty()) {
        fill_origin(url, sites)?;
    }
    let kind_ok = match field {
        CredKind::Password => p.is_password && p.control_type == EDIT,
        CredKind::Username => {
            !p.is_password && (p.control_type == EDIT || p.control_type == COMBO_BOX)
        }
    };
    if !kind_ok || !p.enabled || p.read_only {
        return Err(FillRefusal::WrongField);
    }
    Ok(origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sites() -> Vec<String> {
        vec!["https://accounts.google.com".into()]
    }

    fn pw_field() -> Probe {
        Probe {
            foreground_exe: "msedge.exe".into(),
            focus_in_foreground: true,
            control_type: EDIT,
            is_password: true,
            enabled: true,
            read_only: false,
            documents: vec!["https://accounts.google.com/v3/signin/challenge/pwd".into()],
        }
    }

    #[test]
    fn a_password_goes_only_into_a_password_field_of_the_site() {
        assert_eq!(
            decide(&pw_field(), CredKind::Password, &sites()),
            Ok("https://accounts.google.com".into())
        );
        // A user name never goes into a password field.
        assert_eq!(
            decide(&pw_field(), CredKind::Username, &sites()),
            Err(FillRefusal::WrongField)
        );
        let text = Probe {
            is_password: false,
            ..pw_field()
        };
        assert_eq!(
            decide(&text, CredKind::Password, &sites()),
            Err(FillRefusal::WrongField)
        );
        assert_eq!(
            decide(&text, CredKind::Username, &sites()),
            Ok("https://accounts.google.com".into())
        );
        let combo = Probe {
            control_type: COMBO_BOX,
            ..text.clone()
        };
        assert!(decide(&combo, CredKind::Username, &sites()).is_ok());
        // A password is never typed into a combo box, a button, ...
        let combo_pw = Probe {
            is_password: true,
            ..combo
        };
        assert_eq!(
            decide(&combo_pw, CredKind::Password, &sites()),
            Err(FillRefusal::WrongField)
        );
        let button = Probe {
            control_type: 50000,
            ..text
        };
        assert_eq!(
            decide(&button, CredKind::Username, &sites()),
            Err(FillRefusal::WrongField)
        );
    }

    #[test]
    fn every_check_refuses_on_its_own() {
        let cases = [
            (
                Probe {
                    foreground_exe: "notepad.exe".into(),
                    ..pw_field()
                },
                FillRefusal::NotBrowser,
            ),
            (
                Probe {
                    foreground_exe: String::new(),
                    ..pw_field()
                },
                FillRefusal::NotBrowser,
            ),
            (
                Probe {
                    focus_in_foreground: false,
                    ..pw_field()
                },
                FillRefusal::NoFocus,
            ),
            // The address bar: an edit outside any page.
            (
                Probe {
                    documents: Vec::new(),
                    is_password: false,
                    ..pw_field()
                },
                FillRefusal::NotInPage,
            ),
            (
                Probe {
                    documents: vec!["http://accounts.google.com/".into()],
                    ..pw_field()
                },
                FillRefusal::NotHttps,
            ),
            (
                Probe {
                    documents: vec!["https://accounts.google.com.evil.example/".into()],
                    ..pw_field()
                },
                FillRefusal::WrongSite,
            ),
            (
                Probe {
                    enabled: false,
                    ..pw_field()
                },
                FillRefusal::WrongField,
            ),
            (
                Probe {
                    read_only: true,
                    ..pw_field()
                },
                FillRefusal::WrongField,
            ),
        ];
        for (p, want) in cases {
            assert_eq!(decide(&p, CredKind::Password, &sites()), Err(want), "{p:?}");
        }
    }

    /// The documents around the field, nearest first (as `crate::win::uia` walks them up).
    fn in_docs(docs: &[&str]) -> Probe {
        Probe {
            documents: docs.iter().map(|d| (*d).to_owned()).collect(),
            ..pw_field()
        }
    }

    /// A page can make a `document` element of its own and give it any value: only a chain
    /// whose outermost document (the tab's root, made by the browser) and nearest document are
    /// both the site's is filled.
    #[test]
    fn a_page_cannot_pretend_to_be_the_site() {
        let fill = |docs: &[&str]| decide(&in_docs(docs), CredKind::Password, &sites());
        let google = "https://accounts.google.com/signin";
        let evil = "https://evil.example/login";
        // A fake ARIA document on evil.example claiming the site's address.
        assert_eq!(fill(&[google, evil]), Err(FillRefusal::WrongSite));
        assert_eq!(fill(&[google, "", evil]), Err(FillRefusal::WrongSite));
        // An evil frame inside the site's page.
        assert_eq!(fill(&[evil, google]), Err(FillRefusal::WrongSite));
        // A frame of the site inside another site.
        assert_eq!(fill(&[google, google, evil]), Err(FillRefusal::WrongSite));
        // Something in between that names another address.
        assert_eq!(fill(&[google, evil, google]), Err(FillRefusal::WrongSite));
        assert_eq!(
            fill(&[google, "http://accounts.google.com/", google]),
            Err(FillRefusal::NotHttps)
        );
        // Empty values on the ends fail closed; in between they are ARIA documents and ignored.
        assert_eq!(fill(&["", google]), Err(FillRefusal::NotHttps));
        assert_eq!(fill(&[google, ""]), Err(FillRefusal::NotHttps));
        assert_eq!(fill(&[""]), Err(FillRefusal::NotHttps));
        assert_eq!(
            fill(&[google, "", google]),
            Ok("https://accounts.google.com".into())
        );
        // The site's own pages and frames (one document, or several of the site).
        assert_eq!(fill(&[google]), Ok("https://accounts.google.com".into()));
        assert_eq!(
            fill(&[google, "https://accounts.google.com/v3/x"]),
            Ok("https://accounts.google.com".into())
        );
        // Too deep is nobody's login page.
        let deep = vec![google; MAX_DOCUMENTS + 1];
        assert_eq!(fill(&deep), Err(FillRefusal::NotInPage));
        assert!(fill(&vec![google; MAX_DOCUMENTS]).is_ok());
    }

    #[test]
    fn browsers_by_exe_name() {
        for b in ["msedge.exe", "MSEDGE.EXE", "chrome.exe", "firefox.exe", "whale.exe"] {
            assert!(is_browser(b), "{b}");
        }
        for b in ["", "explorer.exe", "msedgewebview2.exe", "powershell.exe", "msedge.exe.bak"] {
            assert!(!is_browser(b), "{b}");
        }
    }
}
