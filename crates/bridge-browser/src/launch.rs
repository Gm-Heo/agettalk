//! Starting the system Microsoft Edge headless (or, for a site the owner marked so, visible)
//! with a CDP pipe (docs/design/agent-browser.md "Launch").
//!
//! 1. [`find_system_edge`]: the installed Edge at its fixed install location only (no `PATH`
//!    search, no user-installed copy). The file is opened, hashed and held by
//!    `bridge_os::exe_identity` so it cannot be swapped before the start (Windows), and its
//!    canonical path must be the install location.
//! 2. [`launch`]: start it with [`browser_args`] (headless, a throwaway profile folder that the
//!    caller made on the data drive, never a sandbox switch) and a debugging pipe:
//!    - Windows: two anonymous pipes, `--remote-debugging-io-pipes=<read>,<write>`, the child
//!      created suspended with only those two handles inheritable (`PROC_THREAD_ATTRIBUTE_
//!      HANDLE_LIST`), put into a kill-on-close Job Object, checked, then resumed;
//!    - Linux and macOS: the pipe ends as file descriptors 3 and 4, a process group of its own,
//!      and on Linux `PR_SET_PDEATHSIG`.
//! 3. The started process must run the held file (`verify_running`), and the first CDP reply
//!    (`Browser.getVersion`) must come within [`FIRST_REPLY_TIMEOUT`] and show at least
//!    [`MIN_MAJOR`].
//!
//! **Not done yet (TODO, design "Open items"):** the Authenticode signature of `msedge.exe`
//! (signer "Microsoft Corporation") is not checked; this crate has no `WinVerifyTrust` wrapper
//! yet. What stands in for it: the canonical path must be under `Program Files` (writable by
//! administrators only), the file is held without write sharing from the check to the start, and
//! the running image is compared by file ID. On Linux and macOS the owner and mode rules of
//! `exe_identity` apply and the canonical path must be the vendor's install path.
//!
//! **Linux note:** `PR_SET_PDEATHSIG` follows the thread that started the child. Call [`launch`]
//! from a long-lived thread (a Tokio worker, not `spawn_blocking`), or the browser dies early
//! (fail closed).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bridge_os::exe_identity::{self, HeldDir, HeldExe, IdentityError};
use serde_json::{Value, json};

use crate::cdp::{BrowserVersion, CdpError, Connection, Events};

#[cfg(unix)]
#[path = "launch/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "launch/windows.rs"]
mod platform;

/// Oldest Edge (Chromium) major version accepted: `--headless=new` and the pipe transport with
/// `--remote-debugging-io-pipes` are stable there.
pub const MIN_MAJOR: u32 = 120;
/// Limit for the first reply after the start.
pub const FIRST_REPLY_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    #[error("Microsoft Edge is not installed in its usual location")]
    NotFound,
    #[error("not the system Edge: {0}")]
    NotSystemEdge(String),
    #[error("executable check failed: {0}")]
    Identity(#[from] IdentityError),
    #[error("Edge {found} is too old (needs {MIN_MAJOR} or newer)")]
    TooOld { found: u32 },
    #[error("unrecognised browser version")]
    BadVersion,
    #[error("the browser did not answer: {0}")]
    NoAnswer(CdpError),
    #[error("an argument holds a NUL character")]
    BadArgument,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// The system Edge, checked and held open until [`launch`] has started it.
#[derive(Debug)]
pub struct SystemEdge {
    exe: HeldExe,
}

impl SystemEdge {
    pub fn path(&self) -> &Path {
        self.exe.canonical_path()
    }
}

/// Where the system Edge lives. Windows: `Microsoft\Edge\Application\msedge.exe` under the
/// `Program Files` folders (64-bit and x86).
#[cfg(windows)]
fn install_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"] {
        if let Some(v) = std::env::var_os(var) {
            let d = PathBuf::from(v).join(r"Microsoft\Edge\Application");
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

#[cfg(windows)]
fn candidates() -> Vec<PathBuf> {
    install_dirs()
        .into_iter()
        .map(|d| d.join("msedge.exe"))
        .collect()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<PathBuf> {
    vec![PathBuf::from(
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    )]
}

/// The binary itself, not the `microsoft-edge` wrapper script.
#[cfg(all(unix, not(target_os = "macos")))]
fn candidates() -> Vec<PathBuf> {
    vec![PathBuf::from("/opt/microsoft/msedge/msedge")]
}

/// Find, check and hold the system Edge.
pub fn find_system_edge() -> Result<SystemEdge, LaunchError> {
    for c in candidates() {
        if c.is_file() {
            return verify_system_edge(&c);
        }
    }
    Err(LaunchError::NotFound)
}

/// Check that `path` is the system Edge and hold it.
pub fn verify_system_edge(path: &Path) -> Result<SystemEdge, LaunchError> {
    let exe = exe_identity::measure(path)?;
    let canonical = exe.canonical_path();
    if !is_install_location(canonical) {
        return Err(LaunchError::NotSystemEdge(canonical.display().to_string()));
    }
    Ok(SystemEdge { exe })
}

#[cfg(windows)]
fn is_install_location(canonical: &Path) -> bool {
    let lower = |p: &Path| p.to_string_lossy().to_lowercase();
    let Some(parent) = canonical.parent() else {
        return false;
    };
    let name_ok = canonical
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("msedge.exe"));
    name_ok
        && install_dirs()
            .iter()
            .any(|d| std::fs::canonicalize(d).is_ok_and(|d| lower(&d) == lower(parent)))
}

#[cfg(unix)]
fn is_install_location(canonical: &Path) -> bool {
    candidates()
        .iter()
        .any(|c| std::fs::canonicalize(c).is_ok_and(|c| c == canonical))
}

/// The command line after the executable (the pipe handles are added by the platform code).
/// **Never** a switch that weakens the sandbox (`--no-sandbox`, `--disable-gpu-sandbox`, ...).
///
/// `headed`: a visible browser (a saved-login site the owner marked "창을 띄워 열기"). It starts
/// with **no window** (`--no-startup-window`, no start page): the only windows are those of the
/// Bridge's own contexts, and the browser keeps running (for the debugging pipe) when the owner
/// closes all of them. Its windows are not throttled while covered or minimised, so the
/// screenshots and the live view keep coming. Nothing here hides the automation from a site.
pub fn browser_args(user_data_dir: &Path, headed: bool) -> Vec<OsString> {
    let mut profile = OsString::from("--user-data-dir=");
    profile.push(user_data_dir.as_os_str());
    let mode: &[&str] = if headed {
        &[
            "--no-startup-window",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            // Room for the 1280x720 page (fixed by the engine) and the window's own bars.
            "--window-size=1296,860",
        ]
    } else {
        &["--headless=new", "--window-size=1280,720"]
    };
    let mut out: Vec<OsString> = mode
        .iter()
        .chain(&[
            "--remote-debugging-pipe",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-component-update",
            "--disable-component-extensions-with-background-pages",
        ])
        .map(OsString::from)
        .collect();
    // Edge on Windows may restart itself under a compatibility layer, which would leave the
    // pipe and the job behind.
    if cfg!(windows) {
        out.push("--edge-skip-compat-layer-relaunch".into());
    }
    out.push(profile);
    if !headed {
        out.push("about:blank".into());
    }
    out
}

/// The major version from a CDP `product` such as `Edg/143.0.3650.66` or `HeadlessChrome/120.0`.
pub fn parse_major(product: &str) -> Option<u32> {
    let (_, v) = product.rsplit_once('/')?;
    let major = v.split('.').next()?;
    if major.is_empty() || major.len() > 5 || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    major.parse().ok()
}

/// `Emulation.setUserAgentOverride` that hides the headless markers: the UA string without
/// `Headless`, and client-hint brands of a normal Edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UaOverride {
    pub user_agent: String,
    pub major: u32,
    pub platform: &'static str,
    pub accept_language: String,
}

impl UaOverride {
    pub fn from_version(v: &BrowserVersion) -> Option<UaOverride> {
        let major = parse_major(&v.product)?;
        let user_agent = v
            .user_agent
            .replace("HeadlessEdg/", "Edg/")
            .replace("HeadlessChrome/", "Chrome/");
        let platform = if cfg!(windows) {
            "Windows"
        } else if cfg!(target_os = "macos") {
            "macOS"
        } else {
            "Linux"
        };
        Some(UaOverride {
            user_agent,
            major,
            platform,
            accept_language: "ko-KR,ko,en-US,en".to_owned(),
        })
    }

    pub fn to_params(&self) -> Value {
        let m = self.major.to_string();
        json!({
            "userAgent": self.user_agent,
            "acceptLanguage": self.accept_language,
            "platform": match self.platform { "Windows" => "Win32", "macOS" => "MacIntel", _ => "Linux x86_64" },
            "userAgentMetadata": {
                "brands": [
                    { "brand": "Microsoft Edge", "version": m },
                    { "brand": "Chromium", "version": m },
                    { "brand": "Not.A/Brand", "version": "99" },
                ],
                "platform": self.platform,
                "platformVersion": "",
                "architecture": if cfg!(target_arch = "aarch64") { "arm" } else { "x86" },
                "model": "",
                "mobile": false,
            },
        })
    }
}

/// Limits of a start.
#[derive(Debug, Clone)]
pub struct LaunchOptions {
    /// A fresh, empty folder on the data drive that the caller made and removes after the
    /// browser exits. Also the browser's working folder.
    pub user_data_dir: PathBuf,
    pub first_reply_timeout: Duration,
    pub call_timeout: Duration,
    /// More switches (the egress proxy's), placed before the start page. Never a sandbox switch.
    pub extra_args: Vec<OsString>,
    /// A visible browser ([`browser_args`]); headless by default.
    pub headed: bool,
}

impl LaunchOptions {
    pub fn new(user_data_dir: PathBuf) -> Self {
        Self {
            user_data_dir,
            first_reply_timeout: FIRST_REPLY_TIMEOUT,
            call_timeout: crate::cdp::DEFAULT_CALL_TIMEOUT,
            extra_args: Vec::new(),
            headed: false,
        }
    }
}

/// What a platform start returns.
pub(crate) struct Spawned {
    pub(crate) process: platform::BrowserProcess,
    pub(crate) from_browser: std::fs::File,
    pub(crate) to_browser: std::fs::File,
}

/// A running headless Edge. Dropping it kills the whole process tree.
pub struct RunningBrowser {
    conn: Connection,
    events: Option<Events>,
    version: BrowserVersion,
    process: platform::BrowserProcess,
}

impl std::fmt::Debug for RunningBrowser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningBrowser")
            .field("pid", &self.process.pid())
            .field("product", &self.version.product)
            .finish_non_exhaustive()
    }
}

/// Start `edge` (consumed: the hold ends once the start is verified).
pub async fn launch(edge: SystemEdge, opts: &LaunchOptions) -> Result<RunningBrowser, LaunchError> {
    let cwd = HeldDir::open(&opts.user_data_dir)?;
    let mut args = browser_args(&opts.user_data_dir, opts.headed);
    if opts
        .extra_args
        .iter()
        .any(|a| a.to_string_lossy().contains("sandbox"))
    {
        return Err(LaunchError::BadArgument);
    }
    // The start page stays last (a headed start has none).
    let start_page = if opts.headed { None } else { args.pop() };
    args.extend(opts.extra_args.iter().cloned());
    args.extend(start_page);
    let spawned = platform::spawn(
        edge.exe.canonical_path(),
        &args,
        cwd.canonical_path(),
        |pid| exe_identity::verify_running(pid, &edge.exe, &cwd).map_err(LaunchError::from),
    )?;
    drop(cwd);
    drop(edge);
    let Spawned {
        process,
        from_browser,
        to_browser,
    } = spawned;
    let (conn, events) = Connection::start(from_browser, to_browser, opts.call_timeout)?;
    let version = match conn.browser_version(opts.first_reply_timeout).await {
        Ok(v) => v,
        Err(e) => {
            conn.close();
            process.kill();
            return Err(LaunchError::NoAnswer(e));
        }
    };
    match parse_major(&version.product) {
        Some(m) if m >= MIN_MAJOR => {}
        found => {
            conn.close();
            process.kill();
            return Err(
                found.map_or(LaunchError::BadVersion, |found| LaunchError::TooOld {
                    found,
                }),
            );
        }
    }
    Ok(RunningBrowser {
        conn,
        events: Some(events),
        version,
        process,
    })
}

impl RunningBrowser {
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// The event stream (once).
    pub fn take_events(&mut self) -> Option<Events> {
        self.events.take()
    }

    pub fn version(&self) -> &BrowserVersion {
        &self.version
    }

    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    pub fn has_exited(&self) -> bool {
        self.process.has_exited()
    }

    /// Ask the browser to exit, wait up to `grace`, then kill what is left.
    pub async fn shutdown(self, grace: Duration) {
        let _ = self.conn.browser_close(grace).await;
        self.conn.close();
        let deadline = tokio::time::Instant::now() + grace;
        while !self.process.has_exited() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.process.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_are_headless_with_profile_and_no_sandbox_switch() {
        let dir = Path::new(r"D:\data\browser\a b");
        let args = browser_args(dir, false);
        let s: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(s.contains(&"--headless=new".to_owned()));
        assert!(s.contains(&"--remote-debugging-pipe".to_owned()));
        assert!(s.contains(&format!("--user-data-dir={}", dir.display())));
        assert_eq!(s.last().map(String::as_str), Some("about:blank"));
        for a in &s {
            assert!(!a.contains("sandbox"), "{a}");
            assert!(!a.contains("remote-debugging-port"), "{a}");
            assert!(!a.contains("remote-allow-origins"), "{a}");
        }
    }

    #[test]
    fn headed_args_have_no_window_at_start_and_the_same_protections() {
        let dir = Path::new(r"D:\data\browser\h");
        let s: Vec<String> = browser_args(dir, true)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!s.iter().any(|a| a.contains("headless")), "{s:?}");
        assert!(s.contains(&"--no-startup-window".to_owned()));
        assert!(!s.contains(&"about:blank".to_owned()), "no start window");
        assert_eq!(
            s.last().map(String::as_str),
            Some(format!("--user-data-dir={}", dir.display()).as_str())
        );
        let headless = browser_args(dir, false);
        for common in [
            "--remote-debugging-pipe",
            "--disable-extensions",
            "--disable-sync",
            "--no-first-run",
        ] {
            assert!(s.contains(&common.to_owned()), "{common}");
            assert!(headless.iter().any(|a| a == common), "{common}");
        }
        for a in &s {
            assert!(!a.contains("sandbox"), "{a}");
            assert!(!a.contains("remote-debugging-port"), "{a}");
            assert!(!a.contains("automation"), "{a}");
        }
    }

    #[test]
    fn major_versions() {
        assert_eq!(parse_major("Edg/143.0.3650.66"), Some(143));
        assert_eq!(parse_major("HeadlessEdg/120.0.1"), Some(120));
        assert_eq!(parse_major("HeadlessChrome/131.0.6778.0"), Some(131));
        assert_eq!(parse_major("Edg/"), None);
        assert_eq!(parse_major("Edg"), None);
        assert_eq!(parse_major("Edg/x.1"), None);
        assert_eq!(parse_major("Edg/9999999.1"), None);
    }

    #[test]
    fn ua_override_hides_headless() {
        let v = BrowserVersion {
            protocol_version: "1.3".into(),
            product: "HeadlessEdg/143.0.3650.66".into(),
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36 HeadlessEdg/143.0.0.0".into(),
            js_version: String::new(),
        };
        let o = UaOverride::from_version(&v).unwrap();
        assert!(!o.user_agent.contains("Headless"), "{}", o.user_agent);
        assert!(
            o.user_agent.contains("Chrome/143.0.0.0") && o.user_agent.contains("Edg/143.0.0.0")
        );
        let p = o.to_params();
        assert_eq!(
            p["userAgentMetadata"]["brands"][0]["brand"],
            "Microsoft Edge"
        );
        assert_eq!(p["userAgentMetadata"]["brands"][0]["version"], "143");
        assert_eq!(p["userAgentMetadata"]["mobile"], false);
        assert!(!p.to_string().contains("Headless"));
    }

    #[cfg(windows)]
    #[test]
    fn a_file_outside_program_files_is_not_the_system_edge() {
        // Any signed system binary outside the Edge folder: refused by location.
        let p = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        assert!(matches!(
            verify_system_edge(&p),
            Err(LaunchError::NotSystemEdge(_))
        ));
    }
}
