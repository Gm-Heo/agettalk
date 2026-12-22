//! The guest program's protocol: what the Bridge asks the program that runs inside the agent
//! desktop VM (in the signed-in guest session), and what it answers.
//!
//! - Transport: a Hyper-V socket to [`SERVICE_ID`] in the helper's own VM, opened by the VM helper
//!   (`crate::guest_relay`); the daemon hands it the text of one [`GuestRequest`] as
//!   [`crate::proto::Request::Guest`]. The helper never reads that text.
//! - Framing: as the helper's pipe, a little-endian `u32` length and that many bytes of JSON.
//!   **One request and one answer per connection**: the guest never sends anything unasked,
//!   and there is no channel from the guest to the host's commands.
//! - Every type refuses unknown fields and unknown operations. The guest is **untrusted**: its
//!   answers are data to show an agent, never something the host acts on by itself.
//!   [`GuestResponse::check`] holds them to the limits below.
//! - No shared secret: only the SYSTEM helper can open the socket on the host; inside the VM
//!   everything belongs to the agents anyway (`docs/design/agent-desktop-vm.md` §6.4).
//! - File transfer: the host reads and writes its own files and sends or takes **bytes only**
//!   ([`GuestRequest::XferPut`], [`GuestRequest::XferGet`]); a host path never goes to the guest.

use serde::{Deserialize, Serialize};

use crate::check::Invalid;
use crate::proto::{self, FrameError};

/// This protocol's version ([`Hello::version`]). 2: `cred.fill` (a version-1 program answers it
/// `unsupported`, which the Bridge shows as "the program inside the VM is too old").
pub const VERSION: u32 = 2;
/// The Hyper-V socket service id of the guest program (registered on the host by the helper under
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices`).
pub const SERVICE_ID: &str = "985905f5-bae7-4995-aa87-2a7c3f45ca9c";
/// The guest's logon task that starts the guest program (root folder of the Task Scheduler; made
/// by the install slice, run again by the program after a self-update).
pub const TASK_NAME: &str = "AgettalkVmGuest";
/// The largest request (bytes of JSON).
pub const MAX_REQUEST: usize = proto::MAX_GUEST_BODY;
/// The largest answer (bytes of JSON).
pub const MAX_ANSWER: usize = proto::MAX_GUEST_ANSWER;

/// `type`: characters at most.
pub const MAX_TYPE_CHARS: usize = 4000;
/// `exec.start`: the longest wait for the command before answering.
pub const MAX_EXEC_WAIT_MS: u32 = 6000;
/// `exec.start`: arguments at most, and the command line's text at most (bytes).
pub const MAX_EXEC_ARGS: usize = 256;
pub const MAX_COMMAND_BYTES: usize = 32 * 1024;
/// `exec.*`: output of one answer at most (bytes).
pub const MAX_EXEC_OUTPUT: usize = 256 * 1024;
/// `fs.read`: bytes at most.
pub const MAX_READ_BYTES: u32 = 256 * 1024;
/// `fs.write` content and `fs.edit` texts at most (bytes).
pub const MAX_WRITE_BYTES: usize = 512 * 1024;
/// A guest path, a pattern, an `open` target at most (bytes).
pub const MAX_PATH_BYTES: usize = 4096;
/// `fs.list`: entries at most.
pub const MAX_LIST_ENTRIES: usize = 2000;
/// `proc.list`, `win.list`: entries at most.
pub const MAX_PROCS: usize = 2000;
pub const MAX_WINDOWS: usize = 500;
/// `ui.tree`: depth and nodes at most.
pub const MAX_TREE_DEPTH: u32 = 12;
pub const MAX_TREE_NODES: usize = 400;
/// `ui.act` `setValue`: characters at most.
pub const MAX_VALUE_CHARS: usize = 4000;
/// `page.read`: text at most (bytes), links at most.
pub const MAX_PAGE_TEXT: usize = 512 * 1024;
pub const MAX_PAGE_LINKS: usize = 2000;
/// `xfer.*`, `stage.write`: bytes of one chunk at most (sent as standard Base64).
pub const MAX_CHUNK: usize = 512 * 1024;
/// A short text of an answer (a name, a title, an error message) at most (bytes).
pub const MAX_LABEL_BYTES: usize = 4096;
/// `cred.fill`: site entries at most, and characters of the value at most.
pub const MAX_FILL_SITES: usize = 32;
pub const MAX_SECRET_CHARS: usize = 1024;

/// One request. Paths are the guest's own (`C:\Users\agent\...`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum GuestRequest {
    /// The program's version, its own SHA-256, whether it runs elevated, and whether the secure
    /// desktop (UAC prompt, lock screen) is showing (then input does nothing). → [`Hello`].
    #[serde(rename = "hello")]
    Hello {},
    /// Types Unicode text into the focused window (`SendInput` with `KEYEVENTF_UNICODE`;
    /// `\n` is Enter, `\t` Tab). → `typed`.
    #[serde(rename = "type")]
    Type { text: String },
    /// Starts a command and waits up to `waitMs` for it. `shell`: run `command` through
    /// PowerShell or `cmd /c`, or (`none`) start the program `command` with `args`. → [`ExecState`].
    #[serde(rename = "exec.start", rename_all = "camelCase")]
    ExecStart {
        command: String,
        shell: Shell,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        wait_ms: u32,
    },
    /// The job's output from byte `since` of its combined output on. → [`ExecState`].
    #[serde(rename = "exec.read", rename_all = "camelCase")]
    ExecRead { job_id: u32, since: u64 },
    /// Ends the job (and its child processes). → [`ExecState`].
    #[serde(rename = "exec.kill", rename_all = "camelCase")]
    ExecKill { job_id: u32 },
    /// Ends every job. → `done`.
    #[serde(rename = "exec.killAll")]
    ExecKillAll {},
    /// Opens a file, folder, URL or program as Explorer would (`ShellExecute` "open"). → `done`.
    #[serde(rename = "open")]
    Open { target: String },
    /// → `procs`.
    #[serde(rename = "proc.list")]
    ProcList {},
    /// → `done`.
    #[serde(rename = "proc.kill")]
    ProcKill { pid: u32 },
    /// Text of a file from byte `offset`, at most `limit` bytes. → [`FileText`].
    #[serde(rename = "fs.read")]
    FsRead {
        path: String,
        offset: u64,
        limit: u32,
    },
    /// Writes (or appends) UTF-8 text. → `wrote`.
    #[serde(rename = "fs.write")]
    FsWrite {
        path: String,
        content: String,
        append: bool,
    },
    /// Replaces `old` by `new`: once (and `old` must occur exactly once) or every time. → `edited`.
    #[serde(rename = "fs.edit", rename_all = "camelCase")]
    FsEdit {
        path: String,
        old: String,
        new: String,
        replace_all: bool,
    },
    /// A folder's entries, optionally filtered by a wildcard `pattern` (`*.txt`). → `listing`.
    #[serde(rename = "fs.list")]
    FsList {
        path: String,
        #[serde(default)]
        pattern: Option<String>,
    },
    /// Delete, move, copy (`to` needed) or make a folder. → `done`.
    #[serde(rename = "fs.op")]
    FsOp {
        kind: FsOpKind,
        path: String,
        #[serde(default)]
        to: Option<String>,
    },
    /// The top-level windows. → `windows`.
    #[serde(rename = "win.list")]
    WinList {},
    /// → `done`.
    #[serde(rename = "win.act")]
    WinAct { window: u64, action: WinAction },
    /// The window's UI Automation tree, `depth` levels at most. → [`UiTree`].
    #[serde(rename = "ui.tree")]
    UiTree { window: u64, depth: u32 },
    /// Acts on the element `ref` (`e<n>` of the window's latest tree). `value` for `setValue`
    /// only. → `done`.
    #[serde(rename = "ui.act")]
    UiAct {
        window: u64,
        #[serde(rename = "ref")]
        node: String,
        action: UiAction,
        #[serde(default)]
        value: Option<String>,
    },
    /// The text or the links of a browser page (the window, else the foreground one). → [`Page`].
    #[serde(rename = "page.read")]
    PageRead {
        #[serde(default)]
        window: Option<u64>,
        mode: PageMode,
    },
    /// Bytes from the host for the guest file `path` at `offset` (standard Base64 in `data`).
    /// Offset 0 makes the file new; any other must be the file's current size. → `wrote`.
    #[serde(rename = "xfer.put")]
    XferPut {
        path: String,
        offset: u64,
        data: String,
    },
    /// Bytes of the guest file `path` for the host. → [`Chunk`].
    #[serde(rename = "xfer.get")]
    XferGet {
        path: String,
        offset: u64,
        limit: u32,
    },
    /// A chunk of the guest program's next version, into its own staging file (offset 0 starts
    /// it again). → `wrote`.
    #[serde(rename = "stage.write")]
    StageWrite { offset: u64, data: String },
    /// Replaces the program with the staged file if its SHA-256 is `sha256`, then restarts it
    /// (the connection ends after the answer). → `done`.
    #[serde(rename = "stage.apply")]
    StageApply { sha256: String },
    /// A saved login of the PC (design `agent-desktop-vm.md` D4): types `value` into the focused
    /// field, only if, checked with UI Automation right before typing, the foreground window is
    /// a browser, the focused element is inside its web page (never the address bar), the
    /// page's URL is **https** and its origin matches one of `sites` ([`fill_origin`]), and the
    /// element is the right kind (`password`: a password edit; `username`: an edit that is not
    /// one). The field's text is replaced. → [`GuestResponse::Filled`] or
    /// [`GuestResponse::FillRefused`]. Never typed any other way (no VM keyboard fallback).
    #[serde(rename = "cred.fill")]
    CredFill {
        field: CredKind,
        /// The site's saved entries (`https://host[:port]`, `https://*.domain`).
        sites: Vec<String>,
        value: Secret,
    },
}

/// Which saved value `cred.fill` types.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CredKind {
    Username,
    Password,
}

/// A saved login's value inside a request: wiped when dropped, never in a `Debug` output.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret)
    }
}

/// Why `cred.fill` typed nothing (each is checked by the guest program right before typing).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FillRefusal {
    /// The foreground window is not a known web browser.
    NotBrowser,
    /// No element has the keyboard focus, or it is not in the foreground window.
    NoFocus,
    /// The focused element is not inside a web page (the address bar, the browser's own UI).
    NotInPage,
    /// The page's address can't be read, or it is not https.
    NotHttps,
    /// The page's origin is none of the site's.
    WrongSite,
    /// The focused element is not the asked kind of field (a password field for `password`,
    /// another text field for `username`), or it is disabled or read-only.
    WrongField,
    /// The focus moved, or the checks took too long: nothing was typed.
    FocusMoved,
}

impl FillRefusal {
    /// Every refusal, in protocol order (tests and code tables).
    pub const ALL: [FillRefusal; 7] = [
        FillRefusal::NotBrowser,
        FillRefusal::NoFocus,
        FillRefusal::NotInPage,
        FillRefusal::NotHttps,
        FillRefusal::WrongSite,
        FillRefusal::WrongField,
        FillRefusal::FocusMoved,
    ];
}

/// The origin (`https://host[:port]`) of the page `url` if it is https and one of `sites`
/// matches it (`bridge_browser::origin`'s rules: exact origin, or a strict subdomain of a
/// `https://*.` entry, same port; a user name in the URL never matches). An entry that does not
/// parse as an https entry matches nothing.
pub fn fill_origin(url: &str, sites: &[String]) -> Result<String, FillRefusal> {
    use bridge_browser::origin::{Origin, Scheme, SitePattern};
    let page = Origin::of_page(url).map_err(|_| FillRefusal::NotHttps)?;
    if page.scheme() != Scheme::Https {
        return Err(FillRefusal::NotHttps);
    }
    if sites
        .iter()
        .filter_map(|s| SitePattern::parse(s).ok())
        .any(|p| p.matches(&page))
    {
        Ok(page.to_string())
    } else {
        Err(FillRefusal::WrongSite)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Shell {
    Powershell,
    Cmd,
    None,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FsOpKind {
    Delete,
    Move,
    Copy,
    Mkdir,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum WinAction {
    Focus,
    Minimize,
    Maximize,
    Restore,
    Close,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UiAction {
    Invoke,
    Focus,
    SetValue,
    Toggle,
    Expand,
    Collapse,
    Select,
    ScrollIntoView,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PageMode {
    Text,
    Links,
}

/// One answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "camelCase", deny_unknown_fields)]
pub enum GuestResponse {
    Hello(Hello),
    /// `type`: characters typed.
    Typed {
        chars: u32,
    },
    Exec(ExecState),
    Done {},
    Procs {
        procs: Vec<ProcInfo>,
    },
    File(FileText),
    /// `fs.write`, `xfer.put`, `stage.write`: the file's size now.
    Wrote {
        size: u64,
    },
    Edited {
        replacements: u32,
    },
    Listing {
        entries: Vec<DirEntry>,
        truncated: bool,
    },
    Windows {
        windows: Vec<WindowInfo>,
    },
    Tree(UiTree),
    Page(Page),
    Chunk(Chunk),
    /// `cred.fill`: typed into a field of a page of `origin` (`https://host[:port]`).
    Filled {
        origin: String,
    },
    /// `cred.fill`: nothing was typed.
    FillRefused {
        reason: FillRefusal,
    },
    Error {
        code: GuestErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Hello {
    /// [`VERSION`] of the guest program.
    pub version: u32,
    /// Lowercase hex SHA-256 of the guest program's own exe.
    pub exe_sha256: String,
    pub elevated: bool,
    /// The secure desktop (UAC prompt, lock screen) is showing: input does nothing now.
    pub secure_desktop: bool,
}

/// A job of `exec.*`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecState {
    pub job_id: u32,
    pub running: bool,
    pub exit_code: Option<i32>,
    /// Standard output and error together, from the asked byte on (lossy UTF-8).
    pub output: String,
    /// The byte to ask from next (`exec.read` `since`).
    pub next: u64,
    /// Earlier output was dropped (the guest keeps a bounded buffer per job).
    pub dropped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileText {
    /// The text read (lossy UTF-8; a cut in the middle of a character is moved back).
    pub content: String,
    /// The file's size.
    pub size: u64,
    /// The byte after the text.
    pub next: u64,
    pub eof: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirEntry {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum WindowState {
    Normal,
    Minimized,
    Maximized,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowInfo {
    /// The window's handle (what `win.act`, `ui.*` and `page.read` take).
    pub id: u64,
    pub title: String,
    /// The process's exe name.
    pub process: String,
    pub pid: u32,
    pub rect: Rect,
    pub state: WindowState,
    pub focused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UiTree {
    /// Depth first; each node's `depth` is its level under the window (0).
    pub nodes: Vec<UiNode>,
    /// More nodes or levels than the limits.
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UiNode {
    /// `e<n>`, for `ui.act`.
    #[serde(rename = "ref")]
    pub node: String,
    pub depth: u32,
    /// The control type (`button`, `edit`, ...).
    pub role: String,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    /// `focused`, `disabled`, `checked`, `expanded`, `collapsed`, `selected`, `offscreen`, ...
    #[serde(default)]
    pub states: Vec<String>,
    #[serde(default)]
    pub rect: Option<Rect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Page {
    pub title: String,
    #[serde(default)]
    pub url: Option<String>,
    /// `text` mode: the page's text; empty in `links` mode.
    pub text: String,
    /// `links` mode: the links; empty in `text` mode.
    pub links: Vec<Link>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Link {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Chunk {
    /// Standard Base64 of at most [`MAX_CHUNK`] bytes.
    pub data: String,
    /// The file's size.
    pub size: u64,
    pub eof: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum GuestErrorCode {
    /// The request could not be read, or a value is out of its limits.
    BadRequest,
    /// The guest program does not know this operation (an older version).
    Unsupported,
    NotFound,
    /// Windows refused (rights, a file in use).
    Denied,
    Exists,
    /// `fs.edit`: `old` is missing or not unique; `xfer.put`: the offset is not the file's size.
    Conflict,
    TooLarge,
    /// The secure desktop (UAC prompt, lock screen) is showing: input is not possible.
    SecureDesktop,
    /// No such window, or no such element in its latest tree.
    NoWindow,
    NoElement,
    Timeout,
    Failed,
    /// `stage.write` from offset 0, `stage.apply`: jobs of `exec.start` still run (the restart
    /// would end them); try again later.
    Busy,
}

/// The length of standard Base64 (with padding) of `n` bytes.
pub const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

fn path(name: &'static str, p: &str) -> Result<(), Invalid> {
    if p.is_empty() || p.len() > MAX_PATH_BYTES || p.contains('\0') {
        return Err(Invalid(name));
    }
    Ok(())
}

fn chunk_data(name: &'static str, data: &str) -> Result<(), Invalid> {
    use base64::Engine as _;
    if data.len() > base64_len(MAX_CHUNK) {
        return Err(Invalid(name));
    }
    match base64::engine::general_purpose::STANDARD.decode(data) {
        Ok(b) if b.len() <= MAX_CHUNK => Ok(()),
        _ => Err(Invalid(name)),
    }
}

fn sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `e<n>`: a node reference of a tree.
pub fn node_ref_ok(s: &str) -> bool {
    s.strip_prefix('e')
        .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn label(name: &'static str, s: &str) -> Result<(), Invalid> {
    if s.len() > MAX_LABEL_BYTES {
        return Err(Invalid(name));
    }
    Ok(())
}

impl GuestRequest {
    /// The limits of every value (the daemon checks before sending, the guest when it reads).
    /// A failure names the field, never its value.
    pub fn check(&self) -> Result<(), Invalid> {
        match self {
            GuestRequest::Hello {}
            | GuestRequest::ExecKillAll {}
            | GuestRequest::ProcList {}
            | GuestRequest::WinList {}
            | GuestRequest::ExecRead { .. }
            | GuestRequest::ExecKill { .. }
            | GuestRequest::ProcKill { .. }
            | GuestRequest::WinAct { .. } => Ok(()),
            GuestRequest::Type { text } => {
                let n = text.chars().count();
                if n == 0 || n > MAX_TYPE_CHARS || text.contains('\0') {
                    return Err(Invalid("text"));
                }
                Ok(())
            }
            GuestRequest::ExecStart {
                command,
                args,
                cwd,
                wait_ms,
                ..
            } => {
                let bytes = command.len() + args.iter().map(String::len).sum::<usize>();
                if command.is_empty()
                    || bytes > MAX_COMMAND_BYTES
                    || command.contains('\0')
                    || args.iter().any(|a| a.contains('\0'))
                {
                    return Err(Invalid("command"));
                }
                if args.len() > MAX_EXEC_ARGS {
                    return Err(Invalid("args"));
                }
                if let Some(c) = cwd {
                    path("cwd", c)?;
                }
                if *wait_ms > MAX_EXEC_WAIT_MS {
                    return Err(Invalid("waitMs"));
                }
                Ok(())
            }
            GuestRequest::Open { target } => path("target", target),
            GuestRequest::FsRead { path: p, limit, .. } => {
                path("path", p)?;
                if *limit == 0 || *limit > MAX_READ_BYTES {
                    return Err(Invalid("limit"));
                }
                Ok(())
            }
            GuestRequest::FsWrite {
                path: p, content, ..
            } => {
                path("path", p)?;
                if content.len() > MAX_WRITE_BYTES {
                    return Err(Invalid("content"));
                }
                Ok(())
            }
            GuestRequest::FsEdit {
                path: p, old, new, ..
            } => {
                path("path", p)?;
                if old.is_empty() || old.len() > MAX_WRITE_BYTES {
                    return Err(Invalid("old"));
                }
                if new.len() > MAX_WRITE_BYTES {
                    return Err(Invalid("new"));
                }
                Ok(())
            }
            GuestRequest::FsList { path: p, pattern } => {
                path("path", p)?;
                if let Some(pat) = pattern {
                    path("pattern", pat)?;
                }
                Ok(())
            }
            GuestRequest::FsOp { kind, path: p, to } => {
                path("path", p)?;
                match (kind, to) {
                    (FsOpKind::Move | FsOpKind::Copy, Some(t)) => path("to", t),
                    (FsOpKind::Delete | FsOpKind::Mkdir, None) => Ok(()),
                    _ => Err(Invalid("to")),
                }
            }
            GuestRequest::UiTree { depth, .. } => {
                if *depth > MAX_TREE_DEPTH {
                    return Err(Invalid("depth"));
                }
                Ok(())
            }
            GuestRequest::UiAct {
                node,
                action,
                value,
                ..
            } => {
                if !node_ref_ok(node) {
                    return Err(Invalid("ref"));
                }
                match (action, value) {
                    (UiAction::SetValue, Some(v))
                        if v.chars().count() <= MAX_VALUE_CHARS && !v.contains('\0') =>
                    {
                        Ok(())
                    }
                    (UiAction::SetValue, _) => Err(Invalid("value")),
                    (_, None) => Ok(()),
                    (_, Some(_)) => Err(Invalid("value")),
                }
            }
            GuestRequest::PageRead { .. } => Ok(()),
            GuestRequest::XferPut { path: p, data, .. } => {
                path("path", p)?;
                chunk_data("data", data)
            }
            GuestRequest::XferGet { path: p, limit, .. } => {
                path("path", p)?;
                if *limit == 0 || *limit as usize > MAX_CHUNK {
                    return Err(Invalid("limit"));
                }
                Ok(())
            }
            GuestRequest::StageWrite { data, .. } => chunk_data("data", data),
            GuestRequest::StageApply { sha256 } => {
                if !sha256_hex(sha256) {
                    return Err(Invalid("sha256"));
                }
                Ok(())
            }
            GuestRequest::CredFill { sites, value, .. } => {
                if sites.is_empty()
                    || sites.len() > MAX_FILL_SITES
                    || sites.iter().any(|s| {
                        s.len() > MAX_PATH_BYTES
                            || bridge_browser::origin::SitePattern::parse(s).is_err()
                    })
                {
                    return Err(Invalid("sites"));
                }
                let v = value.expose();
                let n = v.chars().count();
                // Typed character by character: a control character (a tab, a line break)
                // would move the focus or send the form.
                if n == 0 || n > MAX_SECRET_CHARS || v.chars().any(char::is_control) {
                    return Err(Invalid("value"));
                }
                Ok(())
            }
        }
    }
}

impl GuestResponse {
    /// The limits of an answer, checked by the host before it uses one (the guest is untrusted;
    /// the whole answer is at most [`MAX_ANSWER`] bytes already). Values stay data: nothing in an
    /// answer is ever run or followed by the host.
    pub fn check(&self) -> Result<(), Invalid> {
        match self {
            GuestResponse::Typed { .. }
            | GuestResponse::Done {}
            | GuestResponse::Wrote { .. }
            | GuestResponse::Edited { .. }
            | GuestResponse::FillRefused { .. } => Ok(()),
            GuestResponse::Filled { origin } => {
                if origin.is_empty() || origin.len() > MAX_PATH_BYTES {
                    return Err(Invalid("origin"));
                }
                Ok(())
            }
            GuestResponse::Hello(h) => {
                if !sha256_hex(&h.exe_sha256) {
                    return Err(Invalid("exeSha256"));
                }
                Ok(())
            }
            GuestResponse::Exec(e) => {
                if e.output.len() > MAX_EXEC_OUTPUT {
                    return Err(Invalid("output"));
                }
                Ok(())
            }
            GuestResponse::Procs { procs } => {
                if procs.len() > MAX_PROCS {
                    return Err(Invalid("procs"));
                }
                for p in procs {
                    label("name", &p.name)?;
                    label("title", p.title.as_deref().unwrap_or(""))?;
                }
                Ok(())
            }
            GuestResponse::File(f) => {
                if f.content.len() > MAX_READ_BYTES as usize * 3 {
                    // Lossy decoding may grow invalid bytes into U+FFFD (3 bytes each).
                    return Err(Invalid("content"));
                }
                Ok(())
            }
            GuestResponse::Listing { entries, .. } => {
                if entries.len() > MAX_LIST_ENTRIES {
                    return Err(Invalid("entries"));
                }
                for e in entries {
                    label("name", &e.name)?;
                }
                Ok(())
            }
            GuestResponse::Windows { windows } => {
                if windows.len() > MAX_WINDOWS {
                    return Err(Invalid("windows"));
                }
                for w in windows {
                    label("title", &w.title)?;
                    label("process", &w.process)?;
                }
                Ok(())
            }
            GuestResponse::Tree(t) => {
                if t.nodes.len() > MAX_TREE_NODES {
                    return Err(Invalid("nodes"));
                }
                for n in &t.nodes {
                    if !node_ref_ok(&n.node) {
                        return Err(Invalid("ref"));
                    }
                    if n.depth > MAX_TREE_DEPTH {
                        return Err(Invalid("depth"));
                    }
                    label("role", &n.role)?;
                    label("name", &n.name)?;
                    label("value", n.value.as_deref().unwrap_or(""))?;
                    if n.states.len() > 16 {
                        return Err(Invalid("states"));
                    }
                    for s in &n.states {
                        label("states", s)?;
                    }
                }
                Ok(())
            }
            GuestResponse::Page(p) => {
                label("title", &p.title)?;
                if p.url.as_ref().is_some_and(|u| u.len() > MAX_PATH_BYTES) {
                    return Err(Invalid("url"));
                }
                if p.text.len() > MAX_PAGE_TEXT {
                    return Err(Invalid("text"));
                }
                if p.links.len() > MAX_PAGE_LINKS {
                    return Err(Invalid("links"));
                }
                for l in &p.links {
                    label("name", &l.name)?;
                    if l.url.len() > MAX_PATH_BYTES {
                        return Err(Invalid("url"));
                    }
                }
                Ok(())
            }
            GuestResponse::Chunk(c) => chunk_data("data", &c.data),
            GuestResponse::Error { message, .. } => label("message", message),
        }
    }
}

/// The text of a request ([`crate::proto::Request::Guest`]'s body): checked, at most
/// [`MAX_REQUEST`] bytes.
pub fn encode_request(req: &GuestRequest) -> Result<String, GuestFrameError> {
    req.check().map_err(GuestFrameError::Invalid)?;
    let text = serde_json::to_string(req).map_err(|_| GuestFrameError::Frame(FrameError::Json))?;
    if text.len() > MAX_REQUEST {
        return Err(GuestFrameError::Frame(FrameError::TooLarge));
    }
    Ok(text)
}

/// An answer's text (the body of [`crate::proto::Response::Guest`]): parsed and checked.
pub fn decode_response(text: &str) -> Result<GuestResponse, GuestFrameError> {
    if text.len() > MAX_ANSWER {
        return Err(GuestFrameError::Frame(FrameError::TooLarge));
    }
    let resp: GuestResponse =
        serde_json::from_str(text).map_err(|_| GuestFrameError::Frame(FrameError::Json))?;
    resp.check().map_err(GuestFrameError::Invalid)?;
    Ok(resp)
}

#[derive(Debug, thiserror::Error)]
pub enum GuestFrameError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Invalid(Invalid),
}

/// The guest program: reads the connection's one request (at most [`MAX_REQUEST`]) and checks it.
pub fn read_request(r: &mut impl std::io::Read) -> Result<GuestRequest, GuestFrameError> {
    let req: GuestRequest = proto::read_frame_max(r, MAX_REQUEST)?;
    req.check().map_err(GuestFrameError::Invalid)?;
    Ok(req)
}

/// The guest program: writes its answer (at most [`MAX_ANSWER`]).
pub fn write_response(
    w: &mut impl std::io::Write,
    resp: &GuestResponse,
) -> Result<(), GuestFrameError> {
    Ok(proto::write_frame_max(w, resp, MAX_ANSWER)?)
}

#[cfg(test)]
mod tests;
