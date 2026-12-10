//! Finds the AI CLIs installed on this PC (Claude Code, Codex, Gemini CLI) to fill the AI CLI
//! profile form. Only a convenience of the GUI: what it finds is shown, the owner fills the form
//! with it, the registration dialog shows it again, and the daemon measures and checks the files
//! itself (`exe_identity`, which never searches `PATH`).
//!
//! **Nothing is run** (no `--version`): only folders are listed and small text files read (an
//! npm `.cmd` shim, a `package.json`, Codex's own `codex-package.json`, a script's first bytes).
//! A `.cmd`/`.bat` shim is read to learn what it starts, never offered: an npm install is offered
//! as `node` plus its script, the script as the entry file (`classify` needs it as the first
//! argument). The `PATH` used here is this GUI process's own, and only for finding.
//!
//! Windows first: native installs (`%USERPROFILE%\.local\bin\claude.exe`, Codex's
//! `%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe`, any `<command>.exe` on `PATH`), then npm
//! installs under `%APPDATA%\npm` and every `PATH` folder that holds a `<command>.cmd` shim.
//! Linux and macOS: the command on `PATH` (and a few usual folders a GUI's `PATH` lacks), with its
//! links followed; a `node` script is offered as `node` plus the script.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use admin_view::exec_profile::{CliKind, DetectedCli};
use eframe::egui;

/// The largest text file read (a shim, a `package.json`, a manifest).
const READ_MAX: u64 = 1024 * 1024;
/// The longest version shown.
const VERSION_MAX: usize = 40;

/// Where to look. [`Places::from_env`] for the real PC; tests use a folder tree of their own.
#[derive(Debug, Clone, Default)]
pub struct Places {
    /// `%USERPROFILE%` on Windows, `$HOME` elsewhere.
    pub home: Option<PathBuf>,
    /// `%APPDATA%` (Windows): the default npm prefix is `%APPDATA%\npm`.
    pub appdata: Option<PathBuf>,
    /// `%LOCALAPPDATA%` (Windows).
    pub local_appdata: Option<PathBuf>,
    /// `%ProgramFiles%` and `%ProgramFiles(x86)%` (Windows), for `nodejs\node.exe`.
    pub program_files: Vec<PathBuf>,
    /// The folders of `PATH`, in order.
    pub path: Vec<PathBuf>,
}

impl Places {
    /// This process's environment. Only absolute folders are kept.
    pub fn from_env() -> Self {
        let var = |n: &str| {
            std::env::var_os(n)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        Places {
            home: var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }),
            appdata: var("APPDATA"),
            local_appdata: var("LOCALAPPDATA"),
            program_files: ["ProgramFiles", "ProgramFiles(x86)"]
                .into_iter()
                .filter_map(var)
                .collect(),
            path: std::env::var_os("PATH")
                .map(|p| {
                    std::env::split_paths(&p)
                        .filter(|d| d.is_absolute())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// Everything found, Claude Code first, then Codex, then Gemini CLI; native installs before npm
/// installs. One program (and script) once.
pub fn detect(places: &Places) -> Vec<DetectedCli> {
    if cfg!(windows) {
        windows_scan(places)
    } else {
        unix_scan(places)
    }
}

/// One scan, run once off the UI thread (folders on `PATH` may be slow network shares) and
/// kept: the form reads [`CliScan::result`] each frame.
#[derive(Debug, Clone)]
pub struct CliScan {
    result: Arc<OnceLock<Vec<DetectedCli>>>,
}

impl CliScan {
    /// Starts a scan of this PC; the window is drawn again when it ends.
    pub fn start(ctx: &egui::Context) -> Self {
        let result = Arc::new(OnceLock::new());
        let out = Arc::clone(&result);
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("cli-detect".into())
            .spawn(move || {
                let _ = out.set(detect(&Places::from_env()));
                ctx.request_repaint();
            });
        if spawned.is_err() {
            let _ = result.set(Vec::new());
        }
        CliScan { result }
    }

    /// `None` while the scan runs.
    pub fn result(&self) -> Option<&[DetectedCli]> {
        self.result.get().map(Vec::as_slice)
    }
}

// ------------------------------------------------------------------------------------ Windows

fn windows_scan(p: &Places) -> Vec<DetectedCli> {
    let mut found = Found::default();
    for kind in CliKind::ALL {
        let cmd = kind.command();
        // Native programs: the installers' own folders, then `PATH`.
        let mut natives = Vec::new();
        match kind {
            CliKind::ClaudeCode => {
                if let Some(h) = &p.home {
                    natives.push(h.join(".local").join("bin").join("claude.exe"));
                }
            }
            CliKind::Codex => {
                if let Some(l) = &p.local_appdata {
                    natives.push(
                        l.join("Programs")
                            .join("OpenAI")
                            .join("Codex")
                            .join("bin")
                            .join("codex.exe"),
                    );
                }
            }
            CliKind::Gemini => {}
        }
        natives.extend(p.path.iter().map(|d| d.join(format!("{cmd}.exe"))));
        for exe in natives {
            if is_program(&exe) {
                let version = native_version(&exe);
                found.push(kind, &exe, None, version);
            }
        }
        // npm installs: the default prefix, then every `PATH` folder with the command's shim.
        let mut prefixes: Vec<PathBuf> = p.appdata.iter().map(|a| a.join("npm")).collect();
        prefixes.extend(
            p.path
                .iter()
                .filter(|d| d.join(format!("{cmd}.cmd")).is_file())
                .cloned(),
        );
        for prefix in prefixes {
            npm_install(
                kind,
                &prefix,
                &prefix.join("node_modules"),
                true,
                p,
                &mut found,
            );
        }
    }
    found.list
}

/// The script (or program) an npm `.cmd` shim starts, relative to the shim's folder: the last
/// quoted `"%dp0%\node_modules\…"` (or `%~dp0\`) that is not `node.exe`.
pub fn parse_cmd_shim(text: &str) -> Option<String> {
    let mut found = None;
    for part in text.split('"') {
        let Some(rest) = part
            .strip_prefix("%dp0%\\")
            .or_else(|| part.strip_prefix("%~dp0\\"))
        else {
            continue;
        };
        let lower = rest.to_ascii_lowercase();
        if lower == "node.exe" || !lower.starts_with("node_modules\\") {
            continue;
        }
        found = Some(rest.to_owned());
    }
    found
}

/// `rel` below `base`, `None` if it would leave it (`..`, a drive, a root) or is empty.
/// `.` parts (as in a package.json `"bin": "./bin/cli.js"`) are skipped.
fn below(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    let mut any = false;
    for part in rel
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
    {
        if part == ".." || part.contains(':') {
            return None;
        }
        let one = Path::new(part);
        if !matches!(one.components().next(), Some(Component::Normal(_)))
            || one.components().count() != 1
        {
            return None;
        }
        out.push(part);
        any = true;
    }
    any.then_some(out)
}

/// The npm install of `kind` whose shim (if any) is in `bin_dir` and whose packages are in
/// `modules` (`<prefix>\node_modules` on Windows, `<prefix>/lib/node_modules` elsewhere).
fn npm_install(
    kind: CliKind,
    bin_dir: &Path,
    modules: &Path,
    windows: bool,
    p: &Places,
    found: &mut Found,
) {
    let pkg_dir = package_dir(modules, kind.package());
    let package = pkg_dir
        .as_deref()
        .and_then(|d| read_json(&d.join("package.json")));
    // What it starts: the shim's target, else the package's `bin` entry.
    let shim = windows
        .then(|| read_text(&bin_dir.join(format!("{}.cmd", kind.command()))))
        .flatten()
        .and_then(|t| parse_cmd_shim(&t))
        .and_then(|rel| below(bin_dir, &rel));
    let target = shim.or_else(|| {
        let rel = package_bin(package.as_ref()?, kind.command())?;
        below(pkg_dir.as_deref()?, &rel)
    });
    let Some(target) = target.filter(|t| t.is_file()) else {
        return;
    };
    let version = package
        .as_ref()
        .and_then(|j| j.get("version"))
        .and_then(|v| v.as_str())
        .and_then(clean_version)
        .or_else(|| script_version(&target, kind));
    // Codex ships its own program next to the script: run that, not node.
    if kind == CliKind::Codex
        && let Some(exe) = pkg_dir
            .as_deref()
            .and_then(|d| codex_vendor_exe(d, modules, windows))
    {
        found.push(kind, &exe, None, version);
        return;
    }
    if is_node_script(&target) {
        if let Some(node) = find_node(bin_dir, windows, p) {
            found.push(kind, &node, Some(&target), version);
        }
    } else if is_program(&target) && (!windows || has_ext(&target, "exe")) {
        found.push(kind, &target, None, version);
    }
}

/// `<modules>/<@scope>/<name>` when it is a folder.
fn package_dir(modules: &Path, package: &str) -> Option<PathBuf> {
    below(modules, package).filter(|d| d.is_dir())
}

/// The `bin` entry of a `package.json` for `command`: a string (the package's only command) or
/// the object's `command` key.
pub fn package_bin(json: &serde_json::Value, command: &str) -> Option<String> {
    match json.get("bin")? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(m) => m.get(command)?.as_str().map(str::to_owned),
        _ => None,
    }
}

/// The program Codex's npm package carries: `vendor/<target>/codex/codex[.exe]`, in the package
/// itself or in its platform package (`@openai/codex-<platform>`, beside it or nested).
fn codex_vendor_exe(pkg_dir: &Path, modules: &Path, windows: bool) -> Option<PathBuf> {
    let name = if windows { "codex.exe" } else { "codex" };
    let mut vendors = vec![pkg_dir.join("vendor")];
    for scope in [
        pkg_dir.join("node_modules").join("@openai"),
        modules.join("@openai"),
    ] {
        for dir in sub_dirs(&scope) {
            let is_platform = dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("codex-"));
            if is_platform {
                vendors.push(dir.join("vendor"));
            }
        }
    }
    vendors.into_iter().find_map(|v| {
        sub_dirs(&v)
            .into_iter()
            .map(|t| t.join("codex").join(name))
            .find(|exe| is_program(exe))
    })
}

/// The `node` that runs an npm script: the one beside the shim (npm's own choice), then `PATH`,
/// then the usual install folders.
fn find_node(bin_dir: &Path, windows: bool, p: &Places) -> Option<PathBuf> {
    let name = if windows { "node.exe" } else { "node" };
    let mut c = vec![bin_dir.join(name)];
    c.extend(p.path.iter().map(|d| d.join(name)));
    if windows {
        c.extend(p.program_files.iter().map(|d| d.join("nodejs").join(name)));
    } else {
        c.extend(
            ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"].map(|d| Path::new(d).join(name)),
        );
    }
    c.into_iter().find(|n| is_program(n))
}

// ------------------------------------------------------------------------------ Linux, macOS

fn unix_scan(p: &Places) -> Vec<DetectedCli> {
    let mut found = Found::default();
    // A GUI started from the desktop often has a short `PATH`: the usual folders too.
    let mut dirs = p.path.clone();
    if let Some(h) = &p.home {
        dirs.push(h.join(".local").join("bin"));
        dirs.push(h.join(".npm-global").join("bin"));
    }
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    for kind in CliKind::ALL {
        for dir in &dirs {
            let file = dir.join(kind.command());
            if !is_program(&file) {
                continue;
            }
            let Ok(real) = std::fs::canonicalize(&file) else {
                continue;
            };
            if is_node_script(&real) {
                // An npm install: `<prefix>/bin/<cmd>` → `<prefix>/lib/node_modules/<pkg>/…`.
                let modules = node_modules_of(&real);
                if kind == CliKind::Codex
                    && let Some(m) = &modules
                    && let Some(pkg) = package_dir(m, kind.package())
                    && let Some(exe) = codex_vendor_exe(&pkg, m, false)
                {
                    let version = script_version(&real, kind);
                    found.push(kind, &exe, None, version);
                    continue;
                }
                if let Some(node) = find_node(dir, false, p) {
                    let version = script_version(&real, kind);
                    found.push(kind, &node, Some(&real), version);
                }
            } else if !starts_with_shebang(&real) {
                let version = native_version(&real);
                found.push(kind, &file, None, version);
            }
            // Any other script (a shell wrapper) is not offered: registered, it would be a shell.
        }
    }
    found.list
}

/// The `node_modules` folder a script is in.
fn node_modules_of(script: &Path) -> Option<PathBuf> {
    script
        .ancestors()
        .find(|a| a.file_name().is_some_and(|n| n == "node_modules"))
        .map(Path::to_path_buf)
}

// ------------------------------------------------------------------------------------ shared

/// What was found, each program and script once (same file by its real path).
#[derive(Default)]
struct Found {
    list: Vec<DetectedCli>,
    seen: BTreeSet<(CliKind, String, String)>,
}

impl Found {
    fn push(&mut self, kind: CliKind, exe: &Path, entry: Option<&Path>, version: Option<String>) {
        let (Some(exe_s), entry_s) = (exe.to_str(), entry.map(|e| e.to_str())) else {
            return;
        };
        if entry_s == Some(None) {
            return;
        }
        let key = |p: &Path| {
            let real = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            let s = real.to_string_lossy().into_owned();
            if cfg!(windows) { s.to_lowercase() } else { s }
        };
        let k = (kind, key(exe), entry.map(key).unwrap_or_default());
        if !self.seen.insert(k) {
            return;
        }
        self.list.push(DetectedCli {
            kind,
            version,
            executable: exe_s.to_owned(),
            entry: entry_s.flatten().map(str::to_owned),
        });
    }
}

/// A file that is not empty (an empty one is an app alias or a placeholder).
fn is_program(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0)
}

fn has_ext(p: &Path, ext: &str) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

fn first_bytes(p: &Path) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.take(128).read_to_end(&mut buf);
    }
    buf
}

fn starts_with_shebang(p: &Path) -> bool {
    first_bytes(p).starts_with(b"#!")
}

/// A JavaScript file: by its extension, or a `#!…node` first line.
fn is_node_script(p: &Path) -> bool {
    if ["js", "mjs", "cjs"].iter().any(|e| has_ext(p, e)) {
        return true;
    }
    let head = first_bytes(p);
    let line = head.split(|b| *b == b'\n').next().unwrap_or(&[]);
    line.starts_with(b"#!") && String::from_utf8_lossy(line).contains("node")
}

fn sub_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .take(64)
        .collect();
    out.sort();
    out
}

fn read_text(p: &Path) -> Option<String> {
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > READ_MAX {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

fn read_json(p: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&read_text(p)?).ok()
}

/// A version as shown: digits, letters, `.`, `-` and `+` only, starting with a digit.
fn clean_version(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches('v');
    let ok = !v.is_empty()
        && v.len() <= VERSION_MAX
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    ok.then(|| v.to_owned())
}

/// The version of the package a script belongs to: the nearest `package.json` above it whose
/// name is the CLI's package.
fn script_version(script: &Path, kind: CliKind) -> Option<String> {
    script.ancestors().skip(1).take(6).find_map(|dir| {
        let j = read_json(&dir.join("package.json"))?;
        (j.get("name")?.as_str()? == kind.package())
            .then(|| j.get("version")?.as_str().and_then(clean_version))
            .flatten()
    })
}

/// A native program's version, when its install says it: Codex's `codex-package.json` one
/// folder above its `bin`, or a file named after its version (`…/versions/2.0.14`).
fn native_version(exe: &Path) -> Option<String> {
    let real = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let manifest = real.parent()?.parent()?.join("codex-package.json");
    if let Some(v) = read_json(&manifest)
        .and_then(|j| j.get("version")?.as_str().map(str::to_owned))
        .and_then(|v| clean_version(&v))
    {
        return Some(v);
    }
    let name = real.file_name()?.to_str()?;
    (name.contains('.') && clean_version(name).is_some()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests;
