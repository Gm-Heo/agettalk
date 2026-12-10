//! The AI CLI profile form (design `ai-cli-rooms.md` §3, slice S5b): pure state and checks. The
//! egui app only draws it.
//!
//! What the owner types is what the daemon registers: the executable's path, its entry files,
//! the arguments, the working folders, the environment and the policy. **No hash, size or file ID
//! is typed or sent**: the daemon measures the file itself (`execProfileReview` shows what it
//! measured). The check here is the client's: each value as text with the wire types, then
//! `bridge_rooms::exec_profile`'s own rules (`validate_exec_spec`, `classify`) on a stand-in for
//! the measured file. The daemon applies the same rules again and has the last word.
//!
//! A line-based input (arguments, folders, environment) holds one element per line. Empty lines
//! are skipped, so an empty argument can't be typed here (the command line can pass one).
//!
//! **The form does not round-trip every profile.** Filling the form from a listed profile
//! (`ExecForm::edit`) joins its arguments with line breaks, so an empty argument is lost, and an
//! argument that contains a line break turns into two. Saving such a profile through the form
//! changes it; the review then shows the changed argument list, and the owner sees it before
//! anything is applied. The command line can pass both.
//!
//! One request is at most 4 KiB in all (the frame limit), however the limits of the single fields
//! read; a longer request is refused before the daemon measures anything.

use std::collections::BTreeSet;

use bridge_admin::proto::{
    Bounded, DisplayName, EXEC_ARGS_MAX, EXEC_CWD_MAX, EXEC_ENTRY_FILES_MAX, EXEC_ENV_MAX, EnvName,
    EnvValue, ExecApproval, ExecArg, ExecClass, ExecCwdLabel, ExecCwdLabelsSet, ExecDetectors,
    ExecEnvVar, ExecPath, ExecProfileId, ExecProfileSpec, ExecProfileView, ExecPty, ExecReadiness,
    InstanceId,
};
use bridge_rooms::RoomError;
use bridge_rooms::exec_profile as rooms;

use crate::text;

/// Which input a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecField {
    Name,
    Path,
    Entry,
    Args,
    ResumeArgs,
    Cwd,
    EnvSet,
    EnvPass,
    Ttl,
    Pty,
    /// The profile as a whole.
    Profile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProblem {
    pub field: ExecField,
    pub text: String,
}

/// What the owner types. Editing it changes nothing; only a confirmed dialog does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecForm {
    /// `Some` when it edits a registered profile.
    pub update: Option<ExecProfileId>,
    pub name: String,
    /// The executable, as typed. Windows: an absolute path ending in `.exe`.
    pub path: String,
    /// Register it as a shell even if its name doesn't say so.
    pub shell: bool,
    /// Interpreter profiles only; one absolute path per line.
    pub entry_files: String,
    /// One argument per line.
    pub args: String,
    /// "이어서 시작" arguments are used.
    pub resume: bool,
    pub resume_args: String,
    /// One absolute folder per line (1 to 16); the first is the first choice of a phone.
    pub cwd_choices: String,
    /// One `NAME=VALUE` per line. Not secret.
    pub env_set: String,
    /// One name per line. The value is read from the Bridge's environment at start.
    pub env_pass: String,
    pub sign_allow: bool,
    pub detectors: ExecDetectors,
    pub ttl: String,
    pub readiness: ExecReadiness,
    pub pty_rows: String,
    pub pty_cols: String,
    /// Update only: the profile as listed, to show what changes.
    pub original: Option<ExecProfileView>,
    /// Update only: the daemon run whose list showed `original`.
    pub listed_in: Option<InstanceId>,
}

impl Default for ExecForm {
    fn default() -> Self {
        ExecForm::new()
    }
}

fn lines_of(s: &str) -> Vec<&str> {
    s.lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect()
}

fn join(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join("\n")
}

impl ExecForm {
    /// An empty form for a new profile, with the daemon's defaults.
    pub fn new() -> Self {
        ExecForm {
            update: None,
            name: String::new(),
            path: String::new(),
            shell: false,
            entry_files: String::new(),
            args: String::new(),
            resume: false,
            resume_args: String::new(),
            cwd_choices: String::new(),
            env_set: String::new(),
            env_pass: String::new(),
            sign_allow: true,
            detectors: ExecDetectors::Basic,
            ttl: rooms::DEFAULT_INTERACTION_TTL_SEC.to_string(),
            readiness: ExecReadiness::UserConfirm,
            pty_rows: rooms::DEFAULT_PTY_ROWS.to_string(),
            pty_cols: rooms::DEFAULT_PTY_COLS.to_string(),
            original: None,
            listed_in: None,
        }
    }

    /// A form with a registered profile's values, to update it. A profile that is run as a shell
    /// keeps its `shell` mark.
    pub fn edit(view: &ExecProfileView, listed_in: Option<InstanceId>) -> Self {
        ExecForm {
            update: Some(view.profile_id.clone()),
            name: view.name.as_str().to_owned(),
            path: view.requested_path.as_str().to_owned(),
            shell: view.class == ExecClass::Shell,
            entry_files: join(
                view.entry_files
                    .as_slice()
                    .iter()
                    .map(|e| e.path.as_str().to_owned()),
            ),
            args: join(view.args.as_slice().iter().map(|a| a.as_str().to_owned())),
            resume: view.resume_args.is_some(),
            resume_args: view.resume_args.as_ref().map_or(String::new(), |r| {
                join(r.as_slice().iter().map(|a| a.as_str().to_owned()))
            }),
            cwd_choices: join(
                view.cwd_choices
                    .as_slice()
                    .iter()
                    .map(|c| c.as_str().to_owned()),
            ),
            env_set: join(
                view.env_set
                    .as_slice()
                    .iter()
                    .map(|v| format!("{}={}", v.name.as_str(), v.value.as_str())),
            ),
            env_pass: join(
                view.env_pass
                    .as_slice()
                    .iter()
                    .map(|n| n.as_str().to_owned()),
            ),
            sign_allow: view.approval.sign_allow,
            detectors: view.approval.detectors,
            ttl: view.approval.interaction_ttl_sec.to_string(),
            readiness: view.readiness,
            pty_rows: view.pty_default.rows.to_string(),
            pty_cols: view.pty_default.cols.to_string(),
            original: Some(view.clone()),
            listed_in,
        }
    }

    /// The spec to send, or every problem found.
    pub fn validate(&self) -> Result<ExecProfileSpec, Vec<ExecProblem>> {
        let mut problems = Vec::new();

        let name = DisplayName::new(self.name.as_str()).ok();
        if name.is_none() {
            add(
                &mut problems,
                ExecField::Name,
                text::exec_bad_name(&self.name),
            );
        }

        // The executable: a path shape, and on Windows `.exe` only (the daemon's rule).
        let path = match ExecPath::new(self.path.as_str()) {
            Err(_) => {
                add(
                    &mut problems,
                    ExecField::Path,
                    text::exec_bad_path(&self.path),
                );
                None
            }
            Ok(p) => match rooms::check_executable_path(p.as_str()) {
                Ok(form) => Some((p, form)),
                Err(RoomError::ProfileForbiddenTarget) => {
                    let t = text::exec_path_forbidden(&self.path);
                    add(&mut problems, ExecField::Path, t);
                    None
                }
                Err(_) => {
                    let t = text::exec_bad_path(&self.path);
                    add(&mut problems, ExecField::Path, t);
                    None
                }
            },
        };
        let form = path.as_ref().map(|(_, f)| *f);

        let entry = paths(
            &mut problems,
            ExecField::Entry,
            "진입 파일",
            &self.entry_files,
            form,
        );
        let cwd = paths(
            &mut problems,
            ExecField::Cwd,
            "작업 폴더",
            &self.cwd_choices,
            form,
        );
        if lines_of(&self.cwd_choices).is_empty() {
            add(
                &mut problems,
                ExecField::Cwd,
                text::EXEC_CWD_NONE.to_owned(),
            );
        }
        let args = argv(&mut problems, ExecField::Args, "인자", &self.args);
        let resume_args = self.resume.then(|| {
            argv(
                &mut problems,
                ExecField::ResumeArgs,
                "이어서 시작 인자",
                &self.resume_args,
            )
        });

        // Environment: names by the daemon's rule, one name once (without case).
        let mut names = BTreeSet::new();
        let mut env_set = Vec::new();
        for line in lines_of(&self.env_set) {
            let Some((n, v)) = line.split_once('=') else {
                let t = text::exec_bad_env_set(line);
                add(&mut problems, ExecField::EnvSet, t);
                continue;
            };
            let allowed =
                rooms::check_env_name(n).is_ok() && rooms::check_env_name_allowed(n).is_ok();
            match (allowed, EnvName::new(n), EnvValue::new(v)) {
                (true, Ok(name), Ok(value)) => {
                    if names.insert(n.to_ascii_uppercase()) {
                        env_set.push(ExecEnvVar { name, value });
                    } else {
                        let t = text::exec_duplicate("환경 변수", n);
                        add(&mut problems, ExecField::EnvSet, t);
                    }
                }
                _ => {
                    let t = text::exec_bad_env_name(n);
                    add(&mut problems, ExecField::EnvSet, t);
                }
            }
        }
        let mut env_pass = Vec::new();
        for line in lines_of(&self.env_pass) {
            let allowed =
                rooms::check_env_name(line).is_ok() && rooms::check_env_name_allowed(line).is_ok();
            match (allowed, EnvName::new(line)) {
                (true, Ok(name)) => {
                    if names.insert(line.to_ascii_uppercase()) {
                        env_pass.push(name);
                    } else {
                        let t = text::exec_duplicate("환경 변수", line);
                        add(&mut problems, ExecField::EnvPass, t);
                    }
                }
                _ => {
                    let t = text::exec_bad_env_name(line);
                    add(&mut problems, ExecField::EnvPass, t);
                }
            }
        }

        let ttl = match self.ttl.parse::<u32>() {
            Ok(t)
                if (rooms::MIN_INTERACTION_TTL_SEC..=rooms::MAX_INTERACTION_TTL_SEC)
                    .contains(&t) =>
            {
                Some(t)
            }
            _ => {
                add(&mut problems, ExecField::Ttl, text::exec_bad_ttl(&self.ttl));
                None
            }
        };
        let pty = match (self.pty_rows.parse::<u16>(), self.pty_cols.parse::<u16>()) {
            (Ok(rows), Ok(cols))
                if (rooms::MIN_PTY_ROWS..=rooms::MAX_PTY_ROWS).contains(&rows)
                    && (rooms::MIN_PTY_COLS..=rooms::MAX_PTY_COLS).contains(&cols) =>
            {
                Some(ExecPty { rows, cols })
            }
            _ => {
                let t = text::exec_bad_pty(&self.pty_rows, &self.pty_cols);
                add(&mut problems, ExecField::Pty, t);
                None
            }
        };

        // The counts, with the wire limits.
        let entry =
            bounded::<_, EXEC_ENTRY_FILES_MAX>(&mut problems, ExecField::Entry, "진입 파일", entry);
        let args = bounded::<_, EXEC_ARGS_MAX>(&mut problems, ExecField::Args, "인자", args);
        let resume_args = match resume_args {
            None => Some(None),
            Some(r) => bounded::<_, EXEC_ARGS_MAX>(
                &mut problems,
                ExecField::ResumeArgs,
                "이어서 시작 인자",
                r,
            )
            .map(Some),
        };
        let cwd = bounded::<_, EXEC_CWD_MAX>(&mut problems, ExecField::Cwd, "작업 폴더", cwd);
        let env_set =
            bounded::<_, EXEC_ENV_MAX>(&mut problems, ExecField::EnvSet, "환경 변수", env_set);
        let env_pass = bounded::<_, EXEC_ENV_MAX>(
            &mut problems,
            ExecField::EnvPass,
            "넘겨받을 변수",
            env_pass,
        );

        if !problems.is_empty() {
            return Err(problems);
        }
        let (
            Some(name),
            Some((path, _)),
            Some(entry_files),
            Some(args),
            Some(resume_args),
            Some(cwd_choices),
            Some(env_set),
            Some(env_pass),
            Some(ttl),
            Some(pty_default),
        ) = (
            name,
            path,
            entry,
            args,
            resume_args,
            cwd,
            env_set,
            env_pass,
            ttl,
            pty,
        )
        else {
            return Err(problems);
        };
        let spec = ExecProfileSpec {
            name,
            path,
            shell: self.shell,
            entry_files,
            args,
            resume_args,
            cwd_choices,
            env_set,
            env_pass,
            approval: ExecApproval {
                sign_allow: self.sign_allow,
                detectors: self.detectors,
                interaction_ttl_sec: ttl,
            },
            readiness: self.readiness,
            pty_default,
        };
        if let Err(e) = daemon_rules(&spec) {
            return Err(vec![ExecProblem {
                field: ExecField::Profile,
                text: match e {
                    RoomError::ProfileForbiddenTarget => text::exec_path_forbidden(&self.path),
                    _ => text::EXEC_PROFILE_INVALID.to_owned(),
                },
            }]);
        }
        Ok(spec)
    }

    /// Whether the profile would be a shell: marked so, or by what it runs (the daemon's
    /// `classify`). `None`: the form is not valid yet.
    pub fn runs_as_shell(&self) -> Option<bool> {
        let spec = self.validate().ok()?;
        Some(spec_is_shell(&spec))
    }

    /// An empty form for a new profile whose working folder is the AI root folder, when one is
    /// set. The owner may change it; nothing is sent until the dialog is confirmed.
    pub fn new_in(ai_root: Option<&str>) -> Self {
        let mut f = ExecForm::new();
        f.fill_root(ai_root);
        f
    }

    /// Puts the AI root folder in an empty working-folder list. Returns whether it did. A list
    /// the owner typed is kept.
    pub fn fill_root(&mut self, ai_root: Option<&str>) -> bool {
        match ai_root.map(str::trim).filter(|r| !r.is_empty()) {
            Some(root) if lines_of(&self.cwd_choices).is_empty() => {
                self.cwd_choices = root.to_owned();
                true
            }
            _ => false,
        }
    }

    /// Fills the form with an AI CLI that the PC app found: its name, the executable, and for
    /// an npm install the script as the entry file and as the first argument (the daemon runs
    /// an interpreter as a CLI only then, `classify`). Other arguments, the resume arguments
    /// and the shell mark are cleared; the working folders are kept, or set to the AI root
    /// folder when empty. The policy (signature, detectors, readiness, screen size) is kept.
    pub fn fill_detected(&mut self, cli: &DetectedCli, ai_root: Option<&str>) {
        self.name = cli.kind.name().to_owned();
        self.path = cli.executable.clone();
        self.shell = false;
        self.entry_files = cli.entry.clone().unwrap_or_default();
        self.args = cli.entry.clone().unwrap_or_default();
        self.resume = false;
        self.resume_args.clear();
        self.fill_root(ai_root);
    }
}

/// Whether a problem is about an input of the "고급 설정" part of the form (opened when it has
/// one, so that the problem's input can be seen). Name, executable and working folders are
/// always shown.
pub fn is_advanced(field: ExecField) -> bool {
    !matches!(field, ExecField::Name | ExecField::Path | ExecField::Cwd)
}

/// The AI CLIs that the PC app looks for, to fill the form (`DetectedCli`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CliKind {
    ClaudeCode,
    Codex,
    Gemini,
}

impl CliKind {
    pub const ALL: [CliKind; 3] = [CliKind::ClaudeCode, CliKind::Codex, CliKind::Gemini];

    /// The profile name the form suggests.
    pub fn name(self) -> &'static str {
        match self {
            CliKind::ClaudeCode => "Claude Code",
            CliKind::Codex => "Codex",
            CliKind::Gemini => "Gemini CLI",
        }
    }

    /// The command typed in a terminal: also the name of the npm `bin` entry and its shim.
    pub fn command(self) -> &'static str {
        match self {
            CliKind::ClaudeCode => "claude",
            CliKind::Codex => "codex",
            CliKind::Gemini => "gemini",
        }
    }

    /// The npm package (the same names the MCP registration knows).
    pub fn package(self) -> &'static str {
        use bridge_rooms::mcp_reg::{claude, codex, gemini};
        match self {
            CliKind::ClaudeCode => claude::PACKAGE_NAMES[0],
            CliKind::Codex => codex::PACKAGE_NAMES[0],
            CliKind::Gemini => gemini::PACKAGE_NAMES[0],
        }
    }
}

/// One AI CLI found on this PC by reading files (nothing is run). Only a suggestion for the
/// form: the owner confirms it, and the daemon measures and checks the files itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedCli {
    pub kind: CliKind,
    /// From the package's `package.json` (or the install's own manifest), when there is one.
    pub version: Option<String>,
    /// The program to register: a real executable (on Windows an `.exe`), never a `.cmd` shim.
    pub executable: String,
    /// The script the interpreter runs (an npm install); `None` for a native program.
    pub entry: Option<String>,
}

fn add(problems: &mut Vec<ExecProblem>, field: ExecField, text: String) {
    problems.push(ExecProblem { field, text });
}

/// Absolute paths, one per line, of the form of the executable's path, each once.
fn paths(
    problems: &mut Vec<ExecProblem>,
    field: ExecField,
    label: &str,
    source: &str,
    form: Option<rooms::PathForm>,
) -> Vec<ExecPath> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines_of(source) {
        let shape = ExecPath::new(line)
            .ok()
            .and_then(|p| rooms::check_dir_path(p.as_str()).ok().map(|f| (p, f)));
        let Some((p, f)) = shape else {
            add(problems, field, text::exec_bad_item(label, line));
            continue;
        };
        if form.is_some_and(|expected| expected != f) {
            add(problems, field, text::exec_bad_item(label, line));
            continue;
        }
        let key = match f {
            rooms::PathForm::Windows => line.to_lowercase(),
            rooms::PathForm::Unix => line.to_owned(),
        };
        if seen.insert(key) {
            out.push(p);
        } else {
            add(problems, field, text::exec_duplicate(label, line));
        }
    }
    out
}

fn argv(
    problems: &mut Vec<ExecProblem>,
    field: ExecField,
    label: &str,
    source: &str,
) -> Vec<ExecArg> {
    let mut out = Vec::new();
    for line in lines_of(source) {
        match ExecArg::new(line) {
            Ok(a) => out.push(a),
            Err(_) => add(problems, field, text::exec_bad_item(label, line)),
        }
    }
    out
}

fn bounded<T, const MAX: usize>(
    problems: &mut Vec<ExecProblem>,
    field: ExecField,
    label: &str,
    items: Vec<T>,
) -> Option<Bounded<T, MAX>> {
    let n = items.len();
    let b = Bounded::new(items).ok();
    if b.is_none() {
        add(problems, field, text::exec_too_many(label, n, MAX));
    }
    b
}

/// The rules of `bridge_rooms::exec_profile` on a stand-in for the measured file: the path as
/// typed is also its canonical path, the hash and size are placeholders. The daemon measures the
/// real file and applies the same rules.
fn stand_in(spec: &ExecProfileSpec) -> Result<rooms::ExecProfileSpec, RoomError> {
    let path = spec.path.as_str();
    let form = rooms::check_executable_path(path)?;
    let file_id = match form {
        rooms::PathForm::Windows => rooms::FileId::Windows {
            volume_serial: 1,
            file_id: [1; 16],
        },
        rooms::PathForm::Unix => rooms::FileId::Unix { dev: 1, ino: 1 },
    };
    let argv = |a: &[ExecArg]| a.iter().map(|a| a.as_str().to_owned()).collect::<Vec<_>>();
    let mut rooms_spec = rooms::ExecProfileSpec {
        name: spec.name.as_str().to_owned(),
        class: rooms::ExecClass::Cli,
        requested_path: path.to_owned(),
        canonical_path: path.to_owned(),
        file_sha256: [0; 32],
        file_size: 1,
        file_id,
        entry_files: spec
            .entry_files
            .as_slice()
            .iter()
            .map(|e| rooms::EntryFile {
                path: e.as_str().to_owned(),
                sha256: [0; 32],
            })
            .collect(),
        args: argv(spec.args.as_slice()),
        resume_args: spec.resume_args.as_ref().map(|r| argv(r.as_slice())),
        cwd_choices: spec
            .cwd_choices
            .as_slice()
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect(),
        env_set: spec
            .env_set
            .as_slice()
            .iter()
            .map(|v| rooms::EnvVar {
                name: v.name.as_str().to_owned(),
                value: v.value.as_str().to_owned(),
            })
            .collect(),
        env_pass: spec
            .env_pass
            .as_slice()
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect(),
        access: rooms::ExecAccess::Workdir,
        converter: rooms::Converter::Universal,
        approval: rooms::ApprovalPolicy {
            sign_allow: spec.approval.sign_allow,
            detectors: match spec.approval.detectors {
                ExecDetectors::Off => rooms::Detectors::Off,
                ExecDetectors::Basic => rooms::Detectors::Basic,
            },
            interaction_ttl_sec: spec.approval.interaction_ttl_sec,
        },
        readiness: match spec.readiness {
            ExecReadiness::UserConfirm => rooms::Readiness::UserConfirm,
            ExecReadiness::FirstOutput => rooms::Readiness::FirstOutput,
        },
        pty_default: rooms::PtySize {
            rows: spec.pty_default.rows,
            cols: spec.pty_default.cols,
        },
    };
    // A shell by name (or a REPL) is one whether it was marked or not; the mark makes any shell.
    let class = rooms::classify(&rooms_spec)?;
    rooms_spec.class = if spec.shell {
        rooms::ExecClass::Shell
    } else {
        class
    };
    Ok(rooms_spec)
}

fn daemon_rules(spec: &ExecProfileSpec) -> Result<(), RoomError> {
    rooms::validate_exec_spec(&stand_in(spec)?)
}

/// Whether the spec, as the daemon classifies it, is a shell.
pub fn spec_is_shell(spec: &ExecProfileSpec) -> bool {
    stand_in(spec).is_ok_and(|s| s.class == rooms::ExecClass::Shell)
}

/// The working folders' labels of one listed profile: one input per folder, empty for none.
/// **Shown on the phone** instead of "폴더 N". Saving them needs no approval (display only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecLabelsForm {
    /// The profile as listed: its folders, the labels it has now, and its `digest`, which the
    /// save sends as `expectedDigest`.
    pub profile: ExecProfileView,
    /// One per folder of `profile`, as typed.
    pub labels: Vec<String>,
    /// The daemon run whose list showed `profile`.
    pub listed_in: Option<InstanceId>,
}

impl ExecLabelsForm {
    /// The form for a listed profile, filled with its labels.
    pub fn new(profile: &ExecProfileView, listed_in: Option<InstanceId>) -> Self {
        let now = profile.cwd_labels.as_slice();
        let labels = (0..profile.cwd_choices.as_slice().len())
            .map(|i| now.get(i).map_or(String::new(), |l| l.as_str().to_owned()))
            .collect();
        ExecLabelsForm {
            profile: profile.clone(),
            labels,
            listed_in,
        }
    }

    /// What to send, or one problem per bad label (`(folder index, text)`). Leading and trailing
    /// spaces are dropped; an empty input is no label.
    pub fn validate(&self) -> Result<ExecCwdLabelsSet, Vec<(usize, String)>> {
        let mut problems = Vec::new();
        let mut out = Vec::new();
        for (i, typed) in self.labels.iter().enumerate() {
            let t = typed.trim();
            let ok = t.is_empty() || rooms::check_cwd_label(t).is_ok();
            match (ok, ExecCwdLabel::new(t)) {
                (true, Ok(l)) => out.push(l),
                _ => problems.push((i, text::exec_bad_cwd_label(i, typed))),
            }
        }
        if out.len() > self.profile.cwd_choices.as_slice().len() {
            problems.push((0, text::EXEC_LABELS_TOO_MANY.to_owned()));
        }
        // The phone tells the folders apart by their labels: one label, one folder. (Only when
        // every label passed: then `out` has one entry per folder, in order.)
        if problems.is_empty() {
            for (i, l) in out.iter().enumerate() {
                if l.as_str().is_empty() {
                    continue;
                }
                if let Some(first) = out[..i].iter().position(|o| o == l) {
                    problems.push((i, text::exec_same_cwd_label(first, i)));
                }
            }
        }
        while out.last().is_some_and(|l| l.as_str().is_empty()) {
            out.pop();
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        let cwd_labels =
            Bounded::new(out).map_err(|_| vec![(0, text::EXEC_LABELS_TOO_MANY.to_owned())])?;
        // The digest of the profile as listed: the daemon refuses the labels if the profile
        // (its folders, their order) changed since.
        Ok(ExecCwdLabelsSet {
            profile_id: self.profile.profile_id.clone(),
            cwd_labels,
            expected_digest: self.profile.digest.clone(),
        })
    }
}

/// The daemon's default interaction time of a prompt, in seconds.
pub const DEFAULT_TTL_SEC: u32 = rooms::DEFAULT_INTERACTION_TTL_SEC;
/// The default screen size of a new profile.
pub const DEFAULT_PTY: ExecPty = ExecPty {
    rows: rooms::DEFAULT_PTY_ROWS,
    cols: rooms::DEFAULT_PTY_COLS,
};

/// The client's check of a spec that was not typed in the form (the command line): the same
/// rules as [`ExecForm::validate`] ends with. The daemon checks again.
pub fn check_spec(spec: &ExecProfileSpec) -> Result<(), String> {
    match rooms::check_executable_path(spec.path.as_str()) {
        Ok(_) => {}
        Err(RoomError::ProfileForbiddenTarget) => {
            return Err(text::exec_path_forbidden(spec.path.as_str()));
        }
        Err(_) => return Err(text::exec_bad_path(spec.path.as_str())),
    }
    daemon_rules(spec).map_err(|e| match e {
        RoomError::ProfileForbiddenTarget => text::exec_path_forbidden(spec.path.as_str()),
        _ => text::EXEC_PROFILE_INVALID.to_owned(),
    })
}
