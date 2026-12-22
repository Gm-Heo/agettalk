//! `exec.*`: commands in Job Objects (a kill ends the whole tree), at most [`MAX_JOBS`] held, each
//! with a [`RING`]-byte buffer of its combined output. Output is shown as UTF-8 when it is UTF-8,
//! else decoded from the OEM code page (Korean console programs); PowerShell and cmd are set to
//! UTF-8 output first.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bridge_vm::guest_proto::{ExecState, GuestErrorCode, MAX_EXEC_OUTPUT, Shell};

use crate::sys::Fault;
use crate::win::process::{self, Child};

/// Jobs held at most (finished ones are dropped, oldest first, to make room).
pub const MAX_JOBS: usize = 8;
/// Output kept per job (bytes); older output is dropped.
pub const RING: usize = 1024 * 1024;
/// After the command ends: how long to wait for its last output.
const DRAIN_WAIT: Duration = Duration::from_millis(300);
/// `exec.kill`: how long to wait for the processes to end.
const KILL_WAIT_MS: u32 = 2000;

/// The environment variable that carries a PowerShell command to its wrapper.
pub const PS_COMMAND_VAR: &str = "AGETTALK_GUEST_COMMAND";

/// The last [`RING`] bytes of a job's output.
#[derive(Default)]
pub struct Ring {
    buf: VecDeque<u8>,
    total: u64,
}

impl Ring {
    pub fn push(&mut self, b: &[u8]) {
        let b = &b[b.len().saturating_sub(RING)..];
        let over = (self.buf.len() + b.len()).saturating_sub(RING);
        self.buf.drain(..over);
        self.buf.extend(b);
        self.total += b.len() as u64;
    }

    /// Bytes written so far.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// From byte `since` on (or from the oldest kept, then `dropped`), `max` bytes at most:
    /// `(first byte's offset, bytes, dropped)`.
    pub fn from(&self, since: u64, max: usize) -> (u64, Vec<u8>, bool) {
        let start = self.total - self.buf.len() as u64;
        let (s, dropped) = if since < start {
            (start, true)
        } else {
            (since.min(self.total), false)
        };
        let off = usize::try_from(s - start).unwrap_or(0);
        let n = (self.buf.len() - off).min(max);
        (s, self.buf.range(off..off + n).copied().collect(), dropped)
    }
}

/// A non-UTF-8 code page.
pub trait CodePage {
    fn decode(&self, b: &[u8]) -> String;
    /// The length of `b` without a character cut at its end.
    fn complete_len(&self, b: &[u8]) -> usize;
}

/// Output bytes → text: `(text, bytes used)`. `complete`: no more output follows these bytes
/// (else a character cut at the end is kept for the next read).
pub fn decode(raw: &[u8], complete: bool, cp: &dyn CodePage) -> (String, usize) {
    match std::str::from_utf8(raw) {
        Ok(s) => (s.to_owned(), raw.len()),
        // Valid UTF-8 up to a character cut at the end.
        Err(e) if e.error_len().is_none() => {
            if complete {
                (String::from_utf8_lossy(raw).into_owned(), raw.len())
            } else {
                let n = e.valid_up_to();
                (String::from_utf8_lossy(&raw[..n]).into_owned(), n)
            }
        }
        Err(_) => {
            let n = if complete {
                raw.len()
            } else {
                cp.complete_len(raw)
            };
            (cp.decode(&raw[..n]), n)
        }
    }
}

/// `b` is UTF-8, perhaps with a character cut at its end.
fn utf8_but_cut_end(b: &[u8]) -> bool {
    match std::str::from_utf8(b) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

/// The text of `ring` from `since`, at most [`MAX_EXEC_OUTPUT`] bytes: `(text, next, dropped)`.
pub fn text_from(
    ring: &Ring,
    since: u64,
    complete: bool,
    cp: &dyn CodePage,
) -> (String, u64, bool) {
    let (mut from, mut raw, dropped) = ring.from(since, MAX_EXEC_OUTPUT);
    if dropped {
        // The oldest kept byte may be inside a UTF-8 character: skip the rest of it, if what
        // follows is then UTF-8 (else the whole text would be taken for the OEM code page).
        let skip = raw
            .iter()
            .take(3)
            .take_while(|&&b| b & 0xC0 == 0x80)
            .count();
        if skip > 0 && utf8_but_cut_end(&raw[skip..]) {
            raw.drain(..skip);
            from += skip as u64;
        }
    }
    let mut take = raw.len();
    loop {
        let all = complete && from + take as u64 == ring.total();
        let (text, used) = decode(&raw[..take], all, cp);
        if text.len() <= MAX_EXEC_OUTPUT || take <= 1 {
            return (text, from + used as u64, dropped);
        }
        // Decoding grew the text (OEM → UTF-8): take fewer bytes.
        take = (take * MAX_EXEC_OUTPUT / text.len())
            .saturating_sub(8)
            .max(1);
    }
}

/// `arg` quoted for the C runtime's command-line rules.
pub fn quote_arg(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
}

/// PowerShell's wrapper: UTF-8 output, no progress bars, then the command (taken from
/// [`PS_COMMAND_VAR`], which is removed so the command's own children do not see it).
pub const PS_WRAPPER: &str = "$ProgressPreference='SilentlyContinue';\
$e=New-Object System.Text.UTF8Encoding $false;[Console]::OutputEncoding=$e;$OutputEncoding=$e;\
$c=$env:AGETTALK_GUEST_COMMAND;Remove-Item Env:AGETTALK_GUEST_COMMAND;. ([ScriptBlock]::Create($c))";

/// What to start: `(program, command line, extra environment variable)`.
pub struct Launch {
    pub program: Option<String>,
    pub line: String,
    pub env: Option<(&'static str, String)>,
}

/// The command line of a request. `system` is the system folder (`C:\Windows\System32`).
pub fn launch(command: &str, shell: Shell, args: &[String], system: &str) -> Result<Launch, Fault> {
    if shell != Shell::None && !args.is_empty() {
        return Err(Fault::bad("args are for shell none only"));
    }
    Ok(match shell {
        Shell::Powershell => {
            let program = format!(r"{system}\WindowsPowerShell\v1.0\powershell.exe");
            let utf16: Vec<u8> = PS_WRAPPER
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
            Launch {
                line: format!(
                    "\"{program}\" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
                ),
                program: Some(program),
                env: Some((PS_COMMAND_VAR, command.to_owned())),
            }
        }
        Shell::Cmd => {
            let program = format!(r"{system}\cmd.exe");
            // `/s /c "..."`: cmd takes everything between the first and the last quote as is.
            Launch {
                line: format!("\"{program}\" /d /s /c \"chcp 65001>nul & {command}\""),
                program: Some(program),
                env: None,
            }
        }
        Shell::None => {
            if command.contains('"') {
                return Err(Fault::bad("command is a program name or path"));
            }
            let mut line = String::new();
            if command.contains([' ', '\t']) {
                line.push('"');
                line.push_str(command);
                line.push('"');
            } else {
                line.push_str(command);
            }
            for a in args {
                line.push(' ');
                quote_arg(a, &mut line);
            }
            Launch {
                program: None,
                line,
                env: None,
            }
        }
    })
}

struct Job {
    child: Child,
    ring: Arc<Mutex<Ring>>,
    done: Receiver<()>,
    /// The output pipe has ended (every process that held it has ended).
    out_done: bool,
}

impl Job {
    fn poll_done(&mut self, wait: Duration) {
        if !self.out_done && self.done.recv_timeout(wait).is_ok() {
            self.out_done = true;
        }
    }
}

/// The jobs of `exec.*`.
pub struct Jobs {
    next_id: u32,
    jobs: BTreeMap<u32, Job>,
    cp: Box<dyn CodePage>,
}

impl Default for Jobs {
    fn default() -> Self {
        Self::new()
    }
}

impl Jobs {
    pub fn new() -> Self {
        Jobs {
            next_id: 1,
            jobs: BTreeMap::new(),
            cp: Box::new(process::OemCodePage::current()),
        }
    }

    /// Makes room for one more job: drops the oldest whose processes have all ended.
    fn make_room(&mut self) -> Result<(), Fault> {
        if self.jobs.len() < MAX_JOBS {
            return Ok(());
        }
        let idle = self
            .jobs
            .iter()
            .find(|(_, j)| j.child.active_processes() == 0)
            .map(|(&id, _)| id);
        match idle {
            Some(id) => {
                self.jobs.remove(&id);
                Ok(())
            }
            None => Err(Fault::failed(format!(
                "{MAX_JOBS} jobs are still running; end one with exec.kill or exec.killAll"
            ))),
        }
    }

    /// `exec.start`.
    pub fn start(
        &mut self,
        command: &str,
        shell: Shell,
        args: &[String],
        cwd: Option<&str>,
        wait_ms: u32,
    ) -> Result<ExecState, Fault> {
        let launch = launch(command, shell, args, &process::system_dir()?)?;
        let cwd = match cwd {
            Some(c) => c.to_owned(),
            None => std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\".into()),
        };
        if !std::path::Path::new(&cwd).is_dir() {
            return Err(Fault::new(
                GuestErrorCode::NotFound,
                "cwd is not an existing folder",
            ));
        }
        self.make_room()?;
        let (child, mut out) = process::spawn(&launch, &cwd)?;
        let ring = Arc::new(Mutex::new(Ring::default()));
        let (tx, done) = mpsc::channel();
        {
            let ring = ring.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut r) = ring.lock() {
                        r.push(&buf[..n]);
                    }
                }
                let _ = tx.send(());
            });
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let mut job = Job {
            child,
            ring,
            done,
            out_done: false,
        };
        if job.child.wait(wait_ms) {
            job.poll_done(DRAIN_WAIT);
        }
        let state = self.state_of(id, &mut job, 0);
        self.jobs.insert(id, job);
        Ok(state)
    }

    fn state_of(&self, id: u32, job: &mut Job, since: u64) -> ExecState {
        let exit_code = job.child.exit_code();
        if exit_code.is_some() {
            job.poll_done(Duration::ZERO);
        }
        let (output, next, dropped) = match job.ring.lock() {
            Ok(r) => text_from(&r, since, job.out_done, self.cp.as_ref()),
            Err(_) => (String::new(), since, false),
        };
        ExecState {
            job_id: id,
            running: exit_code.is_none(),
            exit_code,
            output,
            next,
            dropped,
        }
    }

    fn take(&mut self, id: u32) -> Result<Job, Fault> {
        self.jobs
            .remove(&id)
            .ok_or_else(|| Fault::new(GuestErrorCode::NotFound, "no such job"))
    }

    /// `exec.read`.
    pub fn read(&mut self, id: u32, since: u64) -> Result<ExecState, Fault> {
        let mut job = self.take(id)?;
        let state = self.state_of(id, &mut job, since);
        self.jobs.insert(id, job);
        Ok(state)
    }

    /// `exec.kill`: ends the job's processes; the answer's output is empty (`next` is where
    /// the output ends, `exec.read` still has it).
    pub fn kill(&mut self, id: u32) -> Result<ExecState, Fault> {
        let mut job = self.take(id)?;
        job.child.kill();
        if job.child.wait(KILL_WAIT_MS) {
            job.poll_done(DRAIN_WAIT);
        }
        let total = job.ring.lock().map_or(0, |r| r.total());
        let mut state = self.state_of(id, &mut job, total);
        state.output.clear();
        state.next = total;
        self.jobs.insert(id, job);
        Ok(state)
    }

    /// `exec.killAll`.
    pub fn kill_all(&mut self) {
        for job in self.jobs.values_mut() {
            job.child.kill();
        }
    }

    /// Processes still in the job (tests).
    pub fn active_processes(&self, id: u32) -> Option<u32> {
        self.jobs.get(&id).map(|j| j.child.active_processes())
    }

    /// Some job still has a process (a restart of the program would end it: kill-on-close).
    pub fn any_running(&self) -> bool {
        self.jobs.values().any(|j| j.child.active_processes() > 0)
    }

    /// Jobs held.
    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}
