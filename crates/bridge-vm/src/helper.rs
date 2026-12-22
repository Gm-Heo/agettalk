//! The helper service (Windows, LocalSystem): the pipe server and the real [`Env`].
//!
//! - Runs only as a service (no console mode), from its admin-only folder (checked at start).
//! - The pipe's descriptor allows SYSTEM and the owner's SID (recorded in HKLM by the elevated
//!   install) only, at medium integrity or higher; remote clients are rejected by the pipe itself.
//!   Every request is checked again against the client's token (its user must be the owner).
//! - One request per connection. Reads never block on a silent client: the server waits for the
//!   bytes with `PeekNamedPipe` and gives up after a few seconds. Nor do writes: an answer that
//!   the client does not read is cut off after a few seconds (`win::io_deadline`).
//! - The owner's ISO is opened while impersonating the client, so the helper can never be used
//!   to read a file that the client itself could not read.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::check;
use crate::desktop::{Desktop, PowerShellSpawn};
use crate::guest_relay;
use crate::hvsock::{self, HvSocket};
use crate::job::{Env, Helper, Job, Stored};
use crate::proto::{self, Refusal, Request, Response};
use crate::ps::{Runner, SystemPowerShell};
use crate::scripts::{self, Script};
use crate::win;

const MAX_CONNECTIONS: usize = 8;
const PIPE_BUFFER: u32 = 128 * 1024;
const READ_WAIT: Duration = Duration::from_secs(10);
/// Writing the answer: a client that does not read it gives up its pipe instance then.
const WRITE_WAIT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(15);

/// Checks that the helper's folder is admin-only.
const SELF_CHECK: Script = Script {
    name: "helper folder check",
    body: r#"Test-AdminOnly ([string]$in.dir);Out-Json @{ok=$true}
"#,
};

pub struct RealEnv {
    dir: PathBuf,
    owner: String,
    /// SHA-256 of the guest program next to the helper, read at start (empty if missing).
    guest_sha256: String,
}

fn script_timeout(script: &Script) -> Duration {
    let minutes = match script.name {
        n if n == scripts::ISO_INFO.name => 20,
        n if n == scripts::CREATE_VM.name => 10,
        _ => 3,
    };
    Duration::from_secs(minutes * 60)
}

impl Env for RealEnv {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn ps(&self, script: &Script, input: &Value) -> Result<Value, String> {
        SystemPowerShell {
            timeout: script_timeout(script),
        }
        .run(script, input)
        .map_err(|e| e.to_string())
    }

    fn save(&self, stored: &Stored) {
        let Ok(text) = serde_json::to_vec_pretty(stored) else {
            return;
        };
        let tmp = self.dir.join("state.json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, self.dir.join("state.json"));
        }
    }

    fn write_file(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        let _ = std::fs::remove_file(path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("write {path}: {e}"))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {path}: {e}"))
    }

    fn remove_file(&self, path: &str) {
        let _ = std::fs::remove_file(path);
    }

    fn copy_in(
        &self,
        src: &mut dyn Read,
        dest: &str,
        progress: &mut dyn FnMut(u64),
    ) -> Result<u64, String> {
        let _ = std::fs::remove_file(dest);
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .map_err(|e| format!("create {dest}: {e}"))?;
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0u64;
        let mut reported = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(|e| format!("read ISO: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("write {dest}: {e}"))?;
            done += n as u64;
            if done - reported >= 32 << 20 {
                progress(done);
                reported = done;
            }
        }
        out.sync_all().map_err(|e| format!("write {dest}: {e}"))?;
        progress(done);
        Ok(done)
    }

    fn time_zone(&self) -> Result<String, String> {
        let exe = win::system_program("tzutil.exe")?;
        let out = std::process::Command::new(exe)
            .arg("/g")
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn guest_exe(&self) -> Result<Vec<u8>, String> {
        read_guest_exe(&self.dir)
    }

    fn guest_sha256(&self) -> String {
        self.guest_sha256.clone()
    }

    fn guest(&self, vm_id: &str, body: &str) -> Response {
        guest_relay::relay(&HvSocket, vm_id, body)
    }

    fn owner_sid(&self) -> String {
        self.owner.clone()
    }
}

/// The guest program next to the helper (its admin-only folder): read whole, size-capped. It is
/// only ever handed to the VM as bytes, never run here.
fn read_guest_exe(dir: &Path) -> Result<Vec<u8>, String> {
    let path = dir.join(proto::GUEST_EXE);
    let f = File::open(&path).map_err(|e| format!("{}: {}", proto::GUEST_EXE, e.kind()))?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(crate::guest_tools::MAX_GUEST_EXE).unwrap_or(u64::MAX) + 1;
    f.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {}", proto::GUEST_EXE, e.kind()))?;
    if bytes.is_empty() || bytes.len() > crate::guest_tools::MAX_GUEST_EXE {
        return Err(format!("{}: size", proto::GUEST_EXE));
    }
    Ok(bytes)
}

/// `HKLM\SOFTWARE\AGETTALK\VmHelper\OwnerSid`, written by the elevated install.
fn read_owner_sid() -> Result<String, String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key = win::wide(r"SOFTWARE\AGETTALK\VmHelper".as_ref());
    let name = win::wide("OwnerSid".as_ref());
    let mut buf = vec![0u16; 256];
    let mut len = u32::try_from(buf.len() * 2).unwrap_or(0);
    // SAFETY: the strings are NUL-terminated; `buf` is writable for `len` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!("owner SID not recorded ({rc})"));
    }
    let n = (len as usize / 2).saturating_sub(1);
    let sid = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
    check::user_sid(&sid).map_err(|e| e.to_string())?;
    Ok(sid)
}

/// Impersonates the pipe's client until dropped; aborts if reverting fails.
struct Impersonation;

impl Impersonation {
    fn start(pipe: HANDLE) -> Result<Self, u32> {
        // SAFETY: `pipe` is an open, connected pipe; on success the guard reverts.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            // SAFETY: reads this thread's last error.
            return Err(unsafe { GetLastError() });
        }
        Ok(Impersonation)
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no preconditions; acts on this thread.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// The client's user SID (token read while impersonating, queried after reverting).
fn client_sid(pipe: HANDLE) -> Result<String, u32> {
    let mut raw: HANDLE = std::ptr::null_mut();
    let imp = Impersonation::start(pipe)?;
    // SAFETY: the thread pseudo-handle is valid; `raw` is writable; OpenAsSelf = TRUE.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) };
    // SAFETY: reads this thread's last error.
    let err = unsafe { GetLastError() };
    drop(imp);
    if ok == 0 {
        return Err(err);
    }
    // SAFETY: the call succeeded: `raw` is an open handle only we own.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    win::token_user_sid(token.as_handle())
}

/// Opens the ISO with the client's rights: read only, others may only read while it is copied.
fn open_as_client(pipe: HANDLE, path: &str) -> Result<(Box<dyn Read + Send>, u64), String> {
    let file = {
        let _imp = Impersonation::start(pipe).map_err(|e| format!("impersonation failed ({e})"))?;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    .map_err(|e| format!("the ISO could not be opened: {}", e.kind()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("the ISO path is not a file".into());
    }
    Ok((Box::new(file), meta.len()))
}

/// Waits until `n` bytes can be read without blocking.
fn wait_for(pipe: HANDLE, n: u32, deadline: Instant) -> bool {
    loop {
        let mut avail = 0u32;
        // SAFETY: `pipe` is open; only the count is asked for.
        let ok = unsafe {
            PeekNamedPipe(
                pipe,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return false;
        }
        if avail >= n {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Fills `buf` from the pipe by the bytes already there (never a blocking read), until
/// `deadline`. A guest request can be larger than the pipe's buffer, so the body is not waited
/// for as a whole.
fn read_by(pipe: &mut File, buf: &mut [u8], deadline: Instant) -> bool {
    let h = pipe.as_raw_handle();
    let mut got = 0usize;
    while got < buf.len() {
        if !wait_for(h, 1, deadline) {
            return false;
        }
        let mut avail = 0u32;
        // SAFETY: `h` is open; only the count is asked for.
        let ok = unsafe {
            PeekNamedPipe(
                h,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return false;
        }
        let n = (avail as usize).min(buf.len() - got);
        if pipe.read_exact(&mut buf[got..got + n]).is_err() {
            return false;
        }
        got += n;
    }
    true
}

/// One request: up to [`proto::MAX_FRAME`], a guest request up to
/// [`proto::MAX_GUEST_REQUEST_FRAME`] ([`proto::request_from_frame`]).
fn read_request(pipe: &mut File) -> Option<Request> {
    let deadline = Instant::now() + READ_WAIT;
    let mut len = [0u8; 4];
    if !read_by(pipe, &mut len, deadline) {
        return None;
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > proto::MAX_GUEST_REQUEST_FRAME {
        return None;
    }
    let mut body = zeroize::Zeroizing::new(vec![0u8; n]);
    if !read_by(pipe, &mut body, deadline) {
        return None;
    }
    proto::request_from_frame(&body).ok()
}

/// Writes the answer within [`WRITE_WAIT`]: a client that does not read it loses it, and the
/// connection's pipe instance and thread are free again.
fn answer(pipe: &mut File, resp: &Response) {
    let _ = win::io_deadline(WRITE_WAIT, || proto::write_response(pipe, resp));
}

fn handle(
    helper: &Arc<Helper<RealEnv>>,
    desktop: &Desktop<PowerShellSpawn>,
    owner: &str,
    mut pipe: File,
) {
    let h = pipe.as_raw_handle();
    let Some(req) = read_request(&mut pipe) else {
        answer(
            &mut pipe,
            &Response::Refused {
                reason: Refusal::BadRequest,
            },
        );
        return;
    };
    // The token of the client that sent this request (impersonation follows the last read).
    if client_sid(h).ok().as_deref() != Some(owner) {
        answer(
            &mut pipe,
            &Response::Refused {
                reason: Refusal::NotAllowed,
            },
        );
        return;
    }
    // The screen and input of the helper's own installed VM: the desktop session, never a job.
    if matches!(req, Request::Screen { .. } | Request::Input(_)) {
        let resp = match helper.desktop_vm() {
            Ok(vm) => desktop.serve(&vm, &req),
            Err(reason) => Response::Refused { reason },
        };
        answer(&mut pipe, &resp);
        return;
    }
    // A guest request: passed to the guest program of the helper's own installed VM, unread.
    // At most `MAX_GUEST_RELAYS` at once, so slow guest answers never take every pipe instance.
    if let Request::Guest { body } = req {
        // Wiped once relayed (a saved login's value, typed text).
        let body = zeroize::Zeroizing::new(body);
        let resp = match RelaySlot::take(&GUEST_RELAYS, MAX_GUEST_RELAYS) {
            None => Response::Refused {
                reason: Refusal::Busy,
            },
            Some(_slot) => match helper.desktop_vm() {
                Ok(vm) => guest_relay::relay(&HvSocket, &vm, &body),
                Err(reason) => Response::Refused { reason },
            },
        };
        drop(body);
        answer(&mut pipe, &resp);
        return;
    }
    // An update talks to the guest too (several requests in a row): it holds one relay slot.
    let _slot = if matches!(req, Request::GuestUpdate {}) {
        match RelaySlot::take(&GUEST_RELAYS, MAX_GUEST_RELAYS) {
            Some(slot) => Some(slot),
            None => {
                answer(
                    &mut pipe,
                    &Response::Refused {
                        reason: Refusal::Busy,
                    },
                );
                return;
            }
        }
    } else {
        None
    };
    let open = |path: &str| open_as_client(h, path);
    let (resp, job) = helper.accept(req, &open);
    answer(&mut pipe, &resp);
    drop(pipe);
    if let Some(job) = job {
        run_job(helper, job);
    }
}

/// Guest relays at once at most: each may hold its pipe instance for ~18 s (connect, write and
/// read waits), and the rest of the [`MAX_CONNECTIONS`] stay free for Stop, Status and Screen.
const MAX_GUEST_RELAYS: usize = 3;
static GUEST_RELAYS: AtomicUsize = AtomicUsize::new(0);

/// One of the counted relays; given back on drop (also on a panic).
struct RelaySlot<'a>(&'a AtomicUsize);

impl<'a> RelaySlot<'a> {
    /// A slot if fewer than `max` are taken.
    fn take(count: &'a AtomicUsize, max: usize) -> Option<Self> {
        // Taken first, given back at once if that was one too many.
        let slot = RelaySlot(count);
        (count.fetch_add(1, Ordering::SeqCst) < max).then_some(slot)
    }
}

impl Drop for RelaySlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn run_job(helper: &Arc<Helper<RealEnv>>, job: Job) {
    // Already on its own thread (one per connection): run it here.
    helper.run(job);
}

/// A security descriptor from SDDL, freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (LocalAlloc).
        unsafe { LocalFree(self.0) };
    }
}

/// SYSTEM and the owner: read and write. The label stops lower-integrity processes from writing.
pub fn pipe_sddl(owner: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x0012019b;;;{owner})S:(ML;;NW;;;ME)")
}

fn descriptor(owner: &str) -> Result<Descriptor, String> {
    let sddl = win::wide(pipe_sddl(owner).as_ref());
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and outlives the call; `sd` is writable.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err("pipe descriptor".into());
    }
    Ok(Descriptor(sd))
}

fn create_instance(sd: &Descriptor, first: bool) -> Result<File, u32> {
    let name = win::wide(proto::PIPE_NAME.as_ref());
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    // SAFETY: `name` and `attrs` (with a valid descriptor) outlive the call.
    let raw = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_CONNECTIONS as u32,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            &attrs,
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: reads this thread's last error.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: a new handle that only we own.
    Ok(unsafe { File::from_raw_handle(raw) })
}

/// Accepts clients forever. The first instance must be ours (no squatting on the name).
fn serve(
    helper: Arc<Helper<RealEnv>>,
    desktop: Arc<Desktop<PowerShellSpawn>>,
    owner: String,
) -> Result<(), String> {
    let sd = descriptor(&owner)?;
    let active = Arc::new(AtomicUsize::new(0));
    let mut first = true;
    loop {
        let pipe = match create_instance(&sd, first) {
            Ok(p) => p,
            Err(e) if first => return Err(format!("pipe could not be created ({e})")),
            Err(_) => {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        first = false;
        // SAFETY: `pipe` is a pipe server handle; blocking connect.
        let ok = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut()) };
        // SAFETY: reads this thread's last error.
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            continue;
        }
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue; // Dropping `pipe` closes it.
        }
        active.fetch_add(1, Ordering::SeqCst);
        let helper = helper.clone();
        let desktop = desktop.clone();
        let owner = owner.clone();
        let active = active.clone();
        std::thread::spawn(move || {
            handle(&helper, &desktop, &owner, pipe);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn start() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .ok_or("no program folder")?;
    let owner = read_owner_sid()?;
    let guest_sha256 = read_guest_exe(&dir)
        .map(|b| crate::guest_tools::sha256_hex(&b))
        .unwrap_or_default();
    let env = RealEnv {
        dir: dir.clone(),
        owner: owner.clone(),
        guest_sha256,
    };
    env.ps(&SELF_CHECK, &json!({ "dir": dir.to_string_lossy() }))
        .map_err(|e| format!("the helper folder is not admin-only: {e}"))?;
    // Best effort: without it only guest requests fail (unreachable); the rest still works.
    let _ = hvsock::register_service();
    let stored = std::fs::read(dir.join("state.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Stored>(&b).ok());
    let helper = Arc::new(Helper::load(env, stored));
    let desktop = Arc::new(Desktop::new(PowerShellSpawn));
    let ticker = helper.clone();
    let idle = desktop.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(TICK);
            ticker.tick();
            idle.idle(Instant::now());
        }
    });
    serve(helper, desktop, owner)
}

// ---- The service itself ----

static STATUS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn report(state: u32, exit_code: u32) {
    use windows_sys::Win32::System::Services::{
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_STATUS,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 5000,
    };
    let h = STATUS.load(Ordering::SeqCst);
    if !h.is_null() {
        // SAFETY: `h` came from RegisterServiceCtrlHandlerExW; `status` is valid.
        unsafe { SetServiceStatus(h, &status) };
    }
}

unsafe extern "system" fn control(
    code: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    use windows_sys::Win32::System::Services::{
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    };
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        report(SERVICE_STOP_PENDING, 0);
        // A job that is cut here is marked "interrupted" at the next start.
        // Exit only after this handler has returned: a process that ends inside it makes the
        // caller's stop request fail, although the service does stop.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            report(SERVICE_STOPPED, 0);
            std::process::exit(0);
        });
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_RUNNING, SERVICE_STOPPED,
    };
    let name = win::wide(proto::SERVICE_NAME.as_ref());
    // SAFETY: `name` is NUL-terminated; `control` lives for the whole process.
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null()) };
    if h.is_null() {
        return;
    }
    STATUS.store(h, Ordering::SeqCst);
    report(SERVICE_RUNNING, 0);
    // `start` only returns on an error.
    let _ = start();
    // ERROR_SERVICE_SPECIFIC_ERROR would need a code; 1 (ERROR_INVALID_FUNCTION) tells SCM it
    // failed, so the recovery action restarts it.
    report(SERVICE_STOPPED, 1);
}

/// The program's entry: only ever as a service.
pub fn main() -> i32 {
    use windows_sys::Win32::System::Services::{SERVICE_TABLE_ENTRYW, StartServiceCtrlDispatcherW};
    let mut name = win::wide(proto::SERVICE_NAME.as_ref());
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table ends with a null entry and outlives the call (which returns when the
    // service stops).
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        eprintln!(
            "agettalk-vm-helper runs only as the Windows service {} (install it from the agettalk admin GUI, 데스크톱 VM).",
            proto::SERVICE_NAME
        );
        return 2;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_descriptor_allows_system_and_the_owner_only() {
        let s = pipe_sddl("S-1-5-21-1-2-3-1001");
        assert_eq!(
            s,
            "D:P(A;;GA;;;SY)(A;;0x0012019b;;;S-1-5-21-1-2-3-1001)S:(ML;;NW;;;ME)"
        );
        assert!(descriptor("S-1-5-21-1-2-3-1001").is_ok());
    }

    #[test]
    fn guest_relays_are_capped_and_slots_come_back() {
        const _: () = assert!(MAX_GUEST_RELAYS < MAX_CONNECTIONS);
        let count = AtomicUsize::new(0);
        let a = RelaySlot::take(&count, 2).unwrap();
        let b = RelaySlot::take(&count, 2).unwrap();
        assert!(RelaySlot::take(&count, 2).is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
        drop(a);
        let c = RelaySlot::take(&count, 2).unwrap();
        drop((b, c));
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}
