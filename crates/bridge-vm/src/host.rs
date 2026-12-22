//! The PC admin side (the GUI, without rights): reading the PC's state, talking to the helper,
//! and the few actions that need the administrator prompt. Every elevated action starts only a
//! program of the system folder (`powershell.exe` with a fixed script, `dism.exe`,
//! `vmconnect.exe`), never a program of the per-user install.

use serde::Deserialize;
use serde_json::json;

use crate::proto::Request;
use crate::scripts;

/// A request and its answer at most, when the helper answers at once (long jobs run after the
/// answer; the screen and input have their own limits in the helper).
pub const CALL_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// The same for a request whose script the helper runs before it answers (up to 3 minutes).
pub const SCRIPT_CALL_WAIT: std::time::Duration = std::time::Duration::from_secs(200);

/// The pipe client's time limit for `req`.
pub fn call_wait(req: &Request) -> std::time::Duration {
    match req {
        Request::Status {}
        | Request::Start {}
        | Request::Stop {}
        | Request::Retry {}
        | Request::ConfirmInstalled {}
        | Request::AttachGuestTools {}
        | Request::GuestUpdate {} => SCRIPT_CALL_WAIT,
        Request::ImportIso { .. }
        | Request::Install(_)
        | Request::Screen { .. }
        | Request::Input(_)
        | Request::Guest { .. } => CALL_WAIT,
    }
}

/// What [`scripts::HOST_CHECK`] reports.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostCheck {
    pub edition: String,
    pub hypervisor: bool,
    /// The Hyper-V management service's state (`Running`, `Stopped`), empty when missing.
    pub vmms: String,
    /// The helper service's state, empty when not installed.
    pub helper: String,
    pub ram_mb: u64,
    pub free_ram_mb: u64,
    #[serde(default)]
    pub drives: Vec<DriveInfo>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    pub letter: String,
    pub free_bytes: u64,
    pub format: String,
}

/// Hyper-V on this PC, as the screen shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HyperV {
    /// Windows Home: no Hyper-V.
    Unsupported,
    /// The feature is off: the screen offers to turn it on (administrator prompt, restart).
    Off,
    /// Turned on, but Windows has not restarted since (no hypervisor yet).
    NeedsRestart,
    On,
}

impl HostCheck {
    pub fn hyper_v(&self) -> HyperV {
        let e = self.edition.to_ascii_lowercase();
        if e.starts_with("core") || e == "home" {
            return HyperV::Unsupported;
        }
        match (self.vmms.is_empty(), self.hypervisor) {
            (true, _) => HyperV::Off,
            (false, false) => HyperV::NeedsRestart,
            (false, true) => HyperV::On,
        }
    }

    pub fn helper_installed(&self) -> bool {
        !self.helper.is_empty()
    }

    pub fn helper_running(&self) -> bool {
        self.helper.eq_ignore_ascii_case("running")
    }

    /// Fixed NTFS/ReFS drives that can hold the VM folder.
    pub fn vm_drives(&self) -> Vec<&DriveInfo> {
        self.drives
            .iter()
            .filter(|d| {
                d.letter.len() == 1
                    && d.letter.chars().all(|c| c.is_ascii_uppercase())
                    && (d.format.eq_ignore_ascii_case("ntfs")
                        || d.format.eq_ignore_ascii_case("refs"))
            })
            .collect()
    }

    /// The drive offered first: D when it can hold the VM, else the one with most free space.
    pub fn default_drive(&self) -> Option<char> {
        let drives = self.vm_drives();
        drives
            .iter()
            .find(|d| d.letter == "D")
            .or_else(|| drives.iter().max_by_key(|d| d.free_bytes))
            .and_then(|d| d.letter.chars().next())
    }
}

/// What an elevated action ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevatedOutcome {
    Done,
    /// Done; Windows must restart (enabling Hyper-V).
    RestartNeeded,
    Cancelled,
    Failed(String),
}

/// `dism.exe` exit code → outcome (3010 = done, restart needed).
pub fn dism_outcome(code: i64) -> ElevatedOutcome {
    match code {
        0 => ElevatedOutcome::Done,
        3010 => ElevatedOutcome::RestartNeeded,
        c => ElevatedOutcome::Failed(format!("dism 종료 코드 {c}")),
    }
}

/// An elevated script's exit code → outcome.
pub fn script_outcome(code: i64) -> ElevatedOutcome {
    match code {
        scripts::EXIT_OK => ElevatedOutcome::Done,
        scripts::EXIT_BAD_ARGUMENT => ElevatedOutcome::Failed("값이 올바르지 않습니다".into()),
        scripts::EXIT_HASH_MISMATCH => ElevatedOutcome::Failed(
            "복사한 도우미 파일이 확인한 파일과 다릅니다 (설치 중에 바뀌었을 수 있음)".into(),
        ),
        scripts::EXIT_NOT_OURS => {
            ElevatedOutcome::Failed("이 VM은 agettalk가 만든 VM이 아닙니다".into())
        }
        scripts::EXIT_UNSAFE_FOLDER => ElevatedOutcome::Failed(
            "폴더가 안전하지 않습니다 (링크이거나 다른 계정이 쓸 수 있음)".into(),
        ),
        scripts::EXIT_VM_EXISTS => {
            ElevatedOutcome::Failed("VM이 남아 있습니다. 먼저 VM을 삭제하세요".into())
        }
        c => ElevatedOutcome::Failed(format!("종료 코드 {c}")),
    }
}

/// The `dism.exe` arguments that turn Hyper-V on (with its management tools), without a restart.
pub const ENABLE_HYPERV_ARGS: &str =
    "/Online /Enable-Feature /FeatureName:Microsoft-Hyper-V-All /All /NoRestart /Quiet";

/// One program for [`scripts::INSTALL_HELPER`]: the file next to the GUI and the SHA-256
/// **built into the GUI** that its admin-only copy must have.
pub struct Shipped<'a> {
    pub source: &'a str,
    pub sha256: &'a str,
}

/// The data for [`scripts::INSTALL_HELPER`]: the helper and the guest program.
pub fn install_data(helper: &Shipped<'_>, guest: &Shipped<'_>, sid: &str) -> serde_json::Value {
    json!({
        "source": helper.source,
        "sha256": helper.sha256,
        "guestSource": guest.source,
        "guestSha256": guest.sha256,
        "sid": sid,
    })
}

/// The helper hash built into the GUI: 64 hex digits, lowercased.
pub fn expected_hash(h: &str) -> Result<String, crate::check::Invalid> {
    let h = h.trim();
    if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(h.to_ascii_lowercase())
    } else {
        Err(crate::check::Invalid("helperSha256"))
    }
}

/// `vmconnect.exe` arguments for the helper's VM (checked id only).
pub fn vmconnect_args(vm_id: &str) -> Result<String, crate::check::Invalid> {
    let id = crate::check::vm_id(vm_id)?;
    Ok(format!("localhost -G {id}"))
}

#[cfg(windows)]
pub use windows::*;

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::proto::{self, HELPER_EXE, Response};
    use crate::ps::{self, Runner, SystemPowerShell};
    use crate::win::{self, ElevateError};
    use sha2::Digest;

    fn elevated(program: &std::path::Path, params: &str) -> Result<i64, ElevatedOutcome> {
        win::run_elevated(program, params, false).map_err(|e| match e {
            ElevateError::Cancelled => ElevatedOutcome::Cancelled,
            ElevateError::NotStarted(s) => ElevatedOutcome::Failed(s),
        })
    }

    fn powershell() -> Result<std::path::PathBuf, ElevatedOutcome> {
        win::system_program(r"WindowsPowerShell\v1.0\powershell.exe")
            .map_err(ElevatedOutcome::Failed)
    }

    /// Reads the PC's state (no rights).
    pub fn check() -> Result<HostCheck, String> {
        let v = SystemPowerShell {
            timeout: std::time::Duration::from_secs(60),
        }
        .run(&scripts::HOST_CHECK, &json!({}))
        .map_err(|e| e.to_string())?;
        serde_json::from_value(v).map_err(|_| "PC 상태를 읽지 못했습니다".to_owned())
    }

    /// Turns Hyper-V on: one administrator prompt for the system's `dism.exe`.
    pub fn enable_hyper_v() -> ElevatedOutcome {
        let dism = match win::system_program("dism.exe") {
            Ok(p) => p,
            Err(e) => return ElevatedOutcome::Failed(e),
        };
        match elevated(&dism, ENABLE_HYPERV_ARGS) {
            Ok(code) => dism_outcome(code),
            Err(o) => o,
        }
    }

    /// The program `name` next to this GUI, and its SHA-256 (hex).
    pub fn shipped_source(name: &str) -> Result<(std::path::PathBuf, String), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let src = exe
            .parent()
            .map(|d| d.join(name))
            .ok_or("program folder unknown")?;
        let bytes = std::fs::read(&src).map_err(|_| format!("{name}를 찾을 수 없습니다"))?;
        Ok((src, hex::encode(sha2::Sha256::digest(&bytes))))
    }

    /// The file `name` next to the GUI, if it has the built-in hash `expected`.
    fn checked_source(name: &str, expected: &str) -> Result<std::path::PathBuf, ElevatedOutcome> {
        let (src, hash) = shipped_source(name).map_err(ElevatedOutcome::Failed)?;
        if hash != expected {
            return Err(ElevatedOutcome::Failed(format!(
                "{name} 파일이 이 프로그램과 함께 만들어진 파일이 아닙니다. 설치하지 않았습니다"
            )));
        }
        Ok(src)
    }

    /// Installs or updates the helper and its copy of the guest program: one administrator
    /// prompt for the system's PowerShell with [`scripts::INSTALL_HELPER`]. `helper`, `guest`:
    /// the SHA-256 of each **built into the GUI**. The files next to the GUI are in the per-user
    /// install folder, so the user's programs may replace them: each is checked against its
    /// built-in hash here, and the elevated script checks its admin-only copies against those
    /// hashes again (not against a hash of the files read here).
    pub fn install_helper(helper: Option<&str>, guest: Option<&str>) -> ElevatedOutcome {
        let (Some(helper), Some(guest)) = (
            helper.and_then(|h| expected_hash(h).ok()),
            guest.and_then(|h| expected_hash(h).ok()),
        ) else {
            return ElevatedOutcome::Failed(
                "이 빌드에는 도우미 확인값이 없어 설치할 수 없습니다 (installers/windows/build.ps1로 빌드하세요)"
                    .into(),
            );
        };
        let helper_src = match checked_source(HELPER_EXE, &helper) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let guest_src = match checked_source(proto::GUEST_EXE, &guest) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let sid = match win::current_user_sid() {
            Ok(s) => s,
            Err(e) => return ElevatedOutcome::Failed(e),
        };
        if crate::check::user_sid(&sid).is_err() {
            return ElevatedOutcome::Failed("이 계정의 SID 형식을 쓸 수 없습니다".into());
        }
        let data = install_data(
            &Shipped {
                source: &helper_src.to_string_lossy(),
                sha256: &helper,
            },
            &Shipped {
                source: &guest_src.to_string_lossy(),
                sha256: &guest,
            },
            &sid,
        );
        run_script(&scripts::INSTALL_HELPER, &data)
    }

    pub fn remove_helper() -> ElevatedOutcome {
        run_script(&scripts::REMOVE_HELPER, &json!({}))
    }

    /// Deletes the VM and its folder (the owner confirmed it on the screen first).
    pub fn delete_vm() -> ElevatedOutcome {
        run_script(&scripts::DELETE_VM, &json!({}))
    }

    fn run_script(script: &scripts::Script, data: &serde_json::Value) -> ElevatedOutcome {
        let program = match powershell() {
            Ok(p) => p,
            Err(o) => return o,
        };
        match elevated(&program, &ps::elevated_parameters(script, data)) {
            Ok(code) => script_outcome(code),
            Err(o) => o,
        }
    }

    /// Opens the VM's window with the system's `vmconnect.exe`. `as_admin`: through the
    /// administrator prompt (when the owner's account was not given access to the window).
    pub fn open_window(vm_id: &str, as_admin: bool) -> Result<(), String> {
        let args = vmconnect_args(vm_id).map_err(|e| e.to_string())?;
        let exe = win::system_program("vmconnect.exe")?;
        if as_admin {
            // Not waited for: vmconnect stays open.
            std::thread::spawn(move || {
                let _ = win::run_elevated(&exe, &args, true);
            });
            return Ok(());
        }
        std::process::Command::new(exe)
            .args(args.split(' '))
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum ClientError {
        #[error("도우미가 실행 중이 아닙니다")]
        NotRunning,
        #[error("파이프의 상대가 Windows 서비스가 아닙니다")]
        NotTheService,
        #[error("도우미와 통신하지 못했습니다: {0}")]
        Io(String),
    }

    /// The rights the client asks for on the pipe: read, and write of data only
    /// (`FILE_GENERIC_READ | FILE_WRITE_DATA`). Never `FILE_APPEND_DATA` (on a pipe: create an
    /// instance), which the pipe's DACL does not give the owner.
    pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_0089 | 0x0000_0002;

    /// One request to the helper. The pipe must belong to the helper service's own process (its
    /// PID, from the service manager) in session 0: a program of this user can't be that process,
    /// so a pipe of the same name made by such a program is refused before the request (which may
    /// hold a password) is sent.
    pub fn call(req: &Request) -> Result<Response, ClientError> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::SECURITY_IMPERSONATION;
        use windows_sys::Win32::System::Pipes::{
            GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
        };

        let mut tries = 0;
        let mut pipe = loop {
            match std::fs::OpenOptions::new()
                .access_mode(PIPE_CLIENT_ACCESS)
                // Impersonation level: the helper opens the owner's ISO as the owner.
                .security_qos_flags(SECURITY_IMPERSONATION)
                .open(proto::PIPE_NAME)
            {
                Ok(p) => break p,
                // ERROR_PIPE_BUSY: all instances in use.
                Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ClientError::NotRunning);
                }
                Err(e) => return Err(ClientError::Io(e.to_string())),
            }
        };
        let mut session = u32::MAX;
        // SAFETY: `pipe` is an open pipe client handle; `session` is writable.
        #[allow(unsafe_code)]
        let ok = unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut session) };
        if ok == 0 || session != 0 {
            return Err(ClientError::NotTheService);
        }
        let mut server = 0u32;
        // SAFETY: as above; `server` is writable.
        #[allow(unsafe_code)]
        let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) };
        let service = win::service_pid(proto::SERVICE_NAME).unwrap_or(0);
        if ok == 0 || server == 0 || server != service {
            return Err(ClientError::NotTheService);
        }
        // A helper that never answers (or never reads) does not keep this thread: the request
        // and its answer get [`call_wait`] together.
        win::io_deadline(call_wait(req), || {
            // Too large or not serialisable: refused before anything is written.
            let sent = match proto::write_request(&mut pipe, req) {
                Err(e @ (proto::FrameError::TooLarge | proto::FrameError::Json)) => {
                    return Err(ClientError::Io(e.to_string()));
                }
                other => other,
            };
            // A helper that refuses a request it can't take (a guest request to a helper older
            // than protocol 3) answers and closes before reading all of it: its answer is still
            // read, so the caller learns why.
            match (proto::read_response(&mut pipe), sent) {
                (Ok(resp), _) => Ok(resp),
                (Err(_), Err(e)) | (Err(e), Ok(())) => Err(ClientError::Io(e.to_string())),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(edition: &str, vmms: &str, hv: bool) -> HostCheck {
        HostCheck {
            edition: edition.into(),
            hypervisor: hv,
            vmms: vmms.into(),
            ..HostCheck::default()
        }
    }

    #[test]
    fn hyper_v_state() {
        assert_eq!(host("Core", "", false).hyper_v(), HyperV::Unsupported);
        assert_eq!(
            host("CoreSingleLanguage", "Running", true).hyper_v(),
            HyperV::Unsupported
        );
        assert_eq!(host("Professional", "", false).hyper_v(), HyperV::Off);
        assert_eq!(
            host("Professional", "Stopped", false).hyper_v(),
            HyperV::NeedsRestart
        );
        assert_eq!(host("Professional", "Running", true).hyper_v(), HyperV::On);
        assert_eq!(host("Enterprise", "Running", true).hyper_v(), HyperV::On);
    }

    #[test]
    fn parses_the_check_and_picks_a_drive() {
        let v = serde_json::json!({
            "edition": "Professional", "hypervisor": true, "vmms": "Running", "helper": "",
            "ramMb": 16000, "freeRamMb": 6000,
            "drives": [
                {"letter": "C", "freeBytes": 100, "format": "NTFS"},
                {"letter": "D", "freeBytes": 50, "format": "NTFS"},
                {"letter": "E", "freeBytes": 900, "format": "FAT32"}
            ]
        });
        let c: HostCheck = serde_json::from_value(v).unwrap();
        assert!(!c.helper_installed());
        assert_eq!(c.vm_drives().len(), 2);
        assert_eq!(c.default_drive(), Some('D'));
        let no_d = HostCheck {
            drives: c.drives[..1].to_vec(),
            ..c.clone()
        };
        assert_eq!(no_d.default_drive(), Some('C'));
    }

    #[test]
    fn requests_with_a_script_wait_longer() {
        for req in [
            Request::Status {},
            Request::Start {},
            Request::Stop {},
            Request::Retry {},
            Request::ConfirmInstalled {},
        ] {
            assert_eq!(call_wait(&req), SCRIPT_CALL_WAIT, "{req:?}");
        }
        let screen = Request::Screen {
            max_width: 1,
            max_bytes: 1,
        };
        assert_eq!(call_wait(&screen), CALL_WAIT);
        // A guest request takes the relay's connect, write and read limits within the call's.
        let guest = Request::Guest { body: "{}".into() };
        assert_eq!(call_wait(&guest), CALL_WAIT);
        assert!(
            crate::guest_relay::CONNECT_WAIT + 2 * crate::guest_relay::IO_WAIT
                < CALL_WAIT - std::time::Duration::from_secs(5)
        );
    }

    #[test]
    fn outcomes_and_arguments() {
        assert_eq!(dism_outcome(3010), ElevatedOutcome::RestartNeeded);
        assert_eq!(dism_outcome(0), ElevatedOutcome::Done);
        assert!(matches!(script_outcome(11), ElevatedOutcome::Failed(_)));
        assert_eq!(
            vmconnect_args("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0").unwrap(),
            "localhost -G 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
        );
        assert!(vmconnect_args("x -Other").is_err());
        assert_eq!(expected_hash(&"AB".repeat(32)).unwrap(), "ab".repeat(32));
        assert!(expected_hash("").is_err());
        assert!(expected_hash(&"zz".repeat(32)).is_err());
        assert!(expected_hash(&"ab".repeat(31)).is_err());
    }
}
