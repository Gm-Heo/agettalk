//! Getting the guest program (`crates/bridge-vm-guest`) into the VM (slice S4).
//!
//! The helper's admin-only copy (`%ProgramFiles%\agettalk-vm-helper\agettalk-vm-guest.exe`,
//! hash-checked by the elevated install) is the only source. Three ways in:
//! - **New VMs**: the answer media carries [`GUEST_FILE`]; the specialize pass copies it into the
//!   new Windows and `SetupComplete.cmd` (SYSTEM) runs [`install_lines`]
//!   (`crate::unattend::setup_complete`).
//! - **Installed VMs**: [`tools_iso`] (the exe and [`install_cmd`]) in a DVD drive; the owner
//!   runs `INSTALL.CMD` once inside the VM (it asks for elevation itself).
//! - **Updates**: [`push_update`] (`stage.write` chunks, then `stage.apply`) through the guest
//!   relay.
//!
//! The install puts the program in `C:\Program Files\agettalk-guest\`, makes the logon task
//! [`TASK_NAME`] for the signed-in account (its interactive session, highest run level, **no
//! execution time limit**) and turns the UAC prompt for administrators off (owner decision
//! 2026-12-18: elevation without a prompt; UAC itself stays on, so Store apps keep working).
//!
//! The guest is untrusted: the helper reads its answers only through
//! [`crate::guest_proto::decode_response`] (size-capped, closed types) and acts on nothing but
//! "the hash matches" and "the chunk was written".

use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::Digest as _;

use crate::guest_proto::{
    self, GuestErrorCode, GuestRequest, GuestResponse, Hello, MAX_CHUNK, TASK_NAME,
};
use crate::iso9660::{self, IsoError};
use crate::proto::{GuestFault, Refusal, Response};

/// The guest program's name on the answer media and the tools disc (ISO 9660 names are
/// upper-case).
pub const GUEST_FILE: &str = "AGTGUEST.EXE";
/// The install script on the tools disc.
pub const INSTALL_FILE: &str = "INSTALL.CMD";
/// The tools disc's volume label (what the owner sees in Explorer).
pub const TOOLS_LABEL: &str = "AGT_TOOLS";
/// The guest program's folder under the guest's `%ProgramFiles%`.
pub const GUEST_DIR: &str = "agettalk-guest";
/// The largest guest program the helper takes from its folder (the ISO writer's file limit;
/// the guest's own staging limit is larger).
pub const MAX_GUEST_EXE: usize = 16 * 1024 * 1024;
/// [`push_update`] as a whole at most (inside the client's 200 s for this request).
pub const UPDATE_WAIT: Duration = Duration::from_secs(150);

/// The account the logon task is for comes from `%AGT_USER%`, the file to install from
/// `%AGT_SRC%`; both are set by the caller (no quoting of names: PowerShell reads them from the
/// environment). A failed step sets `AGT_FAIL` (checked with `if defined`, which is read when it
/// runs, also inside a parenthesised block).
const INSTALL_LINES: &[&str] = &[
    // No UAC prompt for administrators (elevation without asking); UAC itself stays on.
    r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin /t REG_DWORD /d 0 /f >nul 2>&1"#,
    r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v PromptOnSecureDesktop /t REG_DWORD /d 0 /f >nul 2>&1"#,
    // An earlier version (re-install): ended, and its image released before the copy.
    r#"schtasks /End /TN AgettalkVmGuest >nul 2>&1"#,
    r#"taskkill /F /IM agettalk-vm-guest.exe >nul 2>&1"#,
    r#"ping -n 3 127.0.0.1 >nul 2>&1"#,
    r#"mkdir "%ProgramFiles%\agettalk-guest" >nul 2>&1"#,
    r#"copy /y "%AGT_SRC%" "%ProgramFiles%\agettalk-guest\agettalk-vm-guest.exe" >nul 2>&1"#,
    r#"if errorlevel 1 set AGT_FAIL=copy"#,
    // The task: the account's interactive session, highest run level, no time limit. At logon,
    // and every minute (a running program is left alone): the automatic first sign-in may come
    // before the task is registered, and a program that ended comes back.
    r#"if not defined AGT_FAIL "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';$q=[char]34;$x=$q+$env:ProgramFiles+'\agettalk-guest\agettalk-vm-guest.exe'+$q;$a=New-ScheduledTaskAction -Execute $x;$t=New-ScheduledTaskTrigger -AtLogOn -User $env:AGT_USER;$r=New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1);$p=New-ScheduledTaskPrincipal -UserId $env:AGT_USER -LogonType Interactive -RunLevel Highest;$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew;Register-ScheduledTask -TaskName AgettalkVmGuest -Action $a -Trigger @($t,$r) -Principal $p -Settings $s -Force|Out-Null""#,
    r#"if not defined AGT_FAIL if errorlevel 1 set AGT_FAIL=task"#,
];

/// The guest-side install steps, shared by `SetupComplete.cmd` and `INSTALL.CMD` (see
/// [`INSTALL_LINES`] for what the caller sets).
pub fn install_lines() -> Vec<String> {
    debug_assert!(INSTALL_LINES.iter().any(|l| l.contains(TASK_NAME)));
    INSTALL_LINES.iter().map(|l| (*l).to_owned()).collect()
}

/// `INSTALL.CMD` on the tools disc: asks for elevation itself (one UAC prompt while the VM still
/// has them), then installs from the disc and starts the task at once. The work is one
/// parenthesised block, which cmd reads whole before it runs: the helper takes the disc out once
/// the program answers, and cmd never reads the file again after that. ASCII only (cmd reads it
/// in the OEM code page).
pub fn install_cmd() -> String {
    let mut lines: Vec<String> = [
        "@echo off",
        "setlocal",
        r#"set "AGT_SELF=%~f0""#,
        r#"set "AGT_SRC=%~dp0AGTGUEST.EXE""#,
        r#"set "AGT_USER=%USERDOMAIN%\%USERNAME%""#,
        "set AGT_FAIL=",
        r#""%SystemRoot%\System32\fltmc.exe" >nul 2>&1"#,
        "if errorlevel 1 (",
        r#""%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Start-Process -FilePath $env:AGT_SELF -Verb RunAs""#,
        "exit /b",
        ")",
        "(",
        "echo Installing the agettalk guest program...",
    ]
    .iter()
    .map(|l| (*l).to_owned())
    .collect();
    lines.extend(install_lines());
    lines.extend(
        [
            r#"if not defined AGT_FAIL schtasks /Run /TN AgettalkVmGuest >nul 2>&1"#,
            "if defined AGT_FAIL (echo The install FAILED. Run INSTALL.CMD again.) else (echo Done. The agettalk PC app shows the guest program as connected in a moment.)",
            "pause",
            "exit /b 0",
            ")",
            "",
        ]
        .iter()
        .map(|l| (*l).to_owned()),
    );
    lines.join("\r\n")
}

/// The tools disc: the guest program and [`install_cmd`].
pub fn tools_iso(exe: &[u8]) -> Result<Vec<u8>, IsoError> {
    if exe.len() > MAX_GUEST_EXE {
        return Err(IsoError::TooLarge);
    }
    let cmd = install_cmd();
    iso9660::build_labeled(
        TOOLS_LABEL,
        &[(GUEST_FILE, exe), (INSTALL_FILE, cmd.as_bytes())],
    )
}

/// The lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The text of a `hello` ([`crate::proto::Request::Guest`]'s body).
pub fn hello_body() -> String {
    serde_json::to_string(&GuestRequest::Hello {}).unwrap_or_default()
}

/// The guest program's `hello` out of the helper's answer to [`hello_body`]: checked
/// ([`guest_proto::decode_response`]); anything else is a refusal.
pub fn read_hello(resp: Response) -> Result<Hello, Refusal> {
    match answer(resp)? {
        GuestResponse::Hello(h) => Ok(h),
        other => Err(unexpected(&other)),
    }
}

fn answer(resp: Response) -> Result<GuestResponse, Refusal> {
    match resp {
        Response::Guest { body } => {
            guest_proto::decode_response(&body).map_err(|_| Refusal::Guest(GuestFault::BadAnswer))
        }
        Response::Refused { reason } => Err(reason),
        _ => Err(Refusal::Guest(GuestFault::BadAnswer)),
    }
}

/// A guest error becomes a short, fixed text (its code only: the message is the guest's).
/// `busy` (jobs still run, the update must wait) is [`Refusal::Busy`]: the Bridge tries again
/// later instead of counting it as a failed update.
fn unexpected(r: &GuestResponse) -> Refusal {
    match r {
        GuestResponse::Error {
            code: GuestErrorCode::Busy,
            ..
        } => Refusal::Busy,
        GuestResponse::Error { code, .. } => {
            Refusal::Failed(format!("the guest program refused ({code:?})"))
        }
        _ => Refusal::Guest(GuestFault::BadAnswer),
    }
}

fn ask(
    call: &mut dyn FnMut(&str) -> Response,
    req: &GuestRequest,
    deadline: Instant,
) -> Result<GuestResponse, Refusal> {
    if Instant::now() >= deadline {
        return Err(Refusal::Guest(GuestFault::Timeout));
    }
    let body =
        guest_proto::encode_request(req).map_err(|_| Refusal::Failed("guest request".into()))?;
    answer(call(&body))
}

/// What [`push_update`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Updated {
    /// The guest program already was this version.
    AlreadyCurrent,
    /// The new version is in place; the guest program restarts itself.
    Applied,
}

/// Brings the guest program to `exe`: `hello`, and unless it reports `exe`'s SHA-256 already,
/// `stage.write` in chunks of [`MAX_CHUNK`] (each answer must be `wrote` with the size so far)
/// and `stage.apply` (must be `done`). `call` sends one request text (the guest relay). Stops at
/// the first refusal or at `deadline`.
pub fn push_update(
    call: &mut dyn FnMut(&str) -> Response,
    exe: &[u8],
    deadline: Instant,
) -> Result<Updated, Refusal> {
    if exe.is_empty() || exe.len() > MAX_GUEST_EXE {
        return Err(Refusal::Failed("the helper's guest program".into()));
    }
    let sha256 = sha256_hex(exe);
    match ask(call, &GuestRequest::Hello {}, deadline)? {
        GuestResponse::Hello(h) if h.exe_sha256 == sha256 => return Ok(Updated::AlreadyCurrent),
        GuestResponse::Hello(_) => {}
        other => return Err(unexpected(&other)),
    }
    let mut offset = 0u64;
    for chunk in exe.chunks(MAX_CHUNK) {
        let req = GuestRequest::StageWrite {
            offset,
            data: base64::engine::general_purpose::STANDARD.encode(chunk),
        };
        offset += chunk.len() as u64;
        match ask(call, &req, deadline)? {
            GuestResponse::Wrote { size } if size == offset => {}
            GuestResponse::Wrote { .. } => {
                return Err(Refusal::Failed(
                    "the guest program staged another size".into(),
                ));
            }
            other => return Err(unexpected(&other)),
        }
    }
    match ask(call, &GuestRequest::StageApply { sha256 }, deadline)? {
        GuestResponse::Done {} => Ok(Updated::Applied),
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;
