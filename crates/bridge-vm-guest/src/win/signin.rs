//! `--keep-signed-in <account>`: one run of the SYSTEM task that keeps the VM signed in (made by
//! `SetupComplete.cmd`, every minute). Windows setup's last steps sign the account out again and
//! delete the automatic sign-in (seen on build 26300; a later boot had lost `DefaultPassword`
//! too). Once setup is over, each run writes the sign-in values again, keeps a copy of the
//! password and puts it back when it is gone and, after three runs with nobody signed in,
//! restarts the VM (at most three times in a row, and never in the first 15 minutes after a
//! boot: a slow VM was restarted in the middle of signing in). Native code on purpose: PowerShell took
//! minutes to start in a new VM.
#![allow(unsafe_code)]

use std::os::windows::process::CommandExt as _;

use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    RegGetValueW, RegSetKeyValueW,
};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::core::PCWSTR;

const SETUP: &str = r"SYSTEM\Setup";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const STATE: &str = r"SOFTWARE\AgettalkAutoLogon";
/// Runs with nobody signed in before a restart.
const IDLE_RUNS: u32 = 3;
/// Restarts in a row at most (a wrong password must not restart the VM for ever).
const MAX_RESTARTS: u32 = 3;
/// Windows is installing updates: a restart now could break them.
const UPDATE_PROCESSES: [&str; 2] = ["TiWorker.exe", "TrustedInstaller.exe"];
/// No restart this soon after a boot: signing in may still be going on.
const SETTLE_SECONDS: u64 = 15 * 60;
/// A process of a session that is signed in or signing in (setup's own screens included).
const SESSION_PROCESSES: [&str; 4] = [
    "explorer.exe",
    "userinit.exe",
    "msoobe.exe",
    "FirstLogonAnim.exe",
];

/// What one run does: the new `(idle, restarts)` and whether to restart now.
pub fn decide(signed_in: bool, uptime: u64, idle: u32, restarts: u32) -> (u32, u32, bool) {
    if signed_in {
        return (0, 0, false);
    }
    if uptime < SETTLE_SECONDS {
        return (0, restarts, false);
    }
    let idle = idle.saturating_add(1);
    if idle >= IDLE_RUNS && restarts < MAX_RESTARTS {
        (0, restarts + 1, true)
    } else {
        (idle, restarts, false)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn dword(key: &str, name: &str) -> u32 {
    let (key, name) = (wide(key), wide(name));
    let mut value = 0u32;
    let mut len = 4u32;
    // SAFETY: NUL-terminated names; `value` is writable for `len` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut len),
        )
    };
    if rc.is_ok() { value } else { 0 }
}

/// A text value's bytes (with its NUL), if it is there and not empty.
fn text(key: &str, name: &str) -> Option<Vec<u8>> {
    let (key, name) = (wide(key), wide(name));
    let mut buf = [0u8; 1024];
    let mut len = 1024u32;
    // SAFETY: NUL-terminated names; `buf` is writable for `len` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut len),
        )
    };
    // Two bytes are the NUL alone.
    (rc.is_ok() && len > 2).then(|| buf[..len as usize].to_vec())
}

/// Writes a value, making the key if it is missing.
fn set(key: &str, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> bool {
    let (key, name) = (wide(key), wide(name));
    let Ok(len) = u32::try_from(data.len()) else {
        return false;
    };
    // SAFETY: NUL-terminated names; `data` is readable for `len` bytes.
    unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            kind.0,
            Some(data.as_ptr().cast()),
            len,
        )
    }
    .is_ok()
}

fn set_text(key: &str, name: &str, value: &str) -> bool {
    let data: Vec<u8> = wide(value).iter().flat_map(|u| u.to_le_bytes()).collect();
    set(key, name, REG_SZ, &data)
}

/// One run; the exit code.
pub fn keep(account: &str) -> i32 {
    if dword(SETUP, "OOBEInProgress") != 0 || dword(SETUP, "SystemSetupInProgress") != 0 {
        return 0;
    }
    let written = set_text(WINLOGON, "AutoAdminLogon", "1")
        && set_text(WINLOGON, "DefaultUserName", account)
        && set_text(WINLOGON, "DefaultDomainName", ".");
    if !written {
        return 3;
    }
    // Winlogon already holds it in plain text (owner, 2026-12-19); the copy brings it back.
    match text(WINLOGON, "DefaultPassword") {
        Some(p) => _ = set(STATE, "Password", REG_SZ, &p),
        None => {
            if let Some(p) = text(STATE, "Password") {
                set(WINLOGON, "DefaultPassword", REG_SZ, &p);
            }
        }
    }
    // Without the process list nothing is known: never restart then.
    let Ok(procs) = super::procs::list() else {
        return 3;
    };
    let running = |names: &[&str]| {
        procs
            .iter()
            .any(|p| names.iter().any(|n| p.name.eq_ignore_ascii_case(n)))
    };
    let signed_in = running(&SESSION_PROCESSES);
    // Counted again from nothing once the updates are done.
    if !signed_in && running(&UPDATE_PROCESSES) {
        return if set(STATE, "Idle", REG_DWORD, &0u32.to_le_bytes()) {
            0
        } else {
            3
        };
    }
    // SAFETY: no arguments.
    let uptime = unsafe { GetTickCount64() } / 1000;
    let (idle, restarts, restart) = decide(
        signed_in,
        uptime,
        dword(STATE, "Idle"),
        dword(STATE, "Restarts"),
    );
    let saved = set(STATE, "Idle", REG_DWORD, &idle.to_le_bytes())
        && set(STATE, "Restarts", REG_DWORD, &restarts.to_le_bytes());
    // A restart that is not counted could repeat for ever.
    if !saved {
        return 3;
    }
    if restart {
        let Ok(system) = super::process::system_dir() else {
            return 3;
        };
        let started = std::process::Command::new(format!(r"{system}\shutdown.exe"))
            .args(["/r", "/f", "/t", "0"])
            .creation_flags(CREATE_NO_WINDOW.0)
            .status();
        if !started.is_ok_and(|s| s.success()) {
            return 3;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::decide;

    #[test]
    fn restarts_after_three_idle_runs_and_at_most_three_times() {
        let late = 3600;
        assert_eq!(decide(false, late, 0, 0), (1, 0, false));
        assert_eq!(decide(false, late, 1, 0), (2, 0, false));
        assert_eq!(decide(false, late, 2, 0), (0, 1, true));
        assert_eq!(decide(false, late, 2, 3), (3, 3, false));
        assert_eq!(decide(true, late, 2, 3), (0, 0, false));
        // Just booted: never, whatever was counted before.
        assert_eq!(decide(false, 60, 2, 1), (0, 1, false));
    }
}
