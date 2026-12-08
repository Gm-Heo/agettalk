//! The Windows Firewall rule for the Bridge (owner decision 2026-12-07, hardened 2026-12-08).
//!
//! When the owner turns same-network or internet access on in the PC app and types its
//! confirmation word, the app asks Windows for administrator rights **once** (UAC) for the
//! system's own `netsh.exe` (`GetSystemDirectoryW`, i.e. `%SystemRoot%\System32`) and nothing
//! else. The program that gets the rights is Windows' own, in a folder only administrators can
//! write; never one of this install's programs (the install is per-user, so its folder is
//! user-writable). The unelevated GUI or CLI computes the whole netsh command line here: one
//! narrow inbound rule, program `agettalk-bridge.exe` next to the running program only, TCP
//! only, the service and pairing ports only, private and domain network profiles only. Whether
//! the rule exists is read first without rights (`show rule`), then exactly one elevated run:
//! `set rule ... new ...` (it exists) or `add rule` (not yet). Turning access off is one elevated
//! `delete rule`. Nothing here runs at install or when the Bridge starts; the GUI itself never
//! runs as administrator. Router port forwarding is the owner's own action and never done here.
//!
//! Everything that decides what is run is a pure function of its arguments ([`plan`],
//! [`show_command_line`], [`add_command_line`], [`set_command_line`], [`delete_command_line`],
//! [`apply`] with a [`Runner`]), so the tests check the exact command text with a fake runner and
//! never touch a real firewall rule. Only [`Netsh`] and [`apply_with_prompt`] (Windows) reach the
//! system.

use std::path::Path;

use crate::proto::NetworkSpec;

/// The rule's fixed name: how it is found, replaced and removed (also by the uninstaller). No
/// spaces, so that it needs no quoting on any command line.
pub const RULE_NAME: &str = "AGETTALK-Bridge";
/// The rule's description, shown in the Windows Firewall console.
pub const RULE_DESCRIPTION: &str = "AGETTALK-Bridge-inbound-TCP-made-by-agettalk";
/// The program that the rule allows, installed next to the GUI and the CLI.
pub const BRIDGE_EXE: &str = "agettalk-bridge.exe";
/// Lowest port the rule may name (the Bridge's own rule, `config::MIN_PORT`).
const MIN_PORT: u16 = 1024;

/// What one confirmed network save asks of the firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallStep {
    /// Make the rule for these two ports (or set the existing one to them).
    Allow {
        service_port: u16,
        pairing_port: u16,
    },
    /// Remove the rule.
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FirewallError {
    #[error("the firewall step's arguments are not valid")]
    BadArguments,
    #[error("the Bridge program path can't be used in a firewall rule")]
    BadProgramPath,
    #[error("the owner cancelled the administrator prompt")]
    Cancelled,
    #[error("the firewall command could not be started: {0}")]
    NotStarted(String),
    #[error("the firewall command failed (exit code {0})")]
    Failed(i64),
    #[error("Windows Firewall rules are only made on Windows")]
    Unsupported,
}

fn ports_ok(service: u16, pairing: u16) -> bool {
    service >= MIN_PORT && pairing >= MIN_PORT && service != pairing
}

fn on(s: &NetworkSpec) -> bool {
    s.lan_access || s.external_access
}

/// The step that a confirmed network save needs, from the saved settings before (`old`) and the
/// ones saved now (`new`). `old_unclear`: the newest earlier save's result is not known, so the
/// rule may be in either state. `None`: the rule stays as it is.
pub fn plan(old: &NetworkSpec, new: &NetworkSpec, old_unclear: bool) -> Option<FirewallStep> {
    let ports_changed =
        old.service_port != new.service_port || old.pairing_port != new.pairing_port;
    if on(new) {
        (old_unclear || !on(old) || ports_changed).then_some(FirewallStep::Allow {
            service_port: new.service_port,
            pairing_port: new.pairing_port,
        })
    } else {
        (old_unclear || on(old)).then_some(FirewallStep::Remove)
    }
}

/// The `netsh` arguments (after `netsh.exe`) that only read whether the rule exists. Needs no
/// rights: exit 0 when it does, [`NETSH_NO_MATCH`] when it doesn't.
pub fn show_command_line() -> String {
    format!("advfirewall firewall show rule name={RULE_NAME} dir=in")
}

/// The `netsh` arguments that remove the rule, as one command line.
pub fn delete_command_line() -> String {
    format!("advfirewall firewall delete rule name={RULE_NAME} dir=in")
}

/// Everything the rule says, after `add rule name=.. dir=in` or `set rule .. new`. The program
/// path is quoted; it must be absolute, name [`BRIDGE_EXE`], and hold no quote or control
/// character (Windows paths can't hold `"` anyway).
fn rule_fields(
    bridge_exe: &Path,
    service_port: u16,
    pairing_port: u16,
) -> Result<String, FirewallError> {
    if !ports_ok(service_port, pairing_port) {
        return Err(FirewallError::BadArguments);
    }
    let program = bridge_exe.to_str().ok_or(FirewallError::BadProgramPath)?;
    let named = bridge_exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(BRIDGE_EXE));
    if !bridge_exe.is_absolute()
        || !named
        || program.contains('"')
        || program.chars().any(char::is_control)
    {
        return Err(FirewallError::BadProgramPath);
    }
    Ok(format!(
        "action=allow program=\"{program}\" protocol=TCP localport={service_port},{pairing_port} \
         profile=private,domain edge=no enable=yes description={RULE_DESCRIPTION}"
    ))
}

/// The `netsh` arguments that add the rule for `bridge_exe`, as one command line.
pub fn add_command_line(
    bridge_exe: &Path,
    service_port: u16,
    pairing_port: u16,
) -> Result<String, FirewallError> {
    let fields = rule_fields(bridge_exe, service_port, pairing_port)?;
    Ok(format!(
        "advfirewall firewall add rule name={RULE_NAME} dir=in {fields}"
    ))
}

/// The `netsh` arguments that set every field of the existing rule(s) of [`RULE_NAME`] to what
/// [`add_command_line`] makes, as one command line: replacing it with one elevated run.
pub fn set_command_line(
    bridge_exe: &Path,
    service_port: u16,
    pairing_port: u16,
) -> Result<String, FirewallError> {
    let fields = rule_fields(bridge_exe, service_port, pairing_port)?;
    Ok(format!(
        "advfirewall firewall set rule name={RULE_NAME} dir=in new {fields}"
    ))
}

/// Runs `netsh.exe` with one command line and returns its exit code.
pub trait Runner {
    /// With this process's own rights: only ever [`show_command_line`].
    fn run(&mut self, command_line: &str) -> Result<i64, FirewallError>;
    /// With administrator rights (the one prompt): the one command that changes the rule.
    fn run_elevated(&mut self, command_line: &str) -> Result<i64, FirewallError>;
}

/// `netsh` ends with 1 when no rule matched a show or a delete.
pub const NETSH_NO_MATCH: i64 = 1;

/// One firewall step with at most one elevated `netsh` run. Every command line is checked
/// before anything runs. [`FirewallStep::Allow`]: reads whether the rule exists (no rights), then
/// `set` (it exists) or `add`. [`FirewallStep::Remove`]: `delete`, a missing rule counting as
/// removed.
pub fn apply(
    step: FirewallStep,
    bridge_exe: &Path,
    runner: &mut impl Runner,
) -> Result<(), FirewallError> {
    let command = match step {
        FirewallStep::Allow {
            service_port,
            pairing_port,
        } => {
            let add = add_command_line(bridge_exe, service_port, pairing_port)?;
            let set = set_command_line(bridge_exe, service_port, pairing_port)?;
            match runner.run(&show_command_line())? {
                0 => set,
                NETSH_NO_MATCH => add,
                code => return Err(FirewallError::Failed(code)),
            }
        }
        FirewallStep::Remove => delete_command_line(),
    };
    match (runner.run_elevated(&command)?, step) {
        (0, _) | (NETSH_NO_MATCH, FirewallStep::Remove) => Ok(()),
        (code, _) => Err(FirewallError::Failed(code)),
    }
}

/// The real `netsh.exe` of the Windows system folder (`GetSystemDirectoryW`; never one found on
/// `PATH`, in an environment variable or next to this program). `prompt`:
/// [`Runner::run_elevated`] asks for administrator rights for it (UAC); without, it runs with
/// this process's rights.
#[cfg(windows)]
pub struct Netsh {
    pub prompt: bool,
}

#[cfg(windows)]
impl Runner for Netsh {
    fn run(&mut self, command_line: &str) -> Result<i64, FirewallError> {
        use std::os::windows::process::CommandExt;
        let status = std::process::Command::new(elevate::system_netsh()?)
            .raw_arg(command_line)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| FirewallError::NotStarted(e.to_string()))?;
        Ok(status.code().map_or(-1, i64::from))
    }

    fn run_elevated(&mut self, command_line: &str) -> Result<i64, FirewallError> {
        if self.prompt {
            elevate::run_elevated(&elevate::system_netsh()?, command_line)
        } else {
            self.run(command_line)
        }
    }
}

/// One firewall step for this install, through the one administrator prompt for Windows'
/// `netsh.exe`: the rule names `agettalk-bridge.exe` next to the running program (the GUI and
/// the CLI are installed beside it). The caller's own process never gains rights, and no
/// program of this install is ever started as administrator.
#[cfg(windows)]
pub fn apply_with_prompt(step: FirewallStep) -> Result<(), FirewallError> {
    let exe = std::env::current_exe().map_err(|e| FirewallError::NotStarted(e.to_string()))?;
    let bridge = exe
        .parent()
        .map(|d| d.join(BRIDGE_EXE))
        .ok_or_else(|| FirewallError::NotStarted("program folder unknown".into()))?;
    apply(step, &bridge, &mut Netsh { prompt: true })
}

#[cfg(not(windows))]
pub fn apply_with_prompt(_step: FirewallStep) -> Result<(), FirewallError> {
    Err(FirewallError::Unsupported)
}

/// The one place with `unsafe` here: the system folder and the administrator prompt.
#[cfg(windows)]
mod elevate {
    #![allow(unsafe_code)]
    use super::FirewallError;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    /// `<system folder>\netsh.exe`, from `GetSystemDirectoryW` (not an environment variable).
    pub fn system_netsh() -> Result<PathBuf, FirewallError> {
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let unknown = || FirewallError::NotStarted("system folder unknown".into());
        let mut buf = vec![0u16; 260];
        loop {
            let cap = u32::try_from(buf.len()).map_err(|_| unknown())?;
            // SAFETY: `buf` is writable for `cap` u16s; the call writes at most that many.
            let n = usize::try_from(unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), cap) })
                .map_err(|_| unknown())?;
            if n == 0 || n > 32_768 {
                return Err(unknown());
            }
            if n < buf.len() {
                buf.truncate(n);
                break;
            }
            // Too small: `n` is the size needed, with the NUL.
            buf = vec![0u16; n];
        }
        let dir = PathBuf::from(std::ffi::OsString::from_wide(&buf));
        if !dir.is_absolute() {
            return Err(unknown());
        }
        Ok(dir.join("netsh.exe"))
    }

    /// Start `program` with `params` as administrator (the UAC prompt) and wait for it: its exit
    /// code. The caller's own process never gains rights.
    pub fn run_elevated(program: &Path, params: &str) -> Result<i64, FirewallError> {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, INFINITE, WaitForSingleObject,
        };
        use windows_sys::Win32::UI::Shell::{
            SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        };

        if !program.is_absolute() {
            return Err(FirewallError::BadProgramPath);
        }
        let wide = |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
        let verb = wide("runas".as_ref());
        let file = wide(program.as_os_str());
        let params = wide(params.as_ref());
        let mut info = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: 0, // SW_HIDE: netsh has nothing to show.
            ..Default::default()
        };
        // SAFETY: `info` is fully initialised, its strings are NUL-terminated and outlive the call.
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            // SAFETY: no arguments; reads this thread's last error.
            let err = unsafe { GetLastError() };
            return Err(if err == ERROR_CANCELLED {
                FirewallError::Cancelled
            } else {
                FirewallError::NotStarted(format!("Windows error {err}"))
            });
        }
        if info.hProcess.is_null() {
            return Err(FirewallError::NotStarted("no process handle".into()));
        }
        let mut code = 0u32;
        // SAFETY: `hProcess` is a process handle owned by us (SEE_MASK_NOCLOSEPROCESS); it is
        // closed exactly once below.
        let got = unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            let got = GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
            got
        };
        if got == 0 {
            return Err(FirewallError::NotStarted("exit code unknown".into()));
        }
        Ok(i64::from(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{LanAddress, RemoteHost};
    use std::path::PathBuf;

    fn spec(lan: bool, external: bool, service: u16, pairing: u16) -> NetworkSpec {
        NetworkSpec {
            server_name: None,
            lan_access: lan,
            lan_address: Some(LanAddress::new("192.168.0.10").unwrap()),
            service_port: service,
            pairing_port: pairing,
            external_access: external,
            external_host: Some(RemoteHost::new("home.example.net").unwrap()),
        }
    }

    #[test]
    fn plan_follows_the_switches_and_ports() {
        let off = spec(false, false, 18443, 18444);
        let lan = spec(true, false, 18443, 18444);
        let internet = spec(false, true, 18443, 18444);
        let allow = Some(FirewallStep::Allow {
            service_port: 18443,
            pairing_port: 18444,
        });
        assert_eq!(plan(&off, &lan, false), allow);
        assert_eq!(plan(&off, &internet, false), allow);
        // Already on, same ports: the rule stays.
        assert_eq!(plan(&lan, &internet, false), None);
        assert_eq!(plan(&lan, &lan, false), None);
        // A port changed: made again for the new ports.
        assert_eq!(
            plan(&lan, &spec(true, false, 28443, 18444), false),
            Some(FirewallStep::Allow {
                service_port: 28443,
                pairing_port: 18444
            })
        );
        assert_eq!(plan(&lan, &off, false), Some(FirewallStep::Remove));
        assert_eq!(plan(&internet, &off, false), Some(FirewallStep::Remove));
        assert_eq!(plan(&off, &off, false), None);
        // Unclear: either state may be on disk.
        assert_eq!(plan(&off, &off, true), Some(FirewallStep::Remove));
        assert_eq!(plan(&lan, &lan, true), allow);
    }

    fn exe() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\Users\Some One\AppData\Local\Programs\agettalk\agettalk-bridge.exe")
        } else {
            PathBuf::from("/opt/agettalk/agettalk-bridge.exe")
        }
    }

    const FIELDS: &str = "action=allow program=\"{}\" protocol=TCP localport=18443,18444 \
                          profile=private,domain edge=no enable=yes \
                          description=AGETTALK-Bridge-inbound-TCP-made-by-agettalk";

    fn fields() -> String {
        FIELDS.replace("{}", &exe().display().to_string())
    }

    #[test]
    fn command_lines_are_narrow() {
        assert_eq!(
            show_command_line(),
            "advfirewall firewall show rule name=AGETTALK-Bridge dir=in"
        );
        assert_eq!(
            delete_command_line(),
            "advfirewall firewall delete rule name=AGETTALK-Bridge dir=in"
        );
        assert_eq!(
            add_command_line(&exe(), 18443, 18444).unwrap(),
            format!(
                "advfirewall firewall add rule name=AGETTALK-Bridge dir=in {}",
                fields()
            )
        );
        assert_eq!(
            set_command_line(&exe(), 18443, 18444).unwrap(),
            format!(
                "advfirewall firewall set rule name=AGETTALK-Bridge dir=in new {}",
                fields()
            )
        );
        // Only the Bridge, by an absolute path, and only Bridge ports.
        for make in [add_command_line, set_command_line] {
            assert_eq!(
                make(Path::new("agettalk-bridge.exe"), 18443, 18444),
                Err(FirewallError::BadProgramPath)
            );
            assert_eq!(
                make(&exe().with_file_name("cmd.exe"), 18443, 18444),
                Err(FirewallError::BadProgramPath)
            );
            assert_eq!(make(&exe(), 443, 18444), Err(FirewallError::BadArguments));
            assert_eq!(make(&exe(), 18443, 18443), Err(FirewallError::BadArguments));
        }
    }

    /// Records what would run, with or without rights.
    #[derive(Default)]
    struct Fake {
        ran: Vec<String>,
        elevated: Vec<String>,
        show_code: i64,
        elevated_code: i64,
    }

    impl Runner for Fake {
        fn run(&mut self, command_line: &str) -> Result<i64, FirewallError> {
            self.ran.push(command_line.to_owned());
            Ok(self.show_code)
        }
        fn run_elevated(&mut self, command_line: &str) -> Result<i64, FirewallError> {
            self.elevated.push(command_line.to_owned());
            Ok(self.elevated_code)
        }
    }

    const ALLOW: FirewallStep = FirewallStep::Allow {
        service_port: 18443,
        pairing_port: 18444,
    };

    #[test]
    fn apply_elevates_netsh_exactly_once() {
        // No rule yet: one read without rights, then one elevated add.
        let mut fake = Fake {
            show_code: NETSH_NO_MATCH,
            ..Fake::default()
        };
        assert_eq!(apply(ALLOW, &exe(), &mut fake), Ok(()));
        assert_eq!(fake.ran, vec![show_command_line()]);
        assert_eq!(
            fake.elevated,
            vec![add_command_line(&exe(), 18443, 18444).unwrap()]
        );
        // The rule exists: one elevated set, never a delete and an add (two prompts).
        let mut fake = Fake::default();
        assert_eq!(apply(ALLOW, &exe(), &mut fake), Ok(()));
        assert_eq!(fake.ran, vec![show_command_line()]);
        assert_eq!(
            fake.elevated,
            vec![set_command_line(&exe(), 18443, 18444).unwrap()]
        );
        // Remove: one elevated delete, nothing read; a missing rule is already removed.
        for code in [0, NETSH_NO_MATCH] {
            let mut fake = Fake {
                elevated_code: code,
                ..Fake::default()
            };
            assert_eq!(apply(FirewallStep::Remove, &exe(), &mut fake), Ok(()));
            assert!(fake.ran.is_empty());
            assert_eq!(fake.elevated, vec![delete_command_line()]);
        }
    }

    #[test]
    fn apply_reports_failures_and_checks_before_running() {
        // A failed elevated add or set is reported.
        for show_code in [0, NETSH_NO_MATCH] {
            let mut fake = Fake {
                show_code,
                elevated_code: 5,
                ..Fake::default()
            };
            assert_eq!(
                apply(ALLOW, &exe(), &mut fake),
                Err(FirewallError::Failed(5))
            );
        }
        // An add or set finding no match is a failure, not "done".
        let mut fake = Fake {
            elevated_code: NETSH_NO_MATCH,
            ..Fake::default()
        };
        assert_eq!(
            apply(ALLOW, &exe(), &mut fake),
            Err(FirewallError::Failed(NETSH_NO_MATCH))
        );
        // The read failing otherwise: nothing elevated.
        let mut fake = Fake {
            show_code: 7,
            ..Fake::default()
        };
        assert_eq!(
            apply(ALLOW, &exe(), &mut fake),
            Err(FirewallError::Failed(7))
        );
        assert!(fake.elevated.is_empty());
        // A bad program path runs nothing at all.
        let mut fake = Fake::default();
        assert_eq!(
            apply(ALLOW, Path::new("relative.exe"), &mut fake),
            Err(FirewallError::BadProgramPath)
        );
        assert!(fake.ran.is_empty() && fake.elevated.is_empty());
    }

    /// The only program ever elevated is the system's `netsh.exe` (Windows only: it reads the
    /// real system folder, and starts nothing).
    #[cfg(windows)]
    #[test]
    fn netsh_is_the_system_one() {
        let netsh = elevate::system_netsh().unwrap();
        assert!(netsh.is_absolute());
        assert!(netsh.ends_with("netsh.exe"));
        let dir = netsh
            .parent()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        assert!(dir.ends_with(r"\system32"), "{dir}");
    }
}
