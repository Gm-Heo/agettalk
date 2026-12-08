//! Keep SSH/DB secrets out of crash dumps (gap L6, request §2A "메모리").
//!
//! What the Bridge holds in memory for SSH/DB rooms: a DB password, an SSH password or
//! keyboard-interactive answers, a key passphrase (each only in a `secret.submit` buffer:
//! `Zeroizing`, and its pages locked best effort, `bridge_rooms::secret_mem`), and a decrypted
//! SSH private key.
//!
//! **How long a decrypted key stays in memory.** `bridge-remote` decrypts the stored OpenSSH key
//! with the passphrase when a connection authenticates (bcrypt-pbkdf, at most 200 rounds, about
//! 1.4 s); the passphrase buffer is wiped right after. The decrypted key is then handed to russh,
//! which signs with it once the server accepts the public key, and drops it when the
//! authentication ends: at most the SSH authentication time limit (30 s, `ssh.rs`) after the
//! decryption, usually well under a second. It is never written anywhere. Russh keeps the key
//! material in its own types (ed25519/ecdsa secrets that wipe themselves on drop); a copy made
//! by the allocator while it moved is not wiped (see T39 in the threat model for the
//! keyboard-interactive answers, which russh copies once without wiping).
//!
//! **What this module does at start (best effort, each failure only logged):**
//! - Windows: `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)` (this process: a Windows Error
//!   Reporting report has no heap), and `WerAddExcludedApplication(<exe name>, FALSE)` (this
//!   user only: no WER report at all for the Bridge's executable name). The latter writes one
//!   value below `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`;
//!   it is the documented per-user mechanism and needs no administrator. It is **not** called by
//!   tests (they use [`FakeHardening`]), and never in a `test-hooks` build.
//! - Linux and macOS: the soft `RLIMIT_CORE` 0, and on Linux `PR_SET_DUMPABLE` 0
//!   (`bridge_os::process::keep_out_of_core_dumps`; on Linux the unlock path already does it,
//!   this covers macOS too).
//!
//! **Not covered:** a full memory dump of the machine (kernel crash dump, hibernation file), an
//! administrator or root reading the process, a debugger the owner attaches, swap of memory
//! that is not locked (locking is best effort and limited by the OS's quota), and copies made by
//! third-party code (russh, the DB drivers) that are not wiped.

/// The three steps, behind a trait so that tests never touch the real registry.
pub trait ProcessHardening {
    /// Windows: no heap in this process's error reports.
    fn exclude_heap_from_reports(&self) -> Result<(), String>;
    /// Windows: no error report for `exe_name`, for this user (writes below HKCU).
    fn exclude_from_reports(&self, exe_name: &str) -> Result<(), String>;
    /// Linux and macOS: no core file (and Linux: not dumpable).
    fn no_core_dumps(&self) -> Result<(), String>;
}

/// What [`harden`] could do. Failures are logged; the Bridge runs anyway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hardened {
    pub heap_excluded: bool,
    pub app_excluded: bool,
    pub core_dumps_off: bool,
}

/// Run the steps of this platform.
pub fn harden(h: &dyn ProcessHardening, exe_name: Option<&str>) -> Hardened {
    let mut out = Hardened::default();
    let step = |what: &str, r: Result<(), String>| match r {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "could not {what}; secrets may appear in a crash dump");
            false
        }
    };
    if cfg!(windows) {
        out.heap_excluded = step(
            "keep the heap out of error reports",
            h.exclude_heap_from_reports(),
        );
        out.app_excluded = match exe_name {
            Some(name) if is_exe_name(name) => step(
                "exclude the Bridge from error reports",
                h.exclude_from_reports(name),
            ),
            _ => step(
                "exclude the Bridge from error reports",
                Err("no usable executable name".into()),
            ),
        };
    } else {
        out.core_dumps_off = step("turn core dumps off", h.no_core_dumps());
    }
    out
}

/// A plain file name (no folder), as WER compares it.
fn is_exe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}

/// The executable's own file name, for [`harden`].
pub fn current_exe_name() -> Option<String> {
    std::env::current_exe()
        .ok()?
        .file_name()?
        .to_str()
        .map(str::to_owned)
}

/// The real steps.
pub struct SystemHardening;

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::os::windows::ffi::OsStrExt;

    const WER_FAULT_REPORTING_FLAG_NOHEAP: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WerSetFlags(flags: u32) -> i32;
    }
    #[link(name = "wer")]
    unsafe extern "system" {
        fn WerAddExcludedApplication(exe_name: *const u16, all_users: i32) -> i32;
    }

    pub(super) fn no_heap() -> Result<(), String> {
        // SAFETY: takes a plain flag word.
        let hr = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
        if hr < 0 {
            return Err(format!("WerSetFlags: HRESULT 0x{hr:08X}"));
        }
        Ok(())
    }

    pub(super) fn exclude(exe_name: &str) -> Result<(), String> {
        let wide: Vec<u16> = std::ffi::OsStr::new(exe_name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated and outlives the call; `FALSE`: this user only.
        let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        if hr < 0 {
            return Err(format!("WerAddExcludedApplication: HRESULT 0x{hr:08X}"));
        }
        Ok(())
    }
}

impl ProcessHardening for SystemHardening {
    fn exclude_heap_from_reports(&self) -> Result<(), String> {
        #[cfg(windows)]
        return sys::no_heap();
        #[cfg(not(windows))]
        Err("not Windows".into())
    }

    fn exclude_from_reports(&self, exe_name: &str) -> Result<(), String> {
        #[cfg(windows)]
        return sys::exclude(exe_name);
        #[cfg(not(windows))]
        {
            let _ = exe_name;
            Err("not Windows".into())
        }
    }

    fn no_core_dumps(&self) -> Result<(), String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return bridge_os::process::keep_out_of_core_dumps().map_err(|e| e.to_string());
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        Err("unsupported platform".into())
    }
}

/// Records the calls; fails the steps it is told to. For tests.
#[derive(Debug, Default)]
pub struct FakeHardening {
    pub fail: bool,
    pub calls: std::sync::Mutex<Vec<String>>,
}

impl FakeHardening {
    fn call(&self, what: String) -> Result<(), String> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(what);
        }
        if self.fail {
            Err("refused".into())
        } else {
            Ok(())
        }
    }
}

impl ProcessHardening for FakeHardening {
    fn exclude_heap_from_reports(&self) -> Result<(), String> {
        self.call("noheap".into())
    }
    fn exclude_from_reports(&self, exe_name: &str) -> Result<(), String> {
        self.call(format!("exclude {exe_name}"))
    }
    fn no_core_dumps(&self) -> Result<(), String> {
        self.call("nocore".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_steps_of_this_platform_run_and_failures_are_only_reported() {
        let fake = FakeHardening::default();
        let done = harden(&fake, Some("agettalk-bridge.exe"));
        let calls = fake.calls.lock().unwrap().clone();
        if cfg!(windows) {
            assert_eq!(calls, ["noheap", "exclude agettalk-bridge.exe"]);
            assert!(done.heap_excluded && done.app_excluded && !done.core_dumps_off);
        } else {
            assert_eq!(calls, ["nocore"]);
            assert!(done.core_dumps_off && !done.heap_excluded);
        }
        let failing = FakeHardening {
            fail: true,
            ..FakeHardening::default()
        };
        assert_eq!(harden(&failing, Some("a.exe")), Hardened::default());
    }

    #[test]
    fn only_a_plain_file_name_is_ever_excluded() {
        let fake = FakeHardening::default();
        for bad in [
            None,
            Some(""),
            Some(r"C:\x\a.exe"),
            Some("a/b.exe"),
            Some("a\nb"),
        ] {
            let done = harden(&fake, bad);
            assert!(!done.app_excluded, "{bad:?}");
        }
        assert!(
            fake.calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| !c.starts_with("exclude")),
            "never called with a bad name"
        );
    }
}
