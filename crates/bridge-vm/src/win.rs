//! The Windows calls shared by the GUI side and the helper: the system folder, the
//! administrator prompt (the pattern of `bridge_admin::firewall`), and SIDs of tokens.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, GetLastError, HANDLE, LocalFree};

pub fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// `<system folder>\<relative>`, from `GetSystemDirectoryW` (never `PATH` or an environment
/// variable).
pub fn system_program(relative: &str) -> Result<PathBuf, String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = vec![0u16; 260];
    loop {
        let cap = u32::try_from(buf.len()).map_err(|_| "system folder unknown".to_owned())?;
        // SAFETY: `buf` is writable for `cap` u16s; the call writes at most that many.
        let n = usize::try_from(unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), cap) })
            .map_err(|_| "system folder unknown".to_owned())?;
        if n == 0 || n > 32_768 {
            return Err("system folder unknown".into());
        }
        if n < buf.len() {
            buf.truncate(n);
            break;
        }
        buf = vec![0u16; n];
    }
    let dir = PathBuf::from(std::ffi::OsString::from_wide(&buf));
    if !dir.is_absolute() {
        return Err("system folder unknown".into());
    }
    Ok(dir.join(relative))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ElevateError {
    #[error("the owner cancelled the administrator prompt")]
    Cancelled,
    #[error("the program could not be started: {0}")]
    NotStarted(String),
}

/// Starts `program` (absolute) with `params` as administrator (the UAC prompt), waits, and
/// returns its exit code. The caller's own process never gains rights.
pub fn run_elevated(program: &Path, params: &str, show: bool) -> Result<i64, ElevateError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        ShellExecuteExW,
    };

    if !program.is_absolute() {
        return Err(ElevateError::NotStarted(
            "program path is not absolute".into(),
        ));
    }
    let verb = wide("runas".as_ref());
    let file = wide(program.as_os_str());
    let params = wide(params.as_ref());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: if show { 1 } else { 0 },
        ..Default::default()
    };
    // SAFETY: `info` is fully initialised, its strings are NUL-terminated and outlive the call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        // SAFETY: no arguments; reads this thread's last error.
        let err = unsafe { GetLastError() };
        return Err(if err == ERROR_CANCELLED {
            ElevateError::Cancelled
        } else {
            ElevateError::NotStarted(format!("Windows error {err}"))
        });
    }
    if info.hProcess.is_null() {
        return Err(ElevateError::NotStarted("no process handle".into()));
    }
    let mut code = 0u32;
    // SAFETY: `hProcess` is ours (SEE_MASK_NOCLOSEPROCESS) and closed exactly once here.
    let got = unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        let got = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        got
    };
    if got == 0 {
        return Err(ElevateError::NotStarted("exit code unknown".into()));
    }
    Ok(i64::from(code))
}

/// Runs `f` (blocking reads and writes on this thread, e.g. of a pipe) with a time limit: past
/// `limit`, the thread's pending synchronous I/O is cancelled (`CancelSynchronousIo`, again every
/// 100 ms until `f` returns), so the read or write fails instead of blocking forever on a peer
/// that neither reads nor writes. Nothing is cancelled once `f` has returned. If this thread's
/// handle can't be opened, `f` runs without a limit.
pub fn io_deadline<T>(limit: std::time::Duration, f: impl FnOnce() -> T) -> T {
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_TERMINATE};

    // SAFETY: no preconditions; asks for this thread's own handle (cancel right only).
    let raw = unsafe { OpenThread(THREAD_TERMINATE, 0, GetCurrentThreadId()) };
    if raw.is_null() {
        return f();
    }
    // SAFETY: the call succeeded: `raw` is an open handle only we own.
    let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let watch = done.clone();
    let deadline = std::time::Instant::now() + limit;
    let watcher = std::thread::spawn(move || {
        let (lock, cv) = &*watch;
        let mut finished = lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if *finished {
                return;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                // Under the lock: `f` has not returned (it sets `done` under the same lock).
                // SAFETY: `thread` is an open handle with THREAD_TERMINATE access.
                unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
            }
            let wait = deadline
                .saturating_duration_since(now)
                .max(std::time::Duration::from_millis(100));
            finished = cv
                .wait_timeout(finished, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    });
    /// Ends the watch when `f` returns or unwinds.
    struct Done(
        Arc<(Mutex<bool>, Condvar)>,
        Option<std::thread::JoinHandle<()>>,
    );
    impl Drop for Done {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
            if let Some(w) = self.1.take() {
                let _ = w.join();
            }
        }
    }
    let _done = Done(done, Some(watcher));
    f()
}

/// The user SID (`S-1-5-21-...`) of a token handle opened with `TOKEN_QUERY`.
pub fn token_user_sid(token: std::os::windows::io::BorrowedHandle<'_>) -> Result<String, u32> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};
    let mut buf = vec![0u64; 64]; // 512 bytes, aligned for TOKEN_USER.
    let mut len = 0u32;
    let cap = u32::try_from(buf.len() * 8).unwrap_or(0);
    // SAFETY: `buf` is writable for `cap` bytes and aligned; `len` is writable.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            cap,
            &mut len,
        )
    };
    if ok == 0 {
        // SAFETY: reads this thread's last error.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: the call filled `buf` with a TOKEN_USER whose SID points inside `buf`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is valid while `buf` lives; `text` receives a LocalAlloc'd string.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        // SAFETY: reads this thread's last error.
        return Err(unsafe { GetLastError() });
    }
    let mut n = 0usize;
    // SAFETY: `text` is NUL-terminated.
    while unsafe { *text.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `text` holds `n` u16s; it is freed once, right after the copy.
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, n) });
    unsafe { LocalFree(text.cast::<c_void>()) };
    Ok(s)
}

/// This process's user SID.
pub fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle is always valid; `raw` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err("process token unreadable".into());
    }
    // SAFETY: the call succeeded: `raw` is an open handle only we own.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    token_user_sid(token.as_handle()).map_err(|e| format!("user SID unreadable ({e})"))
}

/// The process id of a running service (0 when it is not running), asked from the service
/// manager with query rights only.
pub fn service_pid(name: &str) -> Result<u32, String> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };

    struct Sc(windows_sys::Win32::System::Services::SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            // SAFETY: a handle from OpenSCManagerW/OpenServiceW, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    // SAFETY: null machine and database names mean this PC's active database.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: no arguments.
        return Err(format!("service manager: error {}", unsafe {
            GetLastError()
        }));
    }
    let scm = Sc(scm);
    let wname = wide(std::ffi::OsStr::new(name));
    // SAFETY: `scm` is open; `wname` is NUL-terminated and outlives the call.
    let svc = unsafe { OpenServiceW(scm.0, wname.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        // SAFETY: no arguments.
        return Err(format!("service: error {}", unsafe { GetLastError() }));
    }
    let svc = Sc(svc);
    // SAFETY: plain C struct of integers; all zeros is valid.
    let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0);
    let mut needed = 0u32;
    // SAFETY: `st` is writable for `size` bytes; `needed` is writable.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            std::ptr::from_mut(&mut st).cast::<u8>(),
            size,
            &mut needed,
        )
    };
    if ok == 0 {
        // SAFETY: no arguments.
        return Err(format!("service status: error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(st.dwProcessId)
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::time::{Duration, Instant};

    /// A read from a peer that never writes ends at the limit; a quick one is not touched.
    #[test]
    fn io_deadline_ends_a_blocked_read() {
        let (mut r, w) = std::io::pipe().unwrap();
        let t = Instant::now();
        let mut b = [0u8; 4];
        let got = super::io_deadline(Duration::from_millis(200), || r.read(&mut b));
        assert!(got.is_err(), "{got:?}");
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        drop(w);
        assert_eq!(super::io_deadline(Duration::from_secs(5), || 7), 7);
    }
}
