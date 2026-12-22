//! Processes of `exec.*`: started suspended with only their own standard handles inherited, put
//! into a Job Object that kills them all when it is ended or closed, then resumed. Also the OEM
//! code page and the program's elevation.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Globalization::{
    GetOEMCP, IsDBCSLeadByteEx, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar,
};
use windows::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use super::{wide, win_fault};
use crate::exec::{CodePage, Launch};
use crate::sys::Fault;

fn raw(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

fn own(h: HANDLE) -> OwnedHandle {
    // SAFETY: `h` is a handle just returned to us, owned by nobody else.
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

/// A started command: its first process and its Job Object.
pub struct Child {
    process: OwnedHandle,
    job: OwnedHandle,
}

impl Child {
    /// Waits up to `ms` for the first process; whether it has ended.
    pub fn wait(&self, ms: u32) -> bool {
        // SAFETY: an open process handle.
        unsafe { WaitForSingleObject(raw(&self.process), ms) == WAIT_OBJECT_0 }
    }

    /// The first process's exit code once it has ended.
    pub fn exit_code(&self) -> Option<i32> {
        if !self.wait(0) {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: an open process handle; `code` is writable.
        unsafe { GetExitCodeProcess(raw(&self.process), &mut code) }.ok()?;
        Some(i32::from_ne_bytes(code.to_ne_bytes()))
    }

    /// Ends every process of the job.
    pub fn kill(&self) {
        // SAFETY: an open job handle.
        let _ = unsafe { TerminateJobObject(raw(&self.job), 1) };
    }

    /// Processes of the job still running.
    pub fn active_processes(&self) -> u32 {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: `info` is writable for its size.
        let ok = unsafe {
            QueryInformationJobObject(
                Some(raw(&self.job)),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                u32::try_from(std::mem::size_of_val(&info)).unwrap_or(0),
                None,
            )
        };
        if ok.is_ok() { info.ActiveProcesses } else { 0 }
    }
}

/// `C:\Windows\System32`.
pub fn system_dir() -> Result<String, Fault> {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is writable.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(Fault::failed("the system folder is unknown"));
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// This process's environment with `name=value` added (replacing one of that name), as a
/// sorted Unicode environment block.
fn env_block(name: &str, value: &str) -> Vec<u16> {
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| !k.eq_ignore_ascii_case(name))
        .collect();
    vars.push((name.into(), value.into()));
    vars.sort_by_cached_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut block = Vec::new();
    for (k, v) in &vars {
        block.extend(k.encode_wide());
        block.push(u16::from(b'='));
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

fn job_object() -> Result<OwnedHandle, Fault> {
    // SAFETY: default security, no name.
    let job =
        own(unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|e| win_fault("job", &e))?);
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `limits` is readable for its size.
    unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            u32::try_from(std::mem::size_of_val(&limits)).unwrap_or(0),
        )
    }
    .map_err(|e| win_fault("job", &e))?;
    Ok(job)
}

/// A process-thread attribute list holding one handle list.
struct HandleList {
    buf: Vec<usize>,
    handles: Box<[HANDLE; 2]>,
}

impl HandleList {
    fn new(handles: [HANDLE; 2]) -> Result<Self, Fault> {
        let mut size = 0usize;
        // SAFETY: a size query (fails with ERROR_INSUFFICIENT_BUFFER by design).
        let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        let mut list = HandleList {
            buf: vec![0usize; size.div_ceil(std::mem::size_of::<usize>())],
            handles: Box::new(handles),
        };
        // SAFETY: `buf` holds at least `size` bytes, aligned for a pointer.
        unsafe { InitializeProcThreadAttributeList(Some(list.ptr()), 1, None, &mut size) }
            .map_err(|e| win_fault("start", &e))?;
        // SAFETY: the list is initialised; `handles` lives (boxed, unmoved) as long as the list.
        let r = unsafe {
            UpdateProcThreadAttribute(
                list.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(list.handles.as_ptr().cast()),
                std::mem::size_of::<[HANDLE; 2]>(),
                None,
                None,
            )
        };
        if let Err(e) = r {
            // SAFETY: initialised above.
            unsafe { DeleteProcThreadAttributeList(list.ptr()) };
            list.buf.clear();
            return Err(win_fault("start", &e));
        }
        Ok(list)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buf.as_mut_ptr().cast())
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            // SAFETY: initialised in `new`, deleted once.
            unsafe { DeleteProcThreadAttributeList(self.ptr()) };
        }
    }
}

/// Starts `launch` in `cwd`: standard input is `NUL`, standard output and error one pipe whose
/// reading end is returned. The process is in its own Job Object before it runs.
pub fn spawn(launch: &Launch, cwd: &str) -> Result<(Child, File), Fault> {
    let job = job_object()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    // SAFETY: both handles are writable; `sa` lives for the call.
    unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 0) }.map_err(|e| win_fault("pipe", &e))?;
    let (r, w) = (own(r), own(w));
    // SAFETY: an open handle; our reading end is never inherited.
    unsafe { SetHandleInformation(raw(&r), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }
        .map_err(|e| win_fault("pipe", &e))?;
    let nul_name = wide("NUL");
    // SAFETY: a NUL-terminated name; `sa` lives for the call.
    let nul = own(unsafe {
        CreateFileW(
            PCWSTR(nul_name.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| win_fault("NUL", &e))?);
    let mut list = HandleList::new([raw(&nul), raw(&w)])?;
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = raw(&nul);
    si.StartupInfo.hStdOutput = raw(&w);
    si.StartupInfo.hStdError = raw(&w);
    si.lpAttributeList = list.ptr();

    let mut line = wide(&launch.line);
    let program = launch.program.as_deref().map(wide);
    let env = launch.env.as_ref().map(|(k, v)| env_block(k, v));
    let dir = wide(cwd);
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every pointer refers to a live, NUL-terminated buffer (the command line is
    // writable as CreateProcessW requires); `si` carries the attribute list built above.
    unsafe {
        CreateProcessW(
            program
                .as_ref()
                .map_or(PCWSTR::null(), |p| PCWSTR(p.as_ptr())),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            true,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT,
            env.as_ref().map(|e| e.as_ptr().cast()),
            PCWSTR(dir.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    }
    .map_err(|e| win_fault("start", &e))?;
    drop(list);
    let (process, thread) = (own(pi.hProcess), own(pi.hThread));
    // SAFETY: open handles.
    if let Err(e) = unsafe { AssignProcessToJobObject(raw(&job), raw(&process)) } {
        // SAFETY: the suspended process is ours to end.
        let _ = unsafe { TerminateProcess(raw(&process), 1) };
        return Err(win_fault("job", &e));
    }
    // SAFETY: the suspended main thread.
    unsafe { ResumeThread(raw(&thread)) };
    // Our copies of the child's ends: closed so the pipe ends with the job's processes.
    drop(w);
    drop(nul);
    Ok((Child { process, job }, File::from(r)))
}

/// The OEM code page (what console programs write by default).
pub struct OemCodePage(pub u32);

impl OemCodePage {
    pub fn current() -> Self {
        // SAFETY: no arguments.
        OemCodePage(unsafe { GetOEMCP() })
    }

    fn lead(&self, b: u8) -> bool {
        // SAFETY: plain arguments.
        unsafe { IsDBCSLeadByteEx(self.0, b) }.is_ok()
    }
}

impl CodePage for OemCodePage {
    fn decode(&self, b: &[u8]) -> String {
        if b.is_empty() {
            return String::new();
        }
        let flags = MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0);
        // SAFETY: a length query over `b`.
        let n = unsafe { MultiByteToWideChar(self.0, flags, b, None) };
        let Ok(len) = usize::try_from(n) else {
            return String::from_utf8_lossy(b).into_owned();
        };
        if len == 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut out = vec![0u16; len];
        // SAFETY: `out` is writable for `len` units.
        let n = unsafe { MultiByteToWideChar(self.0, flags, b, Some(&mut out)) };
        out.truncate(usize::try_from(n).unwrap_or(0));
        String::from_utf16_lossy(&out)
    }

    fn complete_len(&self, b: &[u8]) -> usize {
        let mut i = 0;
        while i < b.len() {
            if self.lead(b[i]) {
                if i + 1 >= b.len() {
                    return i;
                }
                i += 2;
            } else {
                i += 1;
            }
        }
        b.len()
    }
}

/// The program runs elevated.
pub fn elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle of this process; `token` is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = own(token);
    let mut e = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: `e` is writable for its size.
    let ok = unsafe {
        GetTokenInformation(
            raw(&token),
            TokenElevation,
            Some((&raw mut e).cast()),
            u32::try_from(std::mem::size_of_val(&e)).unwrap_or(0),
            &mut len,
        )
    };
    ok.is_ok() && e.TokenIsElevated != 0
}
