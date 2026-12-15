//! Windows start of the browser: `CreateProcessW` with two anonymous pipes as the CDP transport
//! (`--remote-debugging-io-pipes=<read>,<write>`), suspended, inside a kill-on-close Job Object.
//!
//! The only `unsafe` of this crate on Windows is here: single Win32 calls, each with a `SAFETY`
//! comment.
//!
//! Handle inheritance: only the two child-side pipe ends are inheritable, and only between the
//! moment they are marked so and the return of `CreateProcessW` (they are closed right after).
//! The child gets exactly those two (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). The window is held
//! under `bridge_os::spawn_lock`, which every other spawner of the Bridge that inherits handles
//! without a handle list must take too (`std::process::Command` does; portable-pty does not
//! inherit). A spawner that ignores the rule could still inherit them (docs/design/
//! agent-browser.md "Residual risks").
#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use bridge_os::job::KillOnCloseJob;
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{LaunchError, Spawned};

/// The browser's main process and the job that holds its whole tree. Dropping it closes the
/// job handle, which kills every process in the job.
pub(crate) struct BrowserProcess {
    job: KillOnCloseJob,
    process: OwnedHandle,
    pid: u32,
}

impl BrowserProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn has_exited(&self) -> bool {
        // SAFETY: the process handle is open for the call; a zero timeout only polls.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    /// Kill the whole tree now.
    pub(crate) fn kill(&self) {
        let _ = self.job.terminate(1);
    }
}

fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut r: HANDLE = std::ptr::null_mut();
    let mut w: HANDLE = std::ptr::null_mut();
    // SAFETY: both out pointers are valid; no security attributes, so neither end is
    // inheritable; default buffer size.
    if unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreatePipe` succeeded: two new handles that nothing else owns.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(r),
            OwnedHandle::from_raw_handle(w),
        )
    })
}

fn set_inheritable(h: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the handle is open for the call.
    if unsafe { SetHandleInformation(h.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A `PROC_THREAD_ATTRIBUTE_LIST` with room for one attribute, deleted on drop.
struct AttrList {
    // `usize` units: the list must be pointer aligned.
    buf: Vec<usize>,
    initialized: bool,
}

impl AttrList {
    fn new() -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: the documented size query: a null list and a valid size pointer. It fails
        // with ERROR_INSUFFICIENT_BUFFER and sets `size`.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = AttrList {
            buf: vec![0usize; size.div_ceil(size_of::<usize>())],
            initialized: false,
        };
        // SAFETY: `buf` is writable, aligned and at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(list.ptr(), 1, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        list.initialized = true;
        Ok(list)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: the list was initialised by `InitializeProcThreadAttributeList`.
            unsafe { DeleteProcThreadAttributeList(self.ptr()) };
        }
    }
}

/// `\\?\X:\...` without the prefix: Edge derives its own and its children's paths from how it
/// was started, and the extended form is not what it expects.
fn plain_path(p: &Path) -> OsString {
    let s = p.as_os_str().to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.len() >= 3
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && &rest[1..3] == ":\\" =>
        {
            OsString::from(rest)
        }
        _ => p.as_os_str().to_owned(),
    }
}

fn wide_nul(s: &OsStr) -> Result<Vec<u16>, LaunchError> {
    let mut w: Vec<u16> = s.encode_wide().collect();
    if w.contains(&0) {
        return Err(LaunchError::BadArgument);
    }
    w.push(0);
    Ok(w)
}

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;

/// Append `arg` quoted by the rules of `CommandLineToArgvW` / the MSVC runtime.
fn append_quoted(out: &mut Vec<u16>, arg: &OsStr) -> Result<(), LaunchError> {
    let w: Vec<u16> = arg.encode_wide().collect();
    if w.contains(&0) {
        return Err(LaunchError::BadArgument);
    }
    let needs = w.is_empty()
        || w.iter().any(|&c| {
            c == u16::from(b' ') || c == u16::from(b'\t') || c == QUOTE || c == 0x0a || c == 0x0b
        });
    if !needs {
        out.extend(w);
        return Ok(());
    }
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for c in w {
        if c == BACKSLASH {
            backslashes += 1;
        } else {
            if c == QUOTE {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    out.push(QUOTE);
    Ok(())
}

/// The program name (argv[0]) is not unescaped by the runtime: quotes only, and it must not
/// contain one.
fn append_program(out: &mut Vec<u16>, exe: &OsStr) -> Result<(), LaunchError> {
    let w: Vec<u16> = exe.encode_wide().collect();
    if w.contains(&0) || w.contains(&QUOTE) {
        return Err(LaunchError::BadArgument);
    }
    out.push(QUOTE);
    out.extend(w);
    out.push(QUOTE);
    Ok(())
}

pub(crate) fn spawn(
    exe: &Path,
    args: &[OsString],
    cwd: &Path,
    verify: impl FnOnce(u32) -> Result<(), LaunchError>,
) -> Result<Spawned, LaunchError> {
    let job = KillOnCloseJob::new()?;
    // `child_in` is read by the browser, `to_browser` written by us; the other pair the reverse.
    let (child_in, to_browser) = pipe()?;
    let (from_browser, child_out) = pipe()?;
    let exe = plain_path(exe);
    let cwd = plain_path(cwd);

    let mut cmd: Vec<u16> = Vec::new();
    append_program(&mut cmd, &exe)?;
    for a in args {
        cmd.push(u16::from(b' '));
        append_quoted(&mut cmd, a)?;
    }
    let io_pipes = format!(
        " --remote-debugging-io-pipes={},{}",
        child_in.as_raw_handle() as usize,
        child_out.as_raw_handle() as usize
    );
    cmd.extend(io_pipes.encode_utf16());
    cmd.push(0);
    let app = wide_nul(&exe)?;
    let dir = wide_nul(&cwd)?;

    let handles: [HANDLE; 2] = [child_in.as_raw_handle(), child_out.as_raw_handle()];
    let mut attrs = AttrList::new()?;
    // SAFETY: `attrs` is initialised for one attribute; `handles` is a valid array of the size
    // passed and outlives the `CreateProcessW` call below (the list stores the pointer).
    if unsafe {
        UpdateProcThreadAttribute(
            attrs.ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            size_of_val(&handles),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Null standard handles: the browser's console output goes nowhere.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.lpAttributeList = attrs.ptr();
    let mut pi = PROCESS_INFORMATION::default();

    // The inheritable window, under the process-wide spawn lock (see the module docs).
    let spawn_guard = bridge_os::spawn_lock::hold();
    set_inheritable(&child_in)?;
    set_inheritable(&child_out)?;
    // SAFETY: `app`, `dir` are NUL-terminated UTF-16; `cmd` is a writable NUL-terminated
    // buffer (CreateProcessW may modify it); `si` is a valid STARTUPINFOEXW whose attribute list
    // and handle array are alive; `pi` is writable. No environment block (inherit ours).
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            std::ptr::null(),
            dir.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let create_error = io::Error::last_os_error();
    // The child has its own copies now (or there is no child): close ours at once.
    drop(child_in);
    drop(child_out);
    drop(spawn_guard);
    drop(attrs);
    if ok == 0 {
        return Err(create_error.into());
    }
    // SAFETY: `CreateProcessW` succeeded: two new handles that nothing else owns.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess),
            OwnedHandle::from_raw_handle(pi.hThread),
        )
    };
    let pid = pi.dwProcessId;
    let terminate = |p: &OwnedHandle| {
        // SAFETY: the process handle is open for the call.
        unsafe { TerminateProcess(p.as_raw_handle(), 1) };
    };
    // Into the job before it runs a single instruction, so nothing it starts escapes the job.
    if let Err(e) = job.assign(process.as_handle()) {
        terminate(&process);
        return Err(e.into());
    }
    if let Err(e) = verify(pid) {
        let _ = job.terminate(1);
        return Err(e);
    }
    // SAFETY: the thread handle is open for the call.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let e = io::Error::last_os_error();
        let _ = job.terminate(1);
        return Err(e.into());
    }
    drop(thread);
    Ok(Spawned {
        process: BrowserProcess { job, process, pid },
        from_browser: File::from(from_browser),
        to_browser: File::from(to_browser),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(a: &str) -> String {
        let mut v = Vec::new();
        append_quoted(&mut v, OsStr::new(a)).unwrap();
        String::from_utf16(&v).unwrap()
    }

    #[test]
    fn quoting_follows_the_msvc_rules() {
        assert_eq!(quoted("--headless=new"), "--headless=new");
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(
            quoted(r"--user-data-dir=D:\a b"),
            r#""--user-data-dir=D:\a b""#
        );
        assert_eq!(quoted(r"D:\a b\"), r#""D:\a b\\""#);
        assert_eq!(quoted(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quoted(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quoted(r"a\\b c"), r#""a\\b c""#);
        let mut v = Vec::new();
        assert!(append_quoted(&mut v, OsStr::new("a\0b")).is_err());
        assert!(append_program(&mut v, OsStr::new("a\"b")).is_err());
    }

    #[test]
    fn extended_drive_paths_lose_the_prefix() {
        assert_eq!(
            plain_path(Path::new(r"\\?\C:\Program Files\x.exe")),
            OsString::from(r"C:\Program Files\x.exe")
        );
        assert_eq!(
            plain_path(Path::new(r"\\?\UNC\srv\x.exe")),
            OsString::from(r"\\?\UNC\srv\x.exe")
        );
        assert_eq!(plain_path(Path::new(r"D:\x")), OsString::from(r"D:\x"));
    }
}
