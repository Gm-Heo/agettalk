//! Windows start of the browser: `CreateProcessW` with two anonymous pipes as the CDP transport
//! (`--remote-debugging-io-pipes=<read>,<write>`), suspended, inside a kill-on-close Job Object.
//!
//! The only `unsafe` of this crate on Windows is here: single Win32 calls, each with a `SAFETY`
//! comment.
//!
//! **No handle is ever inheritable.** The child is created suspended with `bInheritHandles =
//! FALSE` and a command line whose pipe handle values are a fixed-width placeholder of zeros.
//! The two child-side pipe ends are then duplicated into the child (`DuplicateHandle`), and
//! their values are written over the placeholder in the child's own command line (its process
//! parameters, read through `NtQueryInformationProcess`) before its first instruction runs; the
//! loader reads the command line only after `ResumeThread`. So no other spawner of the Bridge
//! can ever pick the pipes up, whatever it inherits.
//!
//! **Environment:** an explicit, minimal block (system folders, `PATH` of the system folders,
//! `TEMP`/`TMP` in the profile folder), never the Bridge's own environment.
#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use bridge_os::job::KillOnCloseJob;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    GetCurrentProcess, PROCESS_INFORMATION, RTL_USER_PROCESS_PARAMETERS, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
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

/// Digits of one handle value in the command line (a `u64` has at most 20).
const HANDLE_DIGITS: usize = 20;

fn io_pipes_arg(read: usize, write: usize) -> String {
    format!(
        "--remote-debugging-io-pipes={read:0w$},{write:0w$}",
        w = HANDLE_DIGITS
    )
}

/// `h` duplicated into `process` (not inheritable there either); its value in the child.
fn duplicate_into(process: &OwnedHandle, h: &OwnedHandle) -> io::Result<usize> {
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: both process handles and the source handle are open for the call; `out` is
    // writable. The copy lives in the child (we never use or close it here).
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h.as_raw_handle(),
            process.as_raw_handle(),
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(out as usize)
}

/// `PROCESS_BASIC_INFORMATION` (only the PEB address is used).
#[repr(C)]
struct BasicInfo {
    exit_status: i32,
    peb: usize,
    affinity_mask: usize,
    base_priority: i32,
    pid: usize,
    parent_pid: usize,
}

fn read_bytes(process: &OwnedHandle, addr: usize, out: &mut [u8]) -> io::Result<()> {
    let mut n = 0usize;
    // SAFETY: the process handle is open; `out` is writable for its length; a read of another
    // process's memory cannot touch ours beyond `out`.
    let ok = unsafe {
        ReadProcessMemory(
            process.as_raw_handle(),
            addr as *const _,
            out.as_mut_ptr().cast(),
            out.len(),
            &mut n,
        )
    };
    if ok == 0 || n != out.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Write `to` over the one occurrence of `from` (same length) in the suspended child's command
/// line.
fn patch_command_line(process: &OwnedHandle, from: &[u16], to: &[u16]) -> io::Result<()> {
    let bad = |m: &str| io::Error::other(m.to_owned());
    if from.len() != to.len() || from.is_empty() {
        return Err(bad("placeholder length"));
    }
    let mut info = BasicInfo {
        exit_status: 0,
        peb: 0,
        affinity_mask: 0,
        base_priority: 0,
        pid: 0,
        parent_pid: 0,
    };
    let mut len = 0u32;
    // SAFETY: the process handle is open; `info` is a writable buffer of the size passed, laid
    // out as `PROCESS_BASIC_INFORMATION`.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<BasicInfo>() as u32,
            &mut len,
        )
    };
    if status < 0 || info.peb == 0 {
        return Err(bad("no process information"));
    }
    // `PEB.ProcessParameters`: after 4 bytes (padded to a pointer) and three pointers.
    let mut p = [0u8; size_of::<usize>()];
    read_bytes(process, info.peb + 4 * size_of::<usize>(), &mut p)?;
    let params = usize::from_ne_bytes(p);
    if params == 0 {
        return Err(bad("no process parameters"));
    }
    let mut raw = [0u8; size_of::<RTL_USER_PROCESS_PARAMETERS>()];
    read_bytes(process, params, &mut raw)?;
    // SAFETY: `raw` holds the bytes of an `RTL_USER_PROCESS_PARAMETERS` (plain data, any bit
    // pattern is valid); read unaligned.
    let rp: RTL_USER_PROCESS_PARAMETERS = unsafe { std::ptr::read_unaligned(raw.as_ptr().cast()) };
    let cl: UNICODE_STRING = rp.CommandLine;
    // `Flags` (third `u32`) bit 0: normalized (absolute pointers); else offsets from `params`.
    let flags = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let buf = if flags & 1 == 1 {
        cl.Buffer as usize
    } else {
        params + cl.Buffer as usize
    };
    let units = usize::from(cl.Length) / 2;
    if buf == 0 || units < from.len() {
        return Err(bad("no command line"));
    }
    let mut bytes = vec![0u8; units * 2];
    read_bytes(process, buf, &mut bytes)?;
    let line: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_ne_bytes(*c))
        .collect();
    let mut hits = line
        .windows(from.len())
        .enumerate()
        .filter(|(_, w)| *w == from)
        .map(|(i, _)| i);
    let (Some(at), None) = (hits.next(), hits.next()) else {
        return Err(bad("the placeholder is not there exactly once"));
    };
    let mut n = 0usize;
    // SAFETY: the process handle is open and the child is suspended; the target range lies
    // inside its command line buffer (checked against its length above); `to` is readable.
    let ok = unsafe {
        WriteProcessMemory(
            process.as_raw_handle(),
            (buf + at * 2) as *const _,
            to.as_ptr().cast(),
            to.len() * 2,
            &mut n,
        )
    };
    if ok == 0 || n != to.len() * 2 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The child's environment: `NAME=value\0...\0\0`, sorted by name (case-insensitive).
fn environment_block(temp: &OsStr) -> Vec<u16> {
    let mut vars: Vec<(OsString, OsString)> = Vec::new();
    for k in ["SystemRoot", "windir", "SystemDrive"] {
        if let Some(v) = std::env::var_os(k) {
            vars.push((k.into(), v));
        }
    }
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut path = root.clone();
    path.push(r"\System32;");
    path.push(&root);
    vars.push(("PATH".into(), path));
    vars.push(("TEMP".into(), temp.to_owned()));
    vars.push(("TMP".into(), temp.to_owned()));
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push(u16::from(b'='));
        out.extend(v.encode_wide().filter(|&c| c != 0));
        out.push(0);
    }
    out.push(0);
    out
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
    let placeholder: Vec<u16> = io_pipes_arg(0, 0).encode_utf16().collect();
    cmd.push(u16::from(b' '));
    cmd.extend(&placeholder);
    cmd.push(0);
    let app = wide_nul(&exe)?;
    let dir = wide_nul(&cwd)?;
    let env = environment_block(&cwd);

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        // Null standard handles: the browser's console output goes nowhere.
        dwFlags: STARTF_USESTDHANDLES,
        ..STARTUPINFOW::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `app`, `dir` are NUL-terminated UTF-16; `cmd` is a writable NUL-terminated
    // buffer (CreateProcessW may modify it); `env` is a UTF-16 block ended by two NULs; `si` and
    // `pi` are valid. `bInheritHandles` is FALSE: the child inherits nothing.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            dir.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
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
    let fail = |e: LaunchError| {
        let _ = job.terminate(1);
        Err(e)
    };
    if let Err(e) = verify(pid) {
        return fail(e);
    }
    // The pipe ends go to the child only now, and only to it.
    let handed = duplicate_into(&process, &child_in)
        .and_then(|r| duplicate_into(&process, &child_out).map(|w| (r, w)));
    let (r, w) = match handed {
        Ok(rw) => rw,
        Err(e) => return fail(e.into()),
    };
    drop(child_in);
    drop(child_out);
    let real: Vec<u16> = io_pipes_arg(r, w).encode_utf16().collect();
    if let Err(e) = patch_command_line(&process, &placeholder, &real) {
        return fail(e.into());
    }
    // SAFETY: the thread handle is open for the call.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return fail(io::Error::last_os_error().into());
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
    fn the_pipe_argument_has_a_fixed_width() {
        let a = io_pipes_arg(0, 0);
        let b = io_pipes_arg(usize::MAX, 0x1234);
        assert_eq!(a.len(), b.len());
        assert!(b.ends_with(",00000000000000004660"), "{b}");
        let env = environment_block(OsStr::new(r"D:\p"));
        let s = String::from_utf16(&env).unwrap();
        assert!(s.contains("TEMP=D:\\p\0") && s.ends_with("\0\0"), "{s:?}");
        assert!(!s.contains("AGETTALK"), "no Bridge variable");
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
