//! `proc.list` (processes with the title of their main visible window) and `proc.kill`.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

use bridge_vm::guest_proto::{GuestErrorCode, MAX_LABEL_BYTES, MAX_PROCS, ProcInfo};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible,
};
use windows::core::BOOL;

use super::win_fault;
use crate::sys::{Fault, cut};

fn own(h: HANDLE) -> OwnedHandle {
    // SAFETY: a handle just returned to us, owned by nobody else.
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
    // SAFETY: `lp` is the map passed by `titles`, alive for the whole enumeration.
    let titles = unsafe { &mut *(lp.0 as *mut HashMap<u32, String>) };
    // SAFETY: `hwnd` is a window handed to us by EnumWindows.
    let visible = unsafe { IsWindowVisible(hwnd) }.as_bool();
    // SAFETY: as above.
    let owned = unsafe { GetWindow(hwnd, GW_OWNER) }.is_ok_and(|o| !o.is_invalid());
    if visible && !owned {
        // SAFETY: as above.
        let len = unsafe { GetWindowTextLengthW(hwnd) };
        if len > 0 {
            let mut buf = vec![0u16; usize::try_from(len).unwrap_or(0) + 1];
            // SAFETY: `buf` is writable.
            let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
            let mut pid = 0u32;
            // SAFETY: `pid` is writable.
            unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
            if n > 0 {
                let title = String::from_utf16_lossy(&buf[..usize::try_from(n).unwrap_or(0)]);
                titles.entry(pid).or_insert(title);
            }
        }
    }
    true.into()
}

/// The first visible top-level window title of each process.
fn titles() -> HashMap<u32, String> {
    let mut map: HashMap<u32, String> = HashMap::new();
    // SAFETY: `collect` only uses the map during the call.
    let _ = unsafe { EnumWindows(Some(collect), LPARAM(&raw mut map as isize)) };
    map
}

/// `proc.list`.
pub fn list() -> Result<Vec<ProcInfo>, Fault> {
    let titles = titles();
    // SAFETY: plain arguments.
    let snap = own(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| win_fault("process list", &e))?);
    let h = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&snap));
    let mut e = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };
    let mut out = Vec::new();
    // SAFETY: `e` is writable with its size set.
    let mut more = unsafe { Process32FirstW(h, &mut e) }.is_ok();
    while more && out.len() < MAX_PROCS {
        let end = e
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(e.szExeFile.len());
        out.push(ProcInfo {
            pid: e.th32ProcessID,
            name: cut(
                String::from_utf16_lossy(&e.szExeFile[..end]),
                MAX_LABEL_BYTES,
            ),
            title: titles
                .get(&e.th32ProcessID)
                .map(|t| cut(t.clone(), MAX_LABEL_BYTES)),
        });
        // SAFETY: as above.
        more = unsafe { Process32NextW(h, &mut e) }.is_ok();
    }
    Ok(out)
}

/// `proc.kill` (not the guest program itself).
pub fn kill(pid: u32) -> Result<(), Fault> {
    if pid == std::process::id() {
        return Err(Fault::new(
            GuestErrorCode::Denied,
            "the guest program does not end itself",
        ));
    }
    // SAFETY: plain arguments.
    let h = own(
        unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }.map_err(|e| {
            // ERROR_INVALID_PARAMETER: no such process.
            if e.code().0 as u32 == 0x8007_0057 {
                Fault::new(GuestErrorCode::NotFound, "no such process")
            } else {
                win_fault("open the process", &e)
            }
        })?,
    );
    let raw = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&h));
    // SAFETY: an open process handle with PROCESS_TERMINATE.
    unsafe { TerminateProcess(raw, 1) }.map_err(|e| win_fault("end the process", &e))
}
