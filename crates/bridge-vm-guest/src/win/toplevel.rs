//! `win.list` and `win.act`: the top-level windows, with calls that never wait on a window's
//! thread (`InternalGetWindowText`, `ShowWindowAsync`, `PostMessageW`), so a hung window cannot
//! hold the serving thread.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::{Duration, Instant};

use bridge_vm::guest_proto::{GuestErrorCode, MAX_WINDOWS, WinAction, WindowInfo, WindowState};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_MOVE, MOUSEINPUT, SendInput,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GWL_EXSTYLE, GetForegroundWindow, GetWindowLongW, GetWindowPlacement,
    GetWindowRect, GetWindowThreadProcessId, InternalGetWindowText, IsIconic, IsWindow,
    IsWindowVisible, IsZoomed, PostMessageW, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE,
    SetForegroundWindow, ShowWindowAsync, WINDOWPLACEMENT, WM_CLOSE, WS_EX_APPWINDOW,
    WS_EX_TOOLWINDOW,
};
use windows::core::{BOOL, PWSTR};

use super::uia::hwnd;
use crate::sys::Fault;
use crate::ui::model;

/// Whether a top-level window is listed: visible, not cloaked (a suspended app's frame, another
/// virtual desktop), titled, and not a tool window (unless it asks for the taskbar). Owned
/// windows (dialogs) are listed: agents need them.
pub fn listed(visible: bool, cloaked: bool, title: &str, ex_style: u32) -> bool {
    let tool = ex_style & WS_EX_TOOLWINDOW.0 != 0 && ex_style & WS_EX_APPWINDOW.0 == 0;
    visible && !cloaked && !title.trim().is_empty() && !tool
}

unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
    // SAFETY: `lp` is the vector passed by `list`, alive for the whole enumeration.
    let all = unsafe { &mut *(lp.0 as *mut Vec<HWND>) };
    all.push(hwnd);
    true.into()
}

fn title(h: HWND) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` is writable; this reads the cached caption, never a message to the window.
    let n = unsafe { InternalGetWindowText(h, &mut buf) };
    String::from_utf16_lossy(&buf[..usize::try_from(n).unwrap_or(0).min(buf.len())])
}

fn cloaked(h: HWND) -> bool {
    let mut v = 0u32;
    // SAFETY: `v` is a writable u32 of the size given.
    unsafe {
        DwmGetWindowAttribute(
            h,
            DWMWA_CLOAKED,
            (&raw mut v).cast(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
        )
    }
    .is_ok()
        && v != 0
}

fn exe_name(pid: u32) -> String {
    // SAFETY: plain arguments.
    let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return String::new();
    };
    // SAFETY: a handle just returned to us.
    let h = unsafe { OwnedHandle::from_raw_handle(h.0) };
    let mut buf = [0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` is writable for `len` units.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            HANDLE(h.as_raw_handle()),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if ok.is_err() {
        return String::new();
    }
    let path = String::from_utf16_lossy(&buf[..usize::try_from(len).unwrap_or(0).min(buf.len())]);
    path.rsplit('\\').next().unwrap_or("").to_owned()
}

fn rect_of(h: HWND, minimized: bool) -> RECT {
    let mut r = RECT::default();
    if minimized {
        let mut p = WINDOWPLACEMENT {
            length: u32::try_from(std::mem::size_of::<WINDOWPLACEMENT>()).unwrap_or(0),
            ..Default::default()
        };
        // SAFETY: `p` is writable with its length set.
        if unsafe { GetWindowPlacement(h, &mut p) }.is_ok() {
            return p.rcNormalPosition;
        }
    }
    // SAFETY: `r` is writable.
    let _ = unsafe { GetWindowRect(h, &mut r) };
    r
}

/// `win.list`: top-level windows, front to back.
pub fn list() -> Vec<WindowInfo> {
    let mut all: Vec<HWND> = Vec::new();
    // SAFETY: `collect` only uses the vector during the call.
    let _ = unsafe { EnumWindows(Some(collect), LPARAM(&raw mut all as isize)) };
    // SAFETY: no arguments.
    let fg = unsafe { GetForegroundWindow() };
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut out = Vec::new();
    for h in all {
        if out.len() >= MAX_WINDOWS {
            break;
        }
        // SAFETY: `h` came from EnumWindows (a stale handle only makes these calls fail).
        let (visible, ex) =
            unsafe { (IsWindowVisible(h).as_bool(), GetWindowLongW(h, GWL_EXSTYLE)) };
        if !visible {
            continue;
        }
        let t = title(h);
        if !listed(visible, cloaked(h), &t, ex as u32) {
            continue;
        }
        let mut pid = 0u32;
        // SAFETY: `pid` is writable.
        unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
        // SAFETY: as above.
        let (minimized, maximized) = unsafe { (IsIconic(h).as_bool(), IsZoomed(h).as_bool()) };
        let r = rect_of(h, minimized);
        let process = names.entry(pid).or_insert_with(|| exe_name(pid)).clone();
        out.push(WindowInfo {
            id: h.0 as usize as u64,
            title: model::label(t),
            process: model::label(process),
            pid,
            rect: model::rect(r.left, r.top, r.right, r.bottom).unwrap_or_default(),
            state: if minimized {
                WindowState::Minimized
            } else if maximized {
                WindowState::Maximized
            } else {
                WindowState::Normal
            },
            focused: h == fg,
        });
    }
    out
}

/// A window that exists, else `noWindow`.
pub fn existing(window: u64) -> Result<HWND, Fault> {
    let h = hwnd(window).ok_or_else(|| Fault::new(GuestErrorCode::NoWindow, "no such window"))?;
    // SAFETY: any value is accepted.
    if !unsafe { IsWindow(Some(h)) }.as_bool() {
        return Err(Fault::new(GuestErrorCode::NoWindow, "no such window"));
    }
    Ok(h)
}

/// The foreground window and its process's exe name (`cred.fill`); `None` if there is none.
pub fn foreground_with_exe() -> Option<(HWND, String)> {
    // SAFETY: no arguments.
    let h = unsafe { GetForegroundWindow() };
    if h.is_invalid() {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: `pid` is writable.
    unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
    (pid != 0).then(|| (h, exe_name(pid)))
}

/// The foreground window's id (`page.read` without a window), else `noWindow`.
pub fn foreground() -> Result<u64, Fault> {
    // SAFETY: no arguments.
    let h = unsafe { GetForegroundWindow() };
    if h.is_invalid() {
        return Err(Fault::new(
            GuestErrorCode::NoWindow,
            "no window is in the foreground",
        ));
    }
    Ok(h.0 as usize as u64)
}

/// `win.act`. Nothing here waits on the window's thread.
pub fn act(window: u64, action: WinAction) -> Result<(), Fault> {
    let h = existing(window)?;
    // SAFETY: `h` is a window handle (a window that just closed only makes the calls fail).
    unsafe {
        match action {
            WinAction::Minimize => {
                let _ = ShowWindowAsync(h, SW_MINIMIZE);
            }
            WinAction::Maximize => {
                let _ = ShowWindowAsync(h, SW_MAXIMIZE);
            }
            WinAction::Restore => {
                let _ = ShowWindowAsync(h, SW_RESTORE);
            }
            WinAction::Close => {
                PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0))
                    .map_err(|e| super::win_fault("close the window", &e))?;
            }
            WinAction::Focus => return focus(h),
        }
    }
    Ok(())
}

fn is_front(h: HWND, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        // SAFETY: no arguments.
        if unsafe { GetForegroundWindow() } == h {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Brings the window to the front. Windows lets a program do that only if it sent the last input
/// event, so the second try is preceded by a mouse "move" of zero (nothing moves, no key goes
/// to any window).
fn focus(h: HWND) -> Result<(), Fault> {
    if super::secure_desktop() {
        return Err(Fault::new(
            GuestErrorCode::SecureDesktop,
            "the secure desktop (a UAC prompt or the lock screen) is showing",
        ));
    }
    // SAFETY: plain calls on a window handle.
    unsafe {
        if IsIconic(h).as_bool() {
            let _ = ShowWindowAsync(h, SW_RESTORE);
        }
        if SetForegroundWindow(h).as_bool() && is_front(h, Duration::from_millis(300)) {
            return Ok(());
        }
        let nudge = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let _ = SendInput(
            &[nudge],
            i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(0),
        );
        let _ = SetForegroundWindow(h);
    }
    if is_front(h, Duration::from_millis(700)) {
        Ok(())
    } else {
        Err(Fault::failed(
            "Windows did not bring the window to the front (another window may be holding it, such as a dialog)",
        ))
    }
}
