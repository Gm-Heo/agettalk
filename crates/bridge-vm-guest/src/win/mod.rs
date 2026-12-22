//! The Windows parts: the Hyper-V socket ([`hv`]), processes ([`process`], [`procs`]), windows
//! ([`toplevel`]) and UI Automation ([`uia`]), the restart
//! after a self-update ([`restart`]), and [`WinSystem`] (input, the shell, the session).
#![allow(unsafe_code)]

pub mod hv;
pub mod process;
pub mod procs;
pub mod restart;
pub mod signin;
pub mod toplevel;
pub mod uia;

use std::time::Duration;

use bridge_vm::guest_proto::GuestErrorCode;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, GetUserObjectInformationW,
    OpenInputDesktop, UOI_NAME,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY, VK_A, VK_CONTROL, VK_RETURN, VK_TAB,
};
use windows::core::PCWSTR;

use crate::sys::{Fault, System};

/// The thread that serves requests is a COM apartment (for `ShellExecuteExW`).
pub fn init_com() {
    // SAFETY: no reserved pointer; called once on the serving thread.
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
}

/// NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A `windows` error as a [`Fault`] (Win32 codes keep their meaning: not found, denied, ...).
pub fn win_fault(what: &str, e: &windows::core::Error) -> Fault {
    let hr = e.code().0 as u32;
    // HRESULT_FROM_WIN32: facility 7.
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        let io = std::io::Error::from_raw_os_error((hr & 0xFFFF) as i32);
        return Fault::io(what, &io);
    }
    Fault::failed(format!("{what}: {}", e.message()))
}

/// The input desktop is not the user's `Default` desktop (UAC prompt, lock screen), or cannot
/// be opened (which is how the secure desktop shows to a user program).
pub fn secure_desktop() -> bool {
    // SAFETY: plain arguments; the handle is closed below.
    let Ok(desk) =
        (unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) })
    else {
        return true;
    };
    let mut name = [0u16; 64];
    let mut needed = 0u32;
    // SAFETY: `name` is writable for its size in bytes.
    let ok = unsafe {
        GetUserObjectInformationW(
            HANDLE(desk.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            u32::try_from(std::mem::size_of_val(&name)).unwrap_or(0),
            Some(&mut needed),
        )
    };
    // SAFETY: opened above, closed once.
    let _ = unsafe { CloseDesktop(desk) };
    if ok.is_err() {
        return true;
    }
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    !String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("Default")
}

/// The key events that type `text`: each UTF-16 unit as a `KEYEVENTF_UNICODE` press and release
/// (whatever the keyboard layout and the IME state), `\n` (and `\r\n`, `\r`) as Enter, `\t` as Tab.
/// One list of events per character (a `\r\n` pair is one).
pub fn key_events(text: &str) -> Vec<Vec<INPUT>> {
    fn key(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let mut ev = Vec::with_capacity(4);
        match c {
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                ev.push(key(VK_RETURN, 0, KEYBD_EVENT_FLAGS(0)));
                ev.push(key(VK_RETURN, 0, KEYEVENTF_KEYUP));
            }
            '\t' => {
                ev.push(key(VK_TAB, 0, KEYBD_EVENT_FLAGS(0)));
                ev.push(key(VK_TAB, 0, KEYEVENTF_KEYUP));
            }
            _ => {
                let mut units = [0u16; 2];
                for &u in c.encode_utf16(&mut units).iter() {
                    ev.push(key(VIRTUAL_KEY(0), u, KEYEVENTF_UNICODE));
                    ev.push(key(VIRTUAL_KEY(0), u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                }
            }
        }
        out.push(ev);
    }
    out
}

/// Characters sent per `SendInput` call, and the pause between calls (apps keep up).
const TYPE_BATCH: usize = 32;
const TYPE_PAUSE: Duration = Duration::from_millis(5);

/// Sends the key events of `chars` (one list per character) in batches of [`TYPE_BATCH`]
/// characters through `send` (`SendInput`: how many events went in), `pause` between batches.
/// A short send ends it: `SecureDesktop` (the caller may then type through the VM keyboard)
/// only when nothing at all went in; once any event went in, `Failed`, so the text is never
/// typed a second time (into a UAC prompt or the lock screen that came up meanwhile).
pub fn send_batches(
    chars: &[Vec<INPUT>],
    mut send: impl FnMut(&[INPUT]) -> u32,
    secure: impl Fn() -> bool,
    pause: Duration,
) -> Result<(), Fault> {
    let mut typed = 0usize;
    for batch in chars.chunks(TYPE_BATCH) {
        let inputs: Vec<INPUT> = batch.iter().flatten().copied().collect();
        let sent = send(&inputs) as usize;
        if sent != inputs.len() {
            if typed == 0 && sent == 0 && secure() {
                return Err(Fault::new(
                    GuestErrorCode::SecureDesktop,
                    "the secure desktop (a UAC prompt or the lock screen) is showing; nothing \
                     was typed",
                ));
            }
            return Err(Fault::new(
                GuestErrorCode::Failed,
                format!(
                    "input was blocked after {typed} of {} characters (and maybe part of the \
                     next {}); take a screenshot before typing again",
                    chars.len(),
                    batch.len()
                ),
            ));
        }
        typed += batch.len();
        std::thread::sleep(pause);
    }
    Ok(())
}

fn send_input(inputs: &[INPUT]) -> u32 {
    // SAFETY: `inputs` is a valid slice of INPUT structures of the given size.
    unsafe {
        SendInput(
            inputs,
            i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(0),
        )
    }
}

/// Overwrites key events that carried a saved login's characters.
fn wipe(events: &mut [Vec<INPUT>]) {
    for ev in events.iter_mut().flatten() {
        // SAFETY: INPUT is plain data; all zeroes is a valid value.
        unsafe { std::ptr::write_volatile(ev, std::mem::zeroed()) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// The key events of a saved login's value: every character as `KEYEVENTF_UNICODE` (no Enter,
/// no Tab: the request's check refused control characters).
pub fn secret_events(text: &str) -> Vec<Vec<INPUT>> {
    let mut out = Vec::with_capacity(text.chars().count());
    for c in text.chars() {
        let mut units = [0u16; 2];
        let mut ev = Vec::with_capacity(4);
        for &u in c.encode_utf16(&mut units).iter() {
            for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
                ev.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: u,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        }
        zeroize::Zeroize::zeroize(&mut units);
        out.push(ev);
    }
    out
}

/// `cred.fill`'s typing (right after its checks): Ctrl+A, so the value replaces what the field
/// holds, then the value. Every event list is wiped afterwards. A short send ends it as
/// [`send_batches`] says.
pub fn type_secret(text: &str) -> Result<(), Fault> {
    let key = |vk: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let select_all = [
        key(VK_CONTROL, KEYBD_EVENT_FLAGS(0)),
        key(VK_A, KEYBD_EVENT_FLAGS(0)),
        key(VK_A, KEYEVENTF_KEYUP),
        key(VK_CONTROL, KEYEVENTF_KEYUP),
    ];
    if send_input(&select_all) as usize != select_all.len() {
        return Err(Fault::new(
            GuestErrorCode::SecureDesktop,
            "input is blocked (a UAC prompt or the lock screen?); nothing was typed",
        ));
    }
    let mut chars = secret_events(text);
    let r = send_batches(&chars, send_input, secure_desktop, TYPE_PAUSE);
    wipe(&mut chars);
    r
}

/// The real session.
pub struct WinSystem;

impl System for WinSystem {
    fn elevated(&self) -> bool {
        process::elevated()
    }

    fn secure_desktop(&self) -> bool {
        secure_desktop()
    }

    fn type_text(&mut self, text: &str) -> Result<u32, Fault> {
        let chars = key_events(text);
        send_batches(
            &chars,
            |inputs| {
                // SAFETY: `inputs` is a valid slice of INPUT structures of the given size.
                unsafe {
                    SendInput(
                        inputs,
                        i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(0),
                    )
                }
            },
            secure_desktop,
            TYPE_PAUSE,
        )?;
        Ok(text.chars().count().try_into().unwrap_or(u32::MAX))
    }

    fn open(&mut self, target: &str) -> Result<(), Fault> {
        // On a thread of its own: the shell may sit on a dialog (an "open with" choice, a
        // security warning) and must not hold the only thread that serves requests.
        let target = target.to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("open".into())
            .spawn(move || {
                let _ = tx.send(shell_open(&target));
            })
            .map_err(|e| Fault::io("open", &e))?;
        match rx.recv_timeout(OPEN_WAIT) {
            Ok(r) => r,
            Err(_) => Err(Fault::new(
                GuestErrorCode::Timeout,
                "open: the shell has not finished (it may be showing a dialog; look at the screen)",
            )),
        }
    }
}

/// `open`: how long the request waits for the shell.
const OPEN_WAIT: Duration = Duration::from_secs(5);

/// `ShellExecuteExW` "open" on the calling thread, made a COM apartment for the call.
fn shell_open(target: &str) -> Result<(), Fault> {
    use windows::Win32::System::Com::CoUninitialize;
    use windows::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    // SAFETY: no reserved pointer; a new thread, uninitialized below if this succeeded.
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let verb = wide("open");
    let file = wide(target);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    // SAFETY: `info` and the strings it points to live for the call.
    let r = unsafe { ShellExecuteExW(&mut info) }.map_err(|e| win_fault("open", &e));
    if com.is_ok() {
        // SAFETY: pairs the successful CoInitializeEx above, on the same thread.
        unsafe { CoUninitialize() };
    }
    r
}
