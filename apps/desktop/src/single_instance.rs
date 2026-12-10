//! One admin window per user. On Windows the first copy owns the named mutex
//! [`MUTEX_NAME`]; a later copy only signals the event [`EVENT_NAME`] and ends, and the first
//! copy shows and focuses its window as the tray's "열기" does ([`take_show_request`]).
//!
//! Other platforms: no check yet (TODO: a lock file once a lock crate is in the tree).

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui;

/// Per session (`Local\`), so another signed-in user keeps their own window.
#[cfg_attr(not(windows), allow(dead_code))]
const MUTEX_NAME: &str = r"Local\AGETTALK-desktop-single";
/// Auto-reset: one set wakes the waiting thread once.
#[cfg_attr(not(windows), allow(dead_code))]
const EVENT_NAME: &str = r"Local\AGETTALK-desktop-show";

/// Set by the waiting thread, taken by the window's next frame.
static SHOW_REQUESTED: AtomicBool = AtomicBool::new(false);
/// The window's context, so the waiting thread can wake it.
static CONTEXT: OnceLock<egui::Context> = OnceLock::new();

/// What [`acquire`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// This is the first copy: go on and open the window.
    First,
    /// Another copy runs and was asked to show itself: end now.
    Other,
}

/// Called once the window's context exists: a show asked for before then is still taken on
/// the first frame.
pub fn set_context(ctx: &egui::Context) {
    let _ = CONTEXT.set(ctx.clone());
}

/// True once per request from another copy.
pub fn take_show_request() -> bool {
    SHOW_REQUESTED.swap(false, Ordering::AcqRel)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn request_show() {
    SHOW_REQUESTED.store(true, Ordering::Release);
    if let Some(ctx) = CONTEXT.get() {
        ctx.request_repaint();
    }
}

/// NUL-terminated UTF-16 for the `W` calls.
#[cfg_attr(not(windows), allow(dead_code))]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// At the very start of `main`. Any failure of the calls themselves counts as [`Start::First`]:
/// a second window is better than none.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn acquire() -> Start {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, INFINITE, SetEvent, WaitForSingleObject,
    };

    let mutex_name = wide(MUTEX_NAME);
    let event_name = wide(EVENT_NAME);
    // SAFETY: the name is a NUL-terminated UTF-16 buffer alive for the call; null security
    // attributes are allowed. The handle is never closed: it lives as long as the process.
    let (mutex, existed) = unsafe {
        let mutex = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
        (mutex, GetLastError() == ERROR_ALREADY_EXISTS)
    };
    // SAFETY: as above. CreateEventW opens the event when it exists, so neither copy depends on
    // which one made it first. Auto-reset, not signalled.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) };
    if !mutex.is_null() && existed {
        if !event.is_null() {
            // SAFETY: a valid event handle; the process ends right after.
            unsafe { SetEvent(event) };
        }
        return Start::Other;
    }
    if !event.is_null() {
        // A raw handle is not `Send`; the number is. Never closed, like the mutex.
        let event = event as usize;
        let spawned = std::thread::Builder::new()
            .name("single-instance".to_owned())
            .spawn(move || {
                // SAFETY: the handle stays open for the whole process.
                while unsafe { WaitForSingleObject(event as _, INFINITE) } == WAIT_OBJECT_0 {
                    request_show();
                }
            });
        if let Err(e) = spawned {
            eprintln!("agettalk-desktop: single-instance thread: {e}");
        }
    }
    Start::First
}

#[cfg(not(windows))]
pub fn acquire() -> Start {
    // TODO: a lock file in the data folder (flock) once a lock crate is in the tree.
    Start::First
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_wide_is_nul_terminated_utf16() {
        assert_eq!(wide("A한"), vec![0x41, 0xD55C, 0]);
        assert_eq!(wide(""), vec![0]);
    }

    #[test]
    fn single_show_request_is_taken_once() {
        request_show();
        assert!(take_show_request());
        assert!(!take_show_request());
    }
}
