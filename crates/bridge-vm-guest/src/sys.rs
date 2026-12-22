//! The errors of an answer, and the platform parts the dispatcher uses that tests replace
//! (input and the shell: a test must never send real keystrokes or open windows).

use bridge_vm::guest_proto::{GuestErrorCode, GuestResponse, MAX_LABEL_BYTES};

/// An `error` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub code: GuestErrorCode,
    pub message: String,
}

impl Fault {
    pub fn new(code: GuestErrorCode, message: impl Into<String>) -> Self {
        Fault {
            code,
            message: message.into(),
        }
    }

    pub fn bad(message: impl Into<String>) -> Self {
        Fault::new(GuestErrorCode::BadRequest, message)
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Fault::new(GuestErrorCode::Failed, message)
    }

    /// A file or process error: `what` names the step (the system's own text follows).
    pub fn io(what: &str, e: &std::io::Error) -> Self {
        use std::io::ErrorKind as K;
        // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION: a file in use.
        let code = match (e.raw_os_error(), e.kind()) {
            (Some(32 | 33), _) => GuestErrorCode::Denied,
            (_, K::NotFound) => GuestErrorCode::NotFound,
            (_, K::PermissionDenied) => GuestErrorCode::Denied,
            (_, K::AlreadyExists) => GuestErrorCode::Exists,
            (_, K::TimedOut) => GuestErrorCode::Timeout,
            _ => GuestErrorCode::Failed,
        };
        Fault::new(code, format!("{what}: {e}"))
    }

    pub fn into_response(self) -> GuestResponse {
        GuestResponse::Error {
            code: self.code,
            message: cut(self.message, MAX_LABEL_BYTES),
        }
    }
}

/// `s` cut to at most `max` bytes, at a character boundary.
pub fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// What the dispatcher asks of the signed-in session.
pub trait System {
    /// The program runs elevated (the logon task's highest run level).
    fn elevated(&self) -> bool;
    /// The secure desktop (UAC prompt, lock screen) is the input desktop: input does nothing.
    fn secure_desktop(&self) -> bool;
    /// Types `text` into the focused window; returns the characters typed.
    fn type_text(&mut self, text: &str) -> Result<u32, Fault>;
    /// Opens a file, folder, URL or program as Explorer would.
    fn open(&mut self, target: &str) -> Result<(), Fault>;
}
