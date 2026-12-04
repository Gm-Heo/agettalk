//! Small helpers shared by the wrappers: names as C strings, `-1`/errno handling.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;

/// A single path component as a C string. Refuses empty names, `.`, `..`, names with `/` and
/// names with NUL, so a `*at` call never leaves the directory it is given.
pub(crate) fn component(name: &OsStr) -> Option<CString> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return None;
    }
    CString::new(b).ok()
}

/// `-1` means failure with `errno`.
pub(crate) fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Repeat a call that failed with `EINTR`.
pub(crate) fn retry<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => return r,
        }
    }
}

/// Clear `errno`, for calls such as `readdir` that report an error only through it.
#[allow(unsafe_code)]
pub(crate) fn clear_errno() {
    // SAFETY: the function returns the calling thread's `errno` location, which is valid and
    // writable for the life of the thread.
    unsafe {
        #[cfg(target_os = "linux")]
        let p = libc::__errno_location();
        #[cfg(target_os = "macos")]
        let p = libc::__error();
        *p = 0;
    }
}

pub(crate) fn errno_is(e: &io::Error, code: libc::c_int) -> bool {
    e.raw_os_error() == Some(code)
}

#[cfg(test)]
mod tests {
    use super::component;
    use std::ffi::OsStr;

    #[test]
    fn components() {
        for bad in ["", ".", "..", "a/b", "/", "a/", "/a", "a\0b"] {
            assert!(component(OsStr::new(bad)).is_none(), "{bad:?}");
        }
        for good in ["a", "...", ".hidden", "store.init", "bridge.lock", "a b"] {
            assert!(component(OsStr::new(good)).is_some(), "{good:?}");
        }
    }
}
