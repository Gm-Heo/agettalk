//! macOS only: extended ACLs (design 2.2) and the per-user temporary folder (design 2.4).
//!
//! Compile-checked in the Linux container (`--target aarch64-apple-darwin`); not run until it is
//! tested on a Mac (design S1 "[Mac 필요]").

use std::ffi::{CStr, OsStr};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// `<sys/acl.h>`; the `libc` crate does not declare these. All in libSystem, which every macOS
/// program links, so no build step is needed.
#[allow(non_camel_case_types, unsafe_code)]
mod ffi {
    use std::ffi::{c_int, c_void};

    #[repr(C)]
    pub struct _acl {
        _private: [u8; 0],
    }
    #[repr(C)]
    pub struct _acl_entry {
        _private: [u8; 0],
    }
    pub type acl_t = *mut _acl;
    pub type acl_entry_t = *mut _acl_entry;
    /// `acl_type_t` is a C enum (an `int`).
    pub type acl_type_t = c_int;

    pub const ACL_TYPE_EXTENDED: acl_type_t = 0x0000_0100;
    pub const ACL_FIRST_ENTRY: c_int = 0;

    unsafe extern "C" {
        pub fn acl_get_fd_np(fd: c_int, ty: acl_type_t) -> acl_t;
        pub fn acl_get_entry(acl: acl_t, entry_id: c_int, entry: *mut acl_entry_t) -> c_int;
        pub fn acl_free(obj: *mut c_void) -> c_int;
    }
}

/// Whether the open file or directory has at least one extended ACL entry. Any entry counts,
/// allow or deny. `ENOENT` from `acl_get_fd_np` means "no ACL".
#[allow(unsafe_code)]
pub(crate) fn has_extended_acl(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // SAFETY: valid descriptor; returns an ACL we own or null with errno.
    let acl = unsafe { ffi::acl_get_fd_np(fd.as_raw_fd(), ffi::ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENOENT) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    let mut entry: ffi::acl_entry_t = std::ptr::null_mut();
    // SAFETY: `acl` is a valid ACL; `entry` is writable. The entry points into `acl` and is not
    // used after `acl_free`.
    let rc = unsafe { ffi::acl_get_entry(acl, ffi::ACL_FIRST_ENTRY, &mut entry) };
    // Read before `acl_free`, which may change errno.
    let err = io::Error::last_os_error();
    // SAFETY: `acl` came from `acl_get_fd_np` and is freed exactly once.
    unsafe { ffi::acl_free(acl.cast()) };
    // 0: there is a first entry. -1 with EINVAL: the list is empty (`acl` is valid and
    // ACL_FIRST_ENTRY is a valid entry id, so the empty list is the only EINVAL left). Anything
    // else is an error, never "no ACL".
    match rc {
        0 => Ok(true),
        -1 if err.raw_os_error() == Some(libc::EINVAL) => Ok(false),
        -1 => Err(err),
        other => Err(io::Error::other(format!(
            "acl_get_entry: unexpected result {other}"
        ))),
    }
}

/// The per-user temporary folder (`confstr(_CS_DARWIN_USER_TEMP_DIR)`, under `/var/folders`,
/// owned by the user, 0700), canonical: `/var` is a link to `/private/var`, and
/// [`crate::Dir::open_checked`] refuses links, so the result is `/private/var/folders/...`.
/// Without the trailing `/`.
#[allow(unsafe_code)]
pub fn user_temp_dir() -> io::Result<PathBuf> {
    let name = libc::_CS_DARWIN_USER_TEMP_DIR;
    // SAFETY: a null buffer of length 0 only asks for the needed size.
    let need = unsafe { libc::confstr(name, std::ptr::null_mut(), 0) };
    if need == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; need];
    // SAFETY: `buf` is writable for `need` bytes, which is what is passed.
    let got = unsafe { libc::confstr(name, buf.as_mut_ptr().cast(), need) };
    if got == 0 || got > need {
        return Err(io::Error::other(
            "confstr: user temporary folder not available",
        ));
    }
    let s = CStr::from_bytes_until_nul(&buf).map_err(io::Error::other)?;
    let raw = Path::new(OsStr::from_bytes(s.to_bytes()));
    if !raw.is_absolute() {
        return Err(io::Error::other(
            "confstr: user temporary folder is not absolute",
        ));
    }
    // Links resolved (`/var` -> `/private/var`); the result has no trailing `/`. The walk that
    // uses it checks every folder of the canonical path again.
    std::fs::canonicalize(raw)
}
