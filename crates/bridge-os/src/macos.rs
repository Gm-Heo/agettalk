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

/// `<sys/fcntl.h>`: the path of an open file without firmlinks (macOS 10.15 and later).
const F_GETPATH_NOFIRMLINK: libc::c_int = 102;
/// `MAXPATHLEN`, the buffer size `F_GETPATH_NOFIRMLINK` needs.
const MAXPATHLEN: usize = 1024;

/// The path of the open `fd` as the kernel knows it, without firmlinks
/// (`fcntl(F_GETPATH_NOFIRMLINK)`).
#[allow(unsafe_code)]
pub(crate) fn path_without_firmlinks(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; MAXPATHLEN];
    // SAFETY: valid descriptor; `buf` is writable for MAXPATHLEN bytes, which the call needs.
    crate::sys::check(unsafe {
        libc::fcntl(fd.as_raw_fd(), F_GETPATH_NOFIRMLINK, buf.as_mut_ptr())
    })?;
    let s = CStr::from_bytes_until_nul(&buf).map_err(io::Error::other)?;
    let path = PathBuf::from(OsStr::from_bytes(s.to_bytes()));
    if !path.is_absolute() {
        return Err(io::Error::other(
            "F_GETPATH_NOFIRMLINK: not an absolute path",
        ));
    }
    Ok(path)
}

/// `<sys/attr.h>`; declared here like the ACL calls above.
#[allow(non_camel_case_types, unsafe_code)]
mod attr {
    use std::ffi::{c_int, c_uint, c_void};

    #[repr(C)]
    pub struct attrlist {
        pub bitmapcount: u16,
        pub reserved: u16,
        pub commonattr: u32,
        pub volattr: u32,
        pub dirattr: u32,
        pub fileattr: u32,
        pub forkattr: u32,
    }

    pub const ATTR_BIT_MAP_COUNT: u16 = 5;
    pub const ATTR_CMN_NAME: u32 = 0x0000_0001;

    unsafe extern "C" {
        pub fn fgetattrlist(
            fd: c_int,
            list: *mut c_void,
            buf: *mut c_void,
            size: usize,
            options: c_uint,
        ) -> c_int;
    }
}

/// The name of the open `fd` as stored on disk (`fgetattrlist(ATTR_CMN_NAME)`): the stored letter
/// case and Unicode form. **At the root of a mounted volume this is the volume's name**, not the
/// name of the folder it is mounted on (`/System/Volumes/Data` gives "Macintosh HD - Data"):
/// callers keep their own name where the device changes. The buffer holds the returned length
/// (`u32`), then an `attrreference_t` (`i32` offset from itself, `u32` length including the NUL),
/// then the name.
#[allow(unsafe_code)]
pub(crate) fn stored_name(fd: BorrowedFd<'_>) -> io::Result<std::ffi::OsString> {
    let mut list = attr::attrlist {
        bitmapcount: attr::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: attr::ATTR_CMN_NAME,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // 4 + 8 bytes of header and NAME_MAX (255) UTF-8 characters of up to 3 bytes each, and NUL.
    let mut buf = vec![0u8; 4 + 8 + 255 * 3 + 1];
    // SAFETY: valid descriptor; `list` and `buf` are writable for their sizes, which are passed.
    crate::sys::check(unsafe {
        attr::fgetattrlist(
            fd.as_raw_fd(),
            (&raw mut list).cast(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
        )
    })?;
    let bad = || io::Error::other("fgetattrlist: malformed name");
    let word = |at: usize| -> io::Result<[u8; 4]> {
        buf.get(at..at + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .ok_or_else(bad)
    };
    let returned = u32::from_ne_bytes(word(0)?) as usize;
    let offset = i32::from_ne_bytes(word(4)?);
    let length = u32::from_ne_bytes(word(8)?) as usize;
    // The offset is relative to the `attrreference_t` itself, at byte 4.
    let start = usize::try_from(offset)
        .ok()
        .and_then(|o| o.checked_add(4))
        .ok_or_else(bad)?;
    let end = start.checked_add(length).ok_or_else(bad)?;
    if end > returned.min(buf.len()) || length == 0 {
        return Err(bad());
    }
    let name = CStr::from_bytes_until_nul(&buf[start..end]).map_err(|_| bad())?;
    let name = name.to_bytes();
    if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
        return Err(bad());
    }
    Ok(OsStr::from_bytes(name).to_os_string())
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
