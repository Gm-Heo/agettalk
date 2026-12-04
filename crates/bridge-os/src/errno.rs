//! Error numbers that callers keep as plain codes (the rollback record of bridge-storage reports
//! OS errors as numbers, like the Windows registry errors). Same values as `<errno.h>`.

/// The name does not exist.
pub const ENOENT: i32 = libc::ENOENT;
/// An input or output error.
pub const EIO: i32 = libc::EIO;
/// Not allowed: used for an entry that breaks a permission rule.
pub const EPERM: i32 = libc::EPERM;
/// A symbolic link where none may be (`O_NOFOLLOW`).
pub const ELOOP: i32 = libc::ELOOP;
pub const EEXIST: i32 = libc::EEXIST;
pub const EINVAL: i32 = libc::EINVAL;
/// On another file system than expected.
pub const EXDEV: i32 = libc::EXDEV;
pub const ENOTDIR: i32 = libc::ENOTDIR;
/// Permission denied.
pub const EACCES: i32 = libc::EACCES;

/// The text of an error number, as `strerror` gives it, for messages.
pub fn text(code: i32) -> String {
    std::io::Error::from_raw_os_error(code).to_string()
}
