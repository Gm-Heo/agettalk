//! Reading a file that the PC owner names over the admin channel: an SSH key to import (request
//! §2A) or a DB TLS certificate. The daemon runs as the same user as the admin client, so this
//! reads nothing the owner couldn't read. It still refuses anything but a plain file on a local
//! drive, reached without any link:
//! - a relative path, a path with `..`, and anything but a drive-letter path (`C:\…`): UNC
//!   (`\server\share`), `\?\UNC\…`, `\?\C:\…`, `\.\…` and other device paths are refused;
//! - a link of any kind (symlink, junction, other reparse point) **anywhere on the path**: every
//!   folder from the drive root down is opened itself (`FILE_FLAG_OPEN_REPARSE_POINT`, never its
//!   target) and refused if it is a reparse point, and the file is opened the same way;
//! - a path that resolves elsewhere: the final path Windows gives for the file (as
//!   `GetFinalPathNameByHandle`, through `std::fs::canonicalize`) must be the path as named. So
//!   a mapped network drive (it resolves to `\?\UNC\…`), a `subst` drive and 8.3 short names
//!   are refused too;
//! - a directory, device or anything else that isn't a regular file;
//! - an empty file, or one larger than the limit.
//!
//! The folders stay open, without `FILE_SHARE_DELETE`, until the file has been read, so none of
//! them can be renamed, removed or replaced by a junction meanwhile. The file is opened once,
//! its metadata is read from that handle, and it is read through the same handle with other
//! writers shut out (`FILE_SHARE_READ`), so it can't be swapped between the check and the read.
//! It is copied into the store: the path is never used again.
//!
//! Not detected: a **hard link** (a second name of the same file). The stable standard library
//! can't read a file's link count, and this crate adds no dependency for it. A hard link can only
//! name a file on the same volume that the owner could already read, and the content is checked
//! like any other (an encrypted OpenSSH key, or one certificate).

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

/// Why a named file wasn't read. Carries no path and no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unreadable;

/// `FILE_FLAG_OPEN_REPARSE_POINT`.
#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_SHARE_READ`.
#[cfg(windows)]
const SHARE_READ: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(windows)]
const ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// `FILE_FLAG_BACKUP_SEMANTICS`: needed to open a folder.
#[cfg(windows)]
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_READ_ATTRIBUTES`: all a folder handle here needs.
#[cfg(windows)]
const READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `FILE_SHARE_WRITE`.
#[cfg(windows)]
const SHARE_WRITE: u32 = 0x0000_0002;

/// Every folder of `path` from the drive root down, each opened itself (never a link target),
/// checked not to be a reparse point, and held open without `FILE_SHARE_DELETE` so it can't be
/// renamed or replaced until the handles are dropped. Only `X:\…` paths without `..`.
#[cfg(windows)]
fn hold_folders(path: &Path) -> Result<Vec<std::fs::File>, Unreadable> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Prefix};
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(Unreadable);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || parts.next() != Some(Component::RootDir) {
        return Err(Unreadable);
    }
    let names: Vec<_> = parts.collect();
    if names.is_empty() || names.iter().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(Unreadable);
    }
    let mut folder = std::path::PathBuf::from(prefix.as_os_str());
    folder.push("\\");
    let mut held = Vec::with_capacity(names.len());
    // The drive root, then every folder but the file itself.
    let folders = std::iter::once(None).chain(names[..names.len() - 1].iter().map(Some));
    for name in folders {
        if let Some(name) = name {
            folder.push(name);
        }
        let f = OpenOptions::new()
            .access_mode(READ_ATTRIBUTES)
            .share_mode(SHARE_READ | SHARE_WRITE)
            .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
            .open(&folder)
            .map_err(|_| Unreadable)?;
        let meta = f.metadata().map_err(|_| Unreadable)?;
        if !meta.is_dir() || meta.file_attributes() & ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Unreadable);
        }
        held.push(f);
    }
    Ok(held)
}

/// The final path of the file (what `GetFinalPathNameByHandle` gives, `\\?\X:\…`) is the path
/// as named, compared without case. Run while the folders are held and the file is open.
#[cfg(windows)]
fn resolves_to_itself(path: &Path) -> bool {
    let Ok(real) = std::fs::canonicalize(path) else {
        return false;
    };
    use std::path::Component;
    let mut expected = String::from(r"\\?\");
    for c in path.components() {
        match c {
            Component::Prefix(p) => expected.push_str(&p.as_os_str().to_string_lossy()),
            Component::RootDir => {}
            Component::Normal(name) => {
                expected.push('\\');
                expected.push_str(&name.to_string_lossy());
            }
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    real.to_string_lossy().to_lowercase() == expected.to_lowercase()
}

/// Linux and macOS (design S7): the folder walked from `/` one name at a time without following a
/// link (`Dir::open_checked`: every folder owned by root or this account and writable by nobody
/// else, `..` refused), then the file opened in it with `O_NOFOLLOW`, as a regular file only. The
/// walk holds the folder, so a rename above it can't redirect the open. The open file must belong
/// to this account or root ([`read_owner_file`]).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_unix(path: &Path) -> Result<std::fs::File, Unreadable> {
    use std::path::Component;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Unreadable);
    }
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Unreadable);
    };
    let dir = bridge_os::dir::Dir::open_checked(folder, bridge_os::ids::current_uid())
        .map_err(|_| Unreadable)?;
    dir.open_file(name, false).map_err(|_| Unreadable)
}

/// The whole file, at most `max` bytes.
pub(crate) fn read_owner_file(path: &Path, max: usize) -> Result<Vec<u8>, Unreadable> {
    if !path.is_absolute() {
        return Err(Unreadable);
    }
    // Held until the file has been read (dropped at the end of this function).
    #[cfg(windows)]
    let _folders = hold_folders(path)?;
    // Before opening as well: a link is refused even where the flag below doesn't exist.
    let before = std::fs::symlink_metadata(path).map_err(|_| Unreadable)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(Unreadable);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let file = open_unix(path)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let file = {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(OPEN_REPARSE_POINT);
            options.share_mode(SHARE_READ);
        }
        options.open(path).map_err(|_| Unreadable)?
    };
    let meta = file.metadata().map_err(|_| Unreadable)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & ATTRIBUTE_REPARSE_POINT != 0 || !resolves_to_itself(path) {
            return Err(Unreadable);
        }
    }
    // Owned by this account or root (S7 review): a file that another account owns, even one that
    // lets others read it, is not taken as this owner's key or certificate.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = meta.uid();
        if owner != 0 && owner != bridge_os::ids::current_uid() {
            return Err(Unreadable);
        }
    }
    let limit = u64::try_from(max).map_err(|_| Unreadable)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return Err(Unreadable);
    }
    let mut out = Vec::with_capacity(max.min(64 * 1024));
    file.take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|_| Unreadable)?;
    if out.is_empty() || out.len() > max {
        wipe(&mut out);
        return Err(Unreadable);
    }
    Ok(out)
}

/// Best effort: zero a buffer that may have held a plaintext key before it is freed. This crate
/// has no `zeroize` (no new dependency), so `black_box` keeps the writes from being dropped.
pub(crate) fn wipe(buf: &mut Vec<u8>) {
    buf.fill(0);
    std::hint::black_box(&buf);
    buf.clear();
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_file_within_the_limit_is_read() {
        let dir = crate::rooms::tests::scratch_dir();
        let file = dir.path().join("key");
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(read_owner_file(&file, 3).unwrap(), b"abc");
        assert_eq!(read_owner_file(&file, 2), Err(Unreadable), "too large");
        assert_eq!(
            read_owner_file(&dir.path(), 10),
            Err(Unreadable),
            "a folder"
        );
        assert_eq!(
            read_owner_file(Path::new("key"), 10),
            Err(Unreadable),
            "relative"
        );
        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(read_owner_file(&empty, 10), Err(Unreadable), "empty");
        assert_eq!(
            read_owner_file(&dir.path().join("none"), 10),
            Err(Unreadable)
        );
    }

    /// A junction anywhere above the file is refused, though the same file is read by its real
    /// path; so is every path that isn't a plain drive-letter path.
    #[test]
    fn parent_junctions_unc_and_device_paths_are_refused() {
        let dir = crate::rooms::tests::scratch_dir();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("key"), b"abc").unwrap();
        assert_eq!(read_owner_file(&real.join("key"), 10).unwrap(), b"abc");
        let link = dir.path().join("link");
        let made = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(made.success(), "mklink /J");
        assert_eq!(
            std::fs::read(link.join("key")).unwrap(),
            b"abc",
            "the junction works"
        );
        assert_eq!(
            read_owner_file(&link.join("key"), 10),
            Err(Unreadable),
            "a junction as a parent folder"
        );
        let text = real.join("key").display().to_string();
        let drive = &text[..1];
        let rest = &text[2..];
        for other in [
            format!(r"\\localhost\{drive}${rest}"),
            format!(r"\\?\UNC\localhost\{drive}${rest}"),
            format!(r"\\?\{text}"),
            format!(r"\\.\{text}"),
            format!(r"{}\..\real\key", real.display()),
        ] {
            assert_eq!(
                read_owner_file(Path::new(&other), 10),
                Err(Unreadable),
                "{other}"
            );
        }
        std::fs::remove_dir(&link).unwrap();
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod unix_tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    /// A plain file within the limit is read; a link at the file or above it, `..`, a folder, a
    /// FIFO and a folder that others may write to are refused.
    #[test]
    fn only_a_plain_file_reached_without_links_is_read() {
        let dir = bridge_storage::test_support::TestRoot::new();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let key = real.join("key");
        std::fs::write(&key, b"abc").unwrap();
        assert_eq!(read_owner_file(&key, 3).unwrap(), b"abc");
        assert_eq!(read_owner_file(&key, 2), Err(Unreadable), "too large");
        assert_eq!(read_owner_file(&real, 10), Err(Unreadable), "a folder");
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        assert_eq!(
            read_owner_file(&link.join("key"), 10),
            Err(Unreadable),
            "a linked folder"
        );
        symlink(&key, real.join("key-link")).unwrap();
        assert_eq!(
            read_owner_file(&real.join("key-link"), 10),
            Err(Unreadable),
            "a link"
        );
        let dotdot = real.join("../real/key");
        assert_eq!(read_owner_file(&dotdot, 10), Err(Unreadable), "..");
        let fifo = real.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(read_owner_file(&fifo, 10), Err(Unreadable), "a FIFO");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            read_owner_file(&key, 10),
            Err(Unreadable),
            "a folder others may write"
        );
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(read_owner_file(&key, 10).unwrap(), b"abc");
    }

    /// S7 review: a readable file that another account owns is refused; one of root's is read.
    /// Needs the fixtures that root makes in scripts/linux-check/Dockerfile (`mine-readable`, a
    /// folder of this account holding `foreign-content`, 0644 of uid 1001, and `root-content`,
    /// 0644 of root): `scripts/linux-check.sh test -p bridge-daemon -- --include-ignored`.
    #[test]
    #[ignore = "needs the second-account fixtures of scripts/linux-check/Dockerfile"]
    fn only_files_of_this_account_or_root_are_read() {
        let f = std::path::PathBuf::from(
            std::env::var_os("AGETTALK_OS_FIXTURES").expect("AGETTALK_OS_FIXTURES is not set"),
        )
        .join("mine-readable");
        let foreign = f.join("foreign-content");
        assert_eq!(std::fs::read(&foreign).unwrap(), b"abc", "readable to us");
        assert_eq!(
            read_owner_file(&foreign, 10),
            Err(Unreadable),
            "another account's"
        );
        assert_eq!(
            read_owner_file(&f.join("root-content"), 10).unwrap(),
            b"abc"
        );
    }
}
