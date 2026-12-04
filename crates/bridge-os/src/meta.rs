//! What `fstat` says about an open handle, and the permission rules of design section 2.2.
//!
//! The judgements are pure functions of a [`Meta`] and the caller's uid, so every rule is tested
//! without touching the file system. They never repair anything: a loose mode is refused, not
//! tightened (the Windows rule).

use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};

/// File type, from `st_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    /// FIFO, socket, device.
    Other,
}

/// The `fstat` fields the Bridge judges by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub dev: u64,
    pub ino: u64,
    /// Full `st_mode` (type and permission bits).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub size: u64,
}

const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;
const S_ISVTX: u32 = 0o1000;
/// Write for group or other.
const GO_WRITE: u32 = 0o022;
/// Any access for group or other.
const GO_ANY: u32 = 0o077;

impl Meta {
    /// `fstat` of an open handle: describes exactly the object that is held, whatever its name
    /// points to by now.
    #[allow(unsafe_code)]
    pub fn of(handle: &impl AsFd) -> io::Result<Meta> {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the descriptor is valid while `handle` is borrowed; `st` is writable memory of
        // the size `fstat` fills.
        crate::sys::check(unsafe { libc::fstat(handle.as_fd().as_raw_fd(), st.as_mut_ptr()) })?;
        // SAFETY: `fstat` succeeded, so it filled the whole structure.
        Ok(Meta::from_stat(unsafe { st.assume_init_ref() }))
    }

    pub fn kind(&self) -> Kind {
        match self.mode & S_IFMT {
            S_IFDIR => Kind::Dir,
            S_IFREG => Kind::File,
            S_IFLNK => Kind::Symlink,
            _ => Kind::Other,
        }
    }

    /// Permission bits including setuid, setgid and sticky.
    pub fn perm(&self) -> u32 {
        self.mode & 0o7777
    }

    /// The same object (device and inode).
    pub fn same_object(&self, other: &Meta) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }

    // The field types differ by OS and architecture (`st_mode` is u16 on macOS, `st_nlink` u16,
    // u32 or u64), so a conversion that is a no-op on one target is needed on another.
    #[allow(clippy::useless_conversion)]
    pub(crate) fn from_stat(st: &libc::stat) -> Meta {
        Meta {
            dev: dev_number(st),
            ino: st.st_ino,
            mode: u32::from(st.st_mode),
            uid: st.st_uid,
            gid: st.st_gid,
            nlink: u64::from(st.st_nlink),
            // Never negative for anything fstat returns.
            size: u64::try_from(st.st_size).unwrap_or(0),
        }
    }
}

#[cfg(target_os = "linux")]
fn dev_number(st: &libc::stat) -> u64 {
    st.st_dev
}

#[cfg(target_os = "macos")]
fn dev_number(st: &libc::stat) -> u64 {
    // `dev_t` is a signed 32-bit number on macOS; keep its bits.
    u64::from(st.st_dev as u32)
}

/// Why a directory or file fails a rule. Carries no path, so it can be logged anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    WrongKind {
        expected: Kind,
        found: Kind,
    },
    /// Owned by an account that is not allowed here.
    Owner {
        uid: u32,
    },
    /// Group or other may write, and it is not a root-owned sticky directory.
    WritableByOthers {
        mode: u32,
    },
    /// Group or other have any access.
    AccessibleByOthers {
        mode: u32,
    },
    /// More than one name points to this file.
    HardLinked {
        links: u64,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::WrongKind { expected, found } => {
                write!(f, "expected {expected:?}, found {found:?}")
            }
            Violation::Owner { uid } => write!(f, "owned by uid {uid}"),
            Violation::WritableByOthers { mode } => {
                write!(f, "writable by group or others (mode {mode:o})")
            }
            Violation::AccessibleByOthers { mode } => {
                write!(f, "accessible by group or others (mode {mode:o})")
            }
            Violation::HardLinked { links } => write!(f, "has {links} hard links"),
        }
    }
}

impl std::error::Error for Violation {}

fn expect_kind(m: &Meta, expected: Kind) -> Result<(), Violation> {
    let found = m.kind();
    if found == expected {
        Ok(())
    } else {
        Err(Violation::WrongKind { expected, found })
    }
}

/// A directory on the way to the data folder (design 2.2 "상위 폴더 조건"): owned by root or
/// `me`, and nobody else may write in it, except in a sticky directory owned by root (`/tmp`),
/// where others cannot rename or delete what they don't own. Then no other account can swap the
/// next name on the path.
pub fn check_ancestor(m: &Meta, me: u32) -> Result<(), Violation> {
    expect_kind(m, Kind::Dir)?;
    if m.uid != 0 && m.uid != me {
        return Err(Violation::Owner { uid: m.uid });
    }
    if m.perm() & GO_WRITE != 0 && !(m.uid == 0 && m.perm() & S_ISVTX != 0) {
        return Err(Violation::WritableByOthers { mode: m.perm() });
    }
    Ok(())
}

/// The data folder itself, or a folder inside it: owned by `me`, no access at all for group or
/// other.
pub fn check_private_dir(m: &Meta, me: u32) -> Result<(), Violation> {
    expect_kind(m, Kind::Dir)?;
    check_private_common(m, me)
}

/// A file inside the data folder: a regular file owned by `me`, no access for group or other,
/// and exactly one name (a second link could sit somewhere others can reach).
pub fn check_private_file(m: &Meta, me: u32) -> Result<(), Violation> {
    expect_kind(m, Kind::File)?;
    check_private_common(m, me)?;
    if m.nlink != 1 {
        return Err(Violation::HardLinked { links: m.nlink });
    }
    Ok(())
}

fn check_private_common(m: &Meta, me: u32) -> Result<(), Violation> {
    if m.uid != me {
        return Err(Violation::Owner { uid: m.uid });
    }
    if m.perm() & GO_ANY != 0 {
        return Err(Violation::AccessibleByOthers { mode: m.perm() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 1000;
    const OTHER: u32 = 1001;

    fn meta(kind: u32, perm: u32, uid: u32, nlink: u64) -> Meta {
        Meta {
            dev: 1,
            ino: 2,
            mode: kind | perm,
            uid,
            gid: uid,
            nlink,
            size: 0,
        }
    }
    fn dir(perm: u32, uid: u32) -> Meta {
        meta(S_IFDIR, perm, uid, 2)
    }
    fn file(perm: u32, uid: u32, nlink: u64) -> Meta {
        meta(S_IFREG, perm, uid, nlink)
    }

    #[test]
    fn kinds() {
        assert_eq!(dir(0o700, ME).kind(), Kind::Dir);
        assert_eq!(file(0o600, ME, 1).kind(), Kind::File);
        assert_eq!(meta(S_IFLNK, 0o777, ME, 1).kind(), Kind::Symlink);
        assert_eq!(meta(0o010_000, 0o600, ME, 1).kind(), Kind::Other); // FIFO
        assert_eq!(meta(0o140_000, 0o600, ME, 1).kind(), Kind::Other); // socket
    }

    #[test]
    fn ancestor_rules() {
        // allowed
        for ok in [
            dir(0o755, 0),
            dir(0o755, ME),
            dir(0o700, ME),
            dir(0o1777, 0), // /tmp
            dir(0o1733, 0),
            dir(0o711, 0),
        ] {
            assert_eq!(
                check_ancestor(&ok, ME),
                Ok(()),
                "{:o} uid {}",
                ok.perm(),
                ok.uid
            );
        }
        // another account's folder, even if nobody else may write
        assert_eq!(
            check_ancestor(&dir(0o755, OTHER), ME),
            Err(Violation::Owner { uid: OTHER })
        );
        assert_eq!(
            check_ancestor(&dir(0o1777, OTHER), ME),
            Err(Violation::Owner { uid: OTHER })
        );
        // writable by others without the root-owned sticky exception
        for (perm, uid) in [
            (0o775, 0),
            (0o757, 0),
            (0o777, 0),
            (0o770, ME),
            (0o1777, ME), // sticky, but not root's
            (0o2775, 0),  // setgid is not sticky
        ] {
            assert_eq!(
                check_ancestor(&dir(perm, uid), ME),
                Err(Violation::WritableByOthers { mode: perm }),
                "{perm:o} uid {uid}"
            );
        }
        // not a directory
        assert_eq!(
            check_ancestor(&file(0o755, 0, 1), ME),
            Err(Violation::WrongKind {
                expected: Kind::Dir,
                found: Kind::File
            })
        );
        assert!(check_ancestor(&meta(S_IFLNK, 0o777, 0, 1), ME).is_err());
    }

    #[test]
    fn private_dir_rules() {
        assert_eq!(check_private_dir(&dir(0o700, ME), ME), Ok(()));
        assert_eq!(check_private_dir(&dir(0o500, ME), ME), Ok(()));
        for perm in [
            0o710,
            0o701,
            0o740,
            0o704,
            0o750,
            0o755,
            0o720,
            0o702,
            0o1700 | 0o001,
        ] {
            assert_eq!(
                check_private_dir(&dir(perm, ME), ME),
                Err(Violation::AccessibleByOthers { mode: perm }),
                "{perm:o}"
            );
        }
        // root's folder is not ours, even with a strict mode
        assert_eq!(
            check_private_dir(&dir(0o700, 0), ME),
            Err(Violation::Owner { uid: 0 })
        );
        assert_eq!(
            check_private_dir(&dir(0o700, OTHER), ME),
            Err(Violation::Owner { uid: OTHER })
        );
        assert!(check_private_dir(&file(0o600, ME, 1), ME).is_err());
    }

    #[test]
    fn private_file_rules() {
        assert_eq!(check_private_file(&file(0o600, ME, 1), ME), Ok(()));
        assert_eq!(check_private_file(&file(0o400, ME, 1), ME), Ok(()));
        for perm in [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o644, 0o666] {
            assert_eq!(
                check_private_file(&file(perm, ME, 1), ME),
                Err(Violation::AccessibleByOthers { mode: perm }),
                "{perm:o}"
            );
        }
        assert_eq!(
            check_private_file(&file(0o600, ME, 2), ME),
            Err(Violation::HardLinked { links: 2 })
        );
        assert_eq!(
            check_private_file(&file(0o600, ME, 0), ME),
            Err(Violation::HardLinked { links: 0 })
        );
        assert_eq!(
            check_private_file(&file(0o600, OTHER, 1), ME),
            Err(Violation::Owner { uid: OTHER })
        );
        assert_eq!(
            check_private_file(&file(0o600, 0, 1), ME),
            Err(Violation::Owner { uid: 0 })
        );
        for kind in [S_IFDIR, S_IFLNK, 0o010_000, 0o140_000, 0o020_000] {
            assert!(check_private_file(&meta(kind, 0o600, ME, 1), ME).is_err());
        }
    }
}
