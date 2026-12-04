//! Who the process runs as, and the rule of design W14: the Bridge refuses to run as root and
//! refuses setuid/setgid execution (real and effective ids must be equal).

/// Real and effective user and group ids of this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessIds {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

/// Why [`ProcessIds::check_unprivileged`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdViolation {
    /// Real or effective uid 0.
    #[error("running as root")]
    Root,
    /// Real and effective uid differ (setuid execution or a partial privilege change).
    #[error("real and effective user differ")]
    SetUid,
    /// Real and effective gid differ (setgid execution).
    #[error("real and effective group differ")]
    SetGid,
}

impl ProcessIds {
    #[allow(unsafe_code)]
    pub fn current() -> ProcessIds {
        // SAFETY: these calls take no arguments, cannot fail and only read process state.
        unsafe {
            ProcessIds {
                uid: libc::getuid(),
                euid: libc::geteuid(),
                gid: libc::getgid(),
                egid: libc::getegid(),
            }
        }
    }

    /// Refuse root (real or effective) and differing real/effective ids.
    pub fn check_unprivileged(&self) -> Result<(), IdViolation> {
        if self.uid == 0 || self.euid == 0 {
            return Err(IdViolation::Root);
        }
        if self.uid != self.euid {
            return Err(IdViolation::SetUid);
        }
        if self.gid != self.egid {
            return Err(IdViolation::SetGid);
        }
        Ok(())
    }
}

/// The real uid of this process: the account whose files the Bridge may use.
pub fn current_uid() -> u32 {
    ProcessIds::current().uid
}

/// The uid of the process at the other end of the connected Unix stream socket `socket`, as the
/// kernel recorded it when the connection was made (the client's at `connect`, the server's at
/// `listen`). It stays readable after the other end has closed, as long as `socket` is open.
///
/// - Linux: `getsockopt(SO_PEERCRED)`.
/// - macOS: `getpeereid` (`LOCAL_PEERCRED`) only. Tokio's `peer_cred` also asks for the peer's
///   process ID (`LOCAL_PEEREPID`), which fails once the peer has closed, so a client that wrote
///   its frame and closed at once would be refused (S6 review F2). Not run on a Mac yet.
#[allow(unsafe_code)]
pub fn peer_uid(socket: std::os::fd::BorrowedFd<'_>) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `ucred` is plain data, for which all zeroes is a valid value.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid descriptor; `cred` is `len` writable bytes, and the call writes at most
        // that many and sets `len` to what it wrote.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if len as usize != size_of::<libc::ucred>() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(cred.uid)
    }
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
        // SAFETY: valid descriptor; both out-pointers are writable and outlive the call.
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(uid: u32, euid: u32, gid: u32, egid: u32) -> ProcessIds {
        ProcessIds {
            uid,
            euid,
            gid,
            egid,
        }
    }

    #[test]
    fn policy() {
        assert_eq!(ids(1000, 1000, 1000, 1000).check_unprivileged(), Ok(()));
        assert_eq!(ids(1000, 1000, 0, 0).check_unprivileged(), Ok(()));
        assert_eq!(ids(0, 0, 0, 0).check_unprivileged(), Err(IdViolation::Root));
        assert_eq!(
            ids(1000, 0, 1000, 1000).check_unprivileged(),
            Err(IdViolation::Root)
        );
        assert_eq!(
            ids(0, 1000, 1000, 1000).check_unprivileged(),
            Err(IdViolation::Root)
        );
        assert_eq!(
            ids(1000, 1001, 1000, 1000).check_unprivileged(),
            Err(IdViolation::SetUid)
        );
        assert_eq!(
            ids(1000, 1000, 1000, 1001).check_unprivileged(),
            Err(IdViolation::SetGid)
        );
    }

    #[test]
    fn current_matches_std() {
        use std::os::unix::fs::MetadataExt;
        let me = ProcessIds::current();
        // A file this process creates belongs to its effective uid.
        let p = std::env::temp_dir().join(format!("bridge-os-ids-{}", std::process::id()));
        std::fs::write(&p, b"").unwrap();
        let owner = std::fs::metadata(&p).unwrap().uid();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(owner, me.euid);
        assert_eq!(current_uid(), me.uid);
    }

    /// Both ends see this process's uid, also after the other end has closed (F2: a client that
    /// writes its frame and closes at once).
    #[test]
    fn the_peer_uid_survives_the_peer_closing() {
        use std::os::fd::AsFd;
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(peer_uid(a.as_fd()).unwrap(), current_uid());
        assert_eq!(peer_uid(b.as_fd()).unwrap(), current_uid());
        drop(b);
        assert_eq!(peer_uid(a.as_fd()).unwrap(), current_uid());
        // Not a socket.
        let file = std::fs::File::open("/").unwrap();
        assert!(peer_uid(file.as_fd()).is_err());
    }
}
