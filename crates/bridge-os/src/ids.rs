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
}
