//! What this CLI remembers between runs about network saves and `room.create` changes whose
//! result it could not confirm (S8), so that it refuses a loosening of the same setting as the
//! GUI does (`apps/desktop` `Model::config_blocks`). Linux and macOS keep it in a private file
//! next to the admin socket (`bridge_admin::unclear`). Windows keeps nothing between runs: there
//! every run starts without unclear results, as a newly opened GUI does.

use std::time::Duration;

use bridge_admin::proto::{DeviceId, InstanceId};
use bridge_admin::transport::AdminTarget;

/// A setting whose newest change has an unclear result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tracked {
    Network,
    Permission(DeviceId),
}

/// What is known about earlier unclear results of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Earlier {
    /// These settings have an unclear newest change.
    Unclear(Vec<Tracked>),
    /// The note can't be read: every loosening is refused (the text says why and where).
    Unreadable(String),
}

impl Earlier {
    /// Whether a loosening of this kind is held back: `Network`, or any device's permission
    /// (the GUI holds back every grant while one device's change is unclear).
    pub fn blocks(&self, network: bool) -> bool {
        match self {
            Earlier::Unclear(list) => list.iter().any(|t| match t {
                Tracked::Network => network,
                Tracked::Permission(_) => !network,
            }),
            Earlier::Unreadable(_) => true,
        }
    }

    /// Whether this exact setting's newest change is unclear (or not known).
    pub fn has(&self, tracked: Tracked) -> bool {
        match self {
            Earlier::Unclear(list) => list.contains(&tracked),
            Earlier::Unreadable(_) => true,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use bridge_admin::unclear::{self, NoteError, Setting};

    use super::*;

    fn setting(t: Tracked) -> Setting {
        match t {
            Tracked::Network => Setting::Network,
            Tracked::Permission(id) => Setting::Permission(id),
        }
    }

    fn tracked(s: Setting) -> Tracked {
        match s {
            Setting::Network => Tracked::Network,
            Setting::Permission(id) => Tracked::Permission(id),
        }
    }

    fn why(target: &AdminTarget, e: &NoteError) -> String {
        let path = unclear::note_path(target);
        match e {
            NoteError::Damaged => format!(
                "이전 결과 기록 파일 {}이 이 계정 전용(0600)이 아니거나 형식이 맞지 않습니다. 내용을 확인한 뒤 직접 지우세요",
                path.display()
            ),
            other => format!(
                "이전 결과 기록 파일 {}을 쓸 수 없습니다({other})",
                path.display()
            ),
        }
    }

    fn earlier(target: &AdminTarget, read: Result<Vec<Setting>, NoteError>) -> Earlier {
        match read {
            Ok(list) => Earlier::Unclear(list.into_iter().map(tracked).collect()),
            Err(e) => Earlier::Unreadable(why(target, &e)),
        }
    }

    pub fn read(target: &AdminTarget, run: InstanceId) -> Earlier {
        earlier(target, unclear::read(target, run))
    }

    /// The note, locked against other runs' changes until dropped.
    pub struct Held<'a> {
        target: &'a AdminTarget,
        lock: unclear::NoteLock,
    }

    pub fn lock(target: &AdminTarget, wait: Duration) -> Result<Held<'_>, Locking> {
        match unclear::lock(target, wait) {
            Ok(lock) => Ok(Held { target, lock }),
            Err(NoteError::Busy) => Err(Locking::Busy),
            Err(e) => Err(Locking::Failed(why(target, &e))),
        }
    }

    impl Held<'_> {
        pub fn read(&self, run: InstanceId) -> Earlier {
            earlier(self.target, self.lock.read(run))
        }

        pub fn mark(&self, run: InstanceId, t: Tracked) -> Result<bool, String> {
            self.lock
                .mark(run, setting(t))
                .map_err(|e| why(self.target, &e))
        }

        pub fn clear(&self, run: InstanceId, t: Tracked) -> Result<(), String> {
            self.lock
                .clear(run, setting(t))
                .map_err(|e| why(self.target, &e))
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;

    pub fn read(_: &AdminTarget, _: InstanceId) -> Earlier {
        Earlier::Unclear(Vec::new())
    }

    /// Nothing is kept between runs here.
    pub struct Held<'a>(std::marker::PhantomData<&'a ()>);

    pub fn lock(_: &AdminTarget, _: Duration) -> Result<Held<'_>, Locking> {
        Ok(Held(std::marker::PhantomData))
    }

    impl Held<'_> {
        pub fn read(&self, _: InstanceId) -> Earlier {
            Earlier::Unclear(Vec::new())
        }

        pub fn mark(&self, _: InstanceId, _: Tracked) -> Result<bool, String> {
            Ok(false)
        }

        pub fn clear(&self, _: InstanceId, _: Tracked) -> Result<(), String> {
            Ok(())
        }
    }
}

/// Why [`lock`] did not take the note's lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locking {
    /// Another run of this CLI holds it, still after the time given.
    Busy,
    /// The note's folder or lock file can't be used (the text says why and where).
    Failed(String),
}

pub use imp::{Held, lock, read};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_held_back() {
        let device = DeviceId::parse("0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b").unwrap();
        let none = Earlier::Unclear(Vec::new());
        assert!(!none.blocks(true) && !none.blocks(false));
        assert!(!none.has(Tracked::Network));
        let network = Earlier::Unclear(vec![Tracked::Network]);
        assert!(network.blocks(true) && !network.blocks(false));
        let permission = Earlier::Unclear(vec![Tracked::Permission(device)]);
        assert!(!permission.blocks(true) && permission.blocks(false));
        assert!(permission.has(Tracked::Permission(device)));
        let unreadable = Earlier::Unreadable(String::new());
        assert!(unreadable.blocks(true) && unreadable.blocks(false));
        assert!(unreadable.has(Tracked::Network));
    }
}
