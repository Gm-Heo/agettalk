//! What this CLI remembers between runs about network saves and `room.create` changes whose
//! result it could not confirm (S8), so that it refuses a loosening of the same setting as the
//! GUI does (`apps/desktop` `Model::config_blocks`). Linux and macOS keep it in a private file
//! next to the admin socket (`bridge_admin::unclear`). Windows keeps nothing between runs: there
//! every run starts without unclear results, as a newly opened GUI does.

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

    pub fn read(target: &AdminTarget, run: InstanceId) -> Earlier {
        match unclear::read(target, run) {
            Ok(list) => Earlier::Unclear(list.into_iter().map(tracked).collect()),
            Err(e) => Earlier::Unreadable(why(target, &e)),
        }
    }

    pub fn mark(target: &AdminTarget, run: InstanceId, t: Tracked) -> Result<(), String> {
        unclear::mark(target, run, setting(t)).map_err(|e| why(target, &e))
    }

    pub fn clear(target: &AdminTarget, run: InstanceId, t: Tracked) -> Result<(), String> {
        unclear::clear(target, run, setting(t)).map_err(|e| why(target, &e))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;

    pub fn read(_: &AdminTarget, _: InstanceId) -> Earlier {
        Earlier::Unclear(Vec::new())
    }

    pub fn mark(_: &AdminTarget, _: InstanceId, _: Tracked) -> Result<(), String> {
        Ok(())
    }

    pub fn clear(_: &AdminTarget, _: InstanceId, _: Tracked) -> Result<(), String> {
        Ok(())
    }
}

pub use imp::{clear, mark, read};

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
