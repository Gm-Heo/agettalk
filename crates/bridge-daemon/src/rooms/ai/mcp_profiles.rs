//! The MCP flags of the execution profiles ([`McpProfileFlags`] over the daemon's registry;
//! design `ai-talk-orchestration.md` §7, SEC-MCP-08).
//!
//! The flag is the profile's agent content `mcp` (`bridge_rooms::exec_profile::McpAccess`),
//! **inside the digest**: switching it on or allowing rw is reviewed with the word `재승인`
//! (`execProfileModelSet`), gives the profile a new digest and ends its sessions (their tokens
//! are revoked by `AiRooms::on_profile_changed`).
//!
//! In effect only for a profile that may start now ([`ExecRegistry::startable`]: `approved`). A
//! profile that needs the PC again, is disabled, unknown, or whose registry is gone is `false`
//! for both flags (fail closed), whatever it stores.
//!
//! Read at each lane start (`McpCred::issue`) and by the orchestrator's environment, with one
//! short read under the rooms mutex. Callers hold no rooms lock (as for
//! `ai::ProfileSource::startable`), and nothing here calls back into them.

use std::sync::{Arc, Weak};

use bridge_rooms::exec_profile::McpAccess;

use super::mcp_cred::McpProfileFlags;
use crate::rooms::Rooms;
use crate::rooms::exec::ExecRegistry;

/// The MCP permission in effect for `profile_id`: that of an approved profile, `None` otherwise
/// (also for a stored form that is not on, which never loads anyway).
pub fn mcp_in_effect(registry: &ExecRegistry, profile_id: &str) -> Option<McpAccess> {
    registry.startable(profile_id).ok()?.mcp().filter(|m| m.on)
}

/// [`McpProfileFlags`] over the daemon's execution profiles. Holds the rooms weakly: once they
/// are gone, every profile is off.
#[derive(Debug, Clone)]
pub struct ExecMcpProfiles {
    rooms: Weak<Rooms>,
}

impl ExecMcpProfiles {
    pub fn new(rooms: &Arc<Rooms>) -> Self {
        Self {
            rooms: Arc::downgrade(rooms),
        }
    }

    fn access(&self, profile_id: &str) -> Option<McpAccess> {
        let rooms = self.rooms.upgrade()?;
        let g = rooms.lock()?;
        let access = mcp_in_effect(g.exec.registry(), profile_id);
        drop(g);
        access
    }
}

impl McpProfileFlags for ExecMcpProfiles {
    fn mcp_on(&self, profile_id: &str) -> bool {
        self.access(profile_id).is_some()
    }

    fn browser_on(&self, profile_id: &str) -> bool {
        self.access(profile_id).is_some_and(|m| m.browser)
    }

    fn desktop_on(&self, profile_id: &str) -> bool {
        self.access(profile_id).is_some_and(|m| m.desktop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::ffi::OsStr;

    use bridge_pty::env::MCP_TOKEN_NAME;
    use bridge_rooms::exec_profile::{
        ApprovalPolicy, Converter, ExecAccess, ExecAgentContent, ExecClass, ExecProfileRegistry,
        ExecProfileSpec, FileId, PtySize, Readiness, ReapprovalReason, exec_profile_digest_ext,
    };
    use bridge_storage::exec_profiles::{ExecProfiles, McpAccessRecord};

    use crate::mcp::TokenRegistry;
    use crate::mcp::tools::{FeatureGate, feature};
    use crate::rooms::RoomsState;
    use crate::rooms::ai::mcp_cred::{LaneMcpScope, LaneStart, McpCred, McpSession};
    use crate::rooms::exec::{ExecBook, record_of};

    fn spec(name: &str) -> ExecProfileSpec {
        ExecProfileSpec {
            name: name.into(),
            class: ExecClass::Cli,
            requested_path: r"D:\t\tool.exe".into(),
            canonical_path: r"\\?\D:\t\tool.exe".into(),
            file_sha256: [1; 32],
            file_size: 10,
            file_id: FileId::Windows {
                volume_serial: 1,
                file_id: [2; 16],
            },
            entry_files: vec![],
            args: vec![],
            resume_args: None,
            cwd_choices: vec![r"\\?\D:\w".into()],
            env_set: vec![],
            env_pass: vec![],
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy::default(),
            readiness: Readiness::UserConfirm,
            pty_default: PtySize::default(),
        }
    }

    /// Profiles `off`, `ro`, `rw`, `stale` (rw, then marked for reapproval), `gone` (rw,
    /// disabled), each stored with the digest over its MCP permission.
    struct Fx {
        rooms: Arc<Rooms>,
        off: String,
        ro: String,
        rw: String,
        stale: String,
        gone: String,
    }

    fn fixture() -> Fx {
        let mut reg = ExecProfileRegistry::new();
        let mut ids = Vec::new();
        for n in ["off", "ro", "rw", "stale", "gone"] {
            ids.push(reg.create(spec(n), |_| false).unwrap());
        }
        reg.disable(&ids[4]).unwrap();
        let access = [
            None,
            // Stored before 2026-12-10 (`rw` has no effect any more).
            Some(McpAccess {
                on: true,
                rw: false,
                browser: false,
                desktop: false,
            }),
            Some(McpAccess::RW),
            Some(McpAccess::RW),
            Some(McpAccess::RW),
        ];
        let records: ExecProfiles = ids
            .iter()
            .zip(access)
            .map(|(id, mcp)| {
                let p = reg.get(id).unwrap();
                let mut r = record_of(p);
                let content = ExecAgentContent {
                    mcp,
                    ..ExecAgentContent::default()
                };
                r.mcp = mcp.map(|m| McpAccessRecord {
                    on: m.on,
                    rw: m.rw,
                    browser: m.browser,
                    desktop: m.desktop,
                });
                r.digest = exec_profile_digest_ext(id, p.spec(), &content).unwrap();
                (id.clone(), r)
            })
            .collect();
        let mut st = RoomsState::load(
            Default::default(),
            &[],
            "00000000-0000-4000-8000-000000000001",
        );
        st.exec = ExecBook::load(records, &|_| false);
        let rooms = Arc::new(Rooms::new(st));
        rooms.exec_mark(&ids[3], &[ReapprovalReason::FileHashMismatch]);
        Fx {
            rooms,
            off: ids[0].clone(),
            ro: ids[1].clone(),
            rw: ids[2].clone(),
            stale: ids[3].clone(),
            gone: ids[4].clone(),
        }
    }

    /// The flag is the registry's: on for an approved `mcp:on` profile (a legacy `rw: false`
    /// too: there is no read-only mode since 2026-12-10); a profile that needs the PC again, a
    /// disabled or unknown one, and every profile once the rooms are gone: off.
    #[test]
    fn the_flags_follow_the_registry_and_need_an_approved_profile() {
        let fx = fixture();
        let f = ExecMcpProfiles::new(&fx.rooms);
        let flags = |id: &str| f.mcp_on(id);
        assert!(!flags(&fx.off));
        assert!(flags(&fx.ro));
        assert!(flags(&fx.rw));
        // Stored on, but needs reapproval / disabled: nothing.
        assert!(!flags(&fx.stale));
        assert!(!flags(&fx.gone));
        assert!(!flags("exec-unknown"));
        {
            let g = fx.rooms.lock().unwrap();
            let reg = g.exec.registry();
            assert_eq!(reg.get(&fx.stale).unwrap().mcp(), Some(McpAccess::RW));
            assert_eq!(mcp_in_effect(reg, &fx.stale), None);
            assert_eq!(mcp_in_effect(reg, &fx.rw), Some(McpAccess::RW));
        }
        let Fx { rooms, rw, .. } = fx;
        drop(rooms);
        assert!(!flags(&rw));
    }

    struct AllOn;
    impl FeatureGate for AllOn {
        fn enabled(&self, f: &str) -> bool {
            [
                feature::MCP_SERVER,
                feature::MCP_READ,
                feature::MCP_POST,
                feature::DELEGATION,
            ]
            .contains(&f)
        }
    }

    fn token_of(s: &McpSession) -> String {
        let env = s.env();
        let pairs = env.pairs();
        assert_eq!(pairs[1].0, OsStr::new(MCP_TOKEN_NAME));
        pairs[1].1.to_string_lossy().into_owned()
    }

    /// With the real flags: no token for an `mcp:off` profile (nor one that needs the PC again);
    /// every `mcp:on` profile's token may delegate (a legacy `rw: false` one too).
    #[test]
    fn tokens_follow_the_stored_permission() {
        let fx = fixture();
        let cred = Arc::new(McpCred::new(
            Arc::new(TokenRegistry::new()),
            Arc::new(AllOn),
            Arc::new(ExecMcpProfiles::new(&fx.rooms)),
        ));
        cred.set_url(Some("http://127.0.0.1:47123/mcp".into()));
        let issue = |lane: &str, profile: &str| {
            cred.issue(
                LaneStart {
                    lane_room_id: lane,
                    session_id: "ses-1",
                    generation: 1,
                    profile_id: profile,
                    started_by: "dev-1",
                },
                &LaneMcpScope {
                    agent_id: profile.to_owned(),
                    project_id: "app".to_owned(),
                    cli: None,
                },
            )
        };
        assert!(issue("l-off", &fx.off).is_none());
        assert!(issue("l-stale", &fx.stale).is_none());
        assert!(issue("l-gone", &fx.gone).is_none());
        assert!(cred.registry().is_empty());
        for (lane, profile) in [("l-ro", &fx.ro), ("l-rw", &fx.rw)] {
            let s = issue(lane, profile).unwrap();
            let b = cred.registry().lookup(&token_of(&s)).unwrap();
            let tools: BTreeSet<String> = b.allowed_tools.clone();
            assert!(tools.contains("delegate_task"), "{lane}");
        }
    }
}
