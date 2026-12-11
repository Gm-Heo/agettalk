//! Per-room, per-device permissions (design §3.1 `acl.rs`).
//!
//! A new room is usable only by the device that created it. Grants to other devices are made
//! from the PC (admin console / GUI, S5); the daemon must never call [`RoomAcl::grant`] on
//! behalf of a phone request. These checks are in addition to the device-wide permissions in
//! `bridge-security` and to the TLS principal check.

use std::collections::BTreeMap;

use bridge_protocol::validate::check_id;

use crate::error::RoomError;

/// Upper bound on devices with grants in one room (a paired-device count is far lower).
pub const MAX_GRANTS_PER_ROOM: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomPermission {
    /// See the room and its state.
    View,
    /// Rule-based queries (file list, table list, ...).
    Query,
    /// `@c` direct commands / SQL.
    Exec,
    /// Open a remote session.
    Connect,
}

impl RoomPermission {
    pub const ALL: [RoomPermission; 4] = [
        RoomPermission::View,
        RoomPermission::Query,
        RoomPermission::Exec,
        RoomPermission::Connect,
    ];

    fn bit(self) -> u8 {
        match self {
            RoomPermission::View => 1,
            RoomPermission::Query => 2,
            RoomPermission::Exec => 4,
            RoomPermission::Connect => 8,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RoomPermission::View => "view",
            RoomPermission::Query => "query",
            RoomPermission::Exec => "exec",
            RoomPermission::Connect => "connect",
        }
    }

    pub fn parse(s: &str) -> Result<Self, RoomError> {
        match s {
            "view" => Ok(RoomPermission::View),
            "query" => Ok(RoomPermission::Query),
            "exec" => Ok(RoomPermission::Exec),
            "connect" => Ok(RoomPermission::Connect),
            _ => Err(RoomError::Invalid),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomAcl {
    room_id: String,
    grants: BTreeMap<String, u8>,
}

impl RoomAcl {
    /// Creator gets every permission; nobody else gets anything.
    pub fn for_creator(room_id: &str, creator_device_id: &str) -> Result<Self, RoomError> {
        check_id(room_id).map_err(|_| RoomError::Invalid)?;
        check_id(creator_device_id).map_err(|_| RoomError::Invalid)?;
        let all = RoomPermission::ALL.iter().fold(0u8, |a, p| a | p.bit());
        let mut grants = BTreeMap::new();
        grants.insert(creator_device_id.to_owned(), all);
        Ok(Self {
            room_id: room_id.to_owned(),
            grants,
        })
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    /// The same grants under another room id. For an AI lane checked against its group's
    /// grants (SEC-TALK-04: a lane's ACL is its group's): the caller reads the group's ACL at
    /// sign time and checks the lane's binding with this copy, so the permissions are still
    /// the group's, read now. Never stored.
    pub fn for_room(&self, room_id: &str) -> Result<Self, RoomError> {
        check_id(room_id).map_err(|_| RoomError::Invalid)?;
        Ok(Self {
            room_id: room_id.to_owned(),
            grants: self.grants.clone(),
        })
    }

    pub fn allows(&self, device_id: &str, perm: RoomPermission) -> bool {
        self.grants
            .get(device_id)
            .is_some_and(|bits| bits & perm.bit() != 0)
    }

    pub fn require(&self, device_id: &str, perm: RoomPermission) -> Result<(), RoomError> {
        if self.allows(device_id, perm) {
            Ok(())
        } else {
            Err(RoomError::PermDenied)
        }
    }

    /// PC-side only (see module docs).
    pub fn grant(&mut self, device_id: &str, perm: RoomPermission) -> Result<(), RoomError> {
        check_id(device_id).map_err(|_| RoomError::Invalid)?;
        if !self.grants.contains_key(device_id) && self.grants.len() >= MAX_GRANTS_PER_ROOM {
            return Err(RoomError::RateLimited);
        }
        *self.grants.entry(device_id.to_owned()).or_insert(0) |= perm.bit();
        Ok(())
    }

    pub fn revoke(&mut self, device_id: &str, perm: RoomPermission) {
        if let Some(bits) = self.grants.get_mut(device_id) {
            *bits &= !perm.bit();
            if *bits == 0 {
                self.grants.remove(device_id);
            }
        }
    }

    /// Device revoked or removed: drop every grant it had.
    pub fn remove_device(&mut self, device_id: &str) {
        self.grants.remove(device_id);
    }

    /// Every device with at least one permission, and its permissions in [`RoomPermission::ALL`]
    /// order. For persisting the ACL (S5); nothing here grants anything.
    pub fn grants(&self) -> impl Iterator<Item = (&str, Vec<RoomPermission>)> {
        self.grants.iter().map(|(device, bits)| {
            let perms = RoomPermission::ALL
                .into_iter()
                .filter(|p| bits & p.bit() != 0)
                .collect();
            (device.as_str(), perms)
        })
    }

    /// Daemon start only: rebuild a stored ACL. Refuses bad ids, an empty permission list, a
    /// device listed twice and more than [`MAX_GRANTS_PER_ROOM`] devices.
    pub fn restore<'a>(
        room_id: &str,
        grants: impl IntoIterator<Item = (&'a str, &'a [RoomPermission])>,
    ) -> Result<Self, RoomError> {
        check_id(room_id).map_err(|_| RoomError::Invalid)?;
        let mut acl = Self {
            room_id: room_id.to_owned(),
            grants: BTreeMap::new(),
        };
        for (device, perms) in grants {
            if perms.is_empty() || acl.grants.contains_key(device) {
                return Err(RoomError::Invalid);
            }
            for p in perms {
                acl.grant(device, *p)?;
            }
        }
        Ok(acl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_and_revoke_are_per_permission() {
        let mut acl = RoomAcl::for_creator("r", "dev-a").unwrap();
        assert!(!acl.allows("dev-b", RoomPermission::View));
        acl.grant("dev-b", RoomPermission::View).unwrap();
        assert!(acl.allows("dev-b", RoomPermission::View));
        assert!(!acl.allows("dev-b", RoomPermission::Exec));
        assert_eq!(
            acl.require("dev-b", RoomPermission::Exec),
            Err(RoomError::PermDenied)
        );
        acl.revoke("dev-b", RoomPermission::View);
        assert!(!acl.allows("dev-b", RoomPermission::View));
        acl.remove_device("dev-a");
        for p in RoomPermission::ALL {
            assert!(!acl.allows("dev-a", p));
        }
        assert!(acl.grant("bad id", RoomPermission::View).is_err());
    }

    #[test]
    fn grants_round_trip_through_restore() {
        let mut acl = RoomAcl::for_creator("r", "dev-a").unwrap();
        acl.grant("dev-b", RoomPermission::Query).unwrap();
        let saved: Vec<(String, Vec<RoomPermission>)> =
            acl.grants().map(|(d, p)| (d.to_owned(), p)).collect();
        let restored =
            RoomAcl::restore("r", saved.iter().map(|(d, p)| (d.as_str(), p.as_slice()))).unwrap();
        assert_eq!(restored, acl);
        assert!(RoomAcl::restore("r", [("dev-a", &[][..])]).is_err());
    }

    #[test]
    fn for_room_keeps_the_grants_under_another_id() {
        let mut group = RoomAcl::for_creator("group-1", "dev-a").unwrap();
        group.grant("dev-b", RoomPermission::View).unwrap();
        let lane = group.for_room("lane-1").unwrap();
        assert_eq!(lane.room_id(), "lane-1");
        assert_eq!(group.room_id(), "group-1");
        assert_eq!(
            lane.grants().collect::<Vec<_>>(),
            group.grants().collect::<Vec<_>>()
        );
        assert!(lane.allows("dev-a", RoomPermission::Exec));
        assert!(lane.allows("dev-b", RoomPermission::View));
        assert!(!lane.allows("dev-b", RoomPermission::Exec));
        assert_eq!(group.for_room("bad id"), Err(RoomError::Invalid));
    }
}
