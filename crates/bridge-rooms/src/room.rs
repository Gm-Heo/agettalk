//! Room model (design §3.1). A room names a PC-registered connection profile
//! ([`crate::profile`]); the target types below are only ever built on the PC. There is no
//! field for a password, passphrase or key material. SSH keys are referenced by `keyId`.

use std::net::IpAddr;

use bridge_protocol::text::is_valid_name;
use bridge_protocol::validate::check_id;

use crate::acl::RoomAcl;
use crate::error::RoomError;
use crate::profile::{ConnectionProfile, DbDialect, ProfileRegistry};

pub const MAX_HOST_BYTES: usize = 253;
pub const MAX_USER_BYTES: usize = 64;
pub const MAX_DATABASE_BYTES: usize = 64;
pub const MAX_NAME_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomKind {
    /// Reserved. Creating one is `proto.not_implemented` until the AI-room gate.
    Ai,
    Ssh,
    Db,
}

impl RoomKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RoomKind::Ai => "ai",
            RoomKind::Ssh => "ssh",
            RoomKind::Db => "db",
        }
    }

    pub fn parse(s: &str) -> Result<Self, RoomError> {
        match s {
            "ai" => Ok(RoomKind::Ai),
            "ssh" => Ok(RoomKind::Ssh),
            "db" => Ok(RoomKind::Db),
            _ => Err(RoomError::Invalid),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvLabel {
    Production,
    Development,
}

impl EnvLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            EnvLabel::Production => "prod",
            EnvLabel::Development => "dev",
        }
    }

    pub fn parse(s: &str) -> Result<Self, RoomError> {
        match s {
            "prod" => Ok(EnvLabel::Production),
            "dev" => Ok(EnvLabel::Development),
            _ => Err(RoomError::Invalid),
        }
    }
}

/// How the remote side is authenticated. The secret itself is requested per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Password,
    KeyboardInteractive,
    /// Encrypted OpenSSH key on the Bridge, referenced by `keyId`; passphrase per connection.
    Key,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::KeyboardInteractive => "keyboard-interactive",
            AuthMethod::Key => "key",
        }
    }

    pub fn parse(s: &str) -> Result<Self, RoomError> {
        match s {
            "password" => Ok(AuthMethod::Password),
            "keyboard-interactive" => Ok(AuthMethod::KeyboardInteractive),
            "key" => Ok(AuthMethod::Key),
            _ => Err(RoomError::Invalid),
        }
    }
}

/// `user@host:port`. Validated on construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    user: String,
    host: String,
    port: u16,
}

impl Endpoint {
    pub fn new(user: &str, host: &str, port: u16) -> Result<Self, RoomError> {
        check_user(user)?;
        check_host(host)?;
        if port == 0 {
            return Err(RoomError::Invalid);
        }
        Ok(Self {
            user: user.to_owned(),
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Canonical `user@host:port`, IPv6 in brackets. Bound into approval challenges.
    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("{}@[{}]:{}", self.user, self.host, self.port)
        } else {
            format!("{}@{}:{}", self.user, self.host, self.port)
        }
    }
}

/// SSH hop for a tunnelled DB room. Its own auth method and key reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub endpoint: Endpoint,
    pub auth_method: AuthMethod,
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomTarget {
    Ssh(Endpoint),
    Db {
        endpoint: Endpoint,
        database: String,
        tunnel: Option<Tunnel>,
    },
}

impl RoomTarget {
    /// `user@host:port` or `user@host:port/db` (design §3.7).
    pub fn display(&self) -> String {
        match self {
            RoomTarget::Ssh(e) => e.display(),
            RoomTarget::Db {
                endpoint, database, ..
            } => format!("{}/{}", endpoint.display(), database),
        }
    }
}

/// Effective policy of a room: `strict` comes from the room, `read_only` from its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoomPolicy {
    /// Every `@c` needs approval, even allow-listed read-only commands.
    pub strict: bool,
    /// DB only: the profile is a read-only account. Only then can `@c` SQL be auto-allowed.
    pub read_only: bool,
    /// DB only: the profile's SQL dialect, which selects the `@c` SQL allowlist. `None` (the
    /// default, and every non-DB room) makes every `@c` SQL need approval.
    pub dialect: Option<DbDialect>,
    /// SSH only: this session's login shell passed `bridge-remote`'s POSIX probe
    /// (`init_shell`). The shell allowlist assumes a POSIX host, so `false` (the default, and
    /// what [`Room::policy`] returns) makes every `@c` shell command need approval. The daemon
    /// sets it per session with [`RoomPolicy::with_posix_verified`].
    pub posix_verified: bool,
}

impl RoomPolicy {
    pub fn with_posix_verified(self, posix_verified: bool) -> Self {
        Self {
            posix_verified,
            ..self
        }
    }
}

/// What a phone may choose when it creates a room: a registered profile, a name, and the
/// tightening-only `strict` flag. There is no target, user, port or tunnel field; those exist
/// only in the PC-registered [`ConnectionProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSpec {
    pub profile_id: String,
    pub name: String,
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    id: String,
    creator_device_id: String,
    profile_id: String,
    /// Copied from the profile at creation; a profile update cannot change its kind.
    kind: RoomKind,
    name: String,
    strict: bool,
    /// Incremented for every new remote session; challenges bind to it.
    generation: u64,
}

impl Room {
    /// Validate a spec against the registry and create the room with an ACL that only the
    /// creating device can use. The profile must exist and be enabled.
    pub fn create(
        id: &str,
        creator_device_id: &str,
        spec: RoomSpec,
        profiles: &ProfileRegistry,
    ) -> Result<(Room, RoomAcl), RoomError> {
        check_id(id).map_err(|_| RoomError::Invalid)?;
        check_id(creator_device_id).map_err(|_| RoomError::Invalid)?;
        check_room_name(&spec.name)?;
        check_id(&spec.profile_id).map_err(|_| RoomError::Invalid)?;
        let kind = profiles.active(&spec.profile_id)?.kind();
        let acl = RoomAcl::for_creator(id, creator_device_id)?;
        Ok((
            Room {
                id: id.to_owned(),
                creator_device_id: creator_device_id.to_owned(),
                profile_id: spec.profile_id,
                kind,
                name: spec.name,
                strict: spec.strict,
                generation: 0,
            },
            acl,
        ))
    }

    /// Daemon start only: rebuild a stored room. Its profile may since have been disabled
    /// ([`Room::profile`] refuses then). The generation starts again at 0: no session survives a
    /// restart.
    pub fn restore(
        id: &str,
        creator_device_id: &str,
        profile_id: &str,
        kind: RoomKind,
        name: &str,
        strict: bool,
    ) -> Result<Room, RoomError> {
        check_id(id).map_err(|_| RoomError::Invalid)?;
        check_id(creator_device_id).map_err(|_| RoomError::Invalid)?;
        check_id(profile_id).map_err(|_| RoomError::Invalid)?;
        check_room_name(name)?;
        if kind == RoomKind::Ai {
            return Err(RoomError::NotImplemented);
        }
        Ok(Room {
            id: id.to_owned(),
            creator_device_id: creator_device_id.to_owned(),
            profile_id: profile_id.to_owned(),
            kind,
            name: name.to_owned(),
            strict,
            generation: 0,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn creator_device_id(&self) -> &str {
        &self.creator_device_id
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn kind(&self) -> RoomKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn strict(&self) -> bool {
        self.strict
    }

    /// The room's profile as registered now. Disabled or removed: `profile.not_found`, and the
    /// room cannot connect or run anything.
    pub fn profile<'a>(
        &self,
        profiles: &'a ProfileRegistry,
    ) -> Result<&'a ConnectionProfile, RoomError> {
        let p = profiles.active(&self.profile_id)?;
        if p.kind() != self.kind {
            return Err(RoomError::ProfileNotFound);
        }
        Ok(p)
    }

    /// Effective policy with the profile's current `read_only` and dialect.
    pub fn policy(&self, profiles: &ProfileRegistry) -> Result<RoomPolicy, RoomError> {
        let p = self.profile(profiles)?;
        Ok(RoomPolicy {
            strict: self.strict,
            read_only: p.read_only(),
            dialect: p.db_dialect(),
            // Known only to the live session (S5 sets it from the POSIX probe).
            posix_verified: false,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Start a new session generation. Any challenge bound to the old one becomes stale.
    pub fn next_generation(&mut self) -> Result<u64, RoomError> {
        self.generation = self.generation.checked_add(1).ok_or(RoomError::Internal)?;
        Ok(self.generation)
    }
}

pub(crate) fn check_room_name(name: &str) -> Result<(), RoomError> {
    if name.len() > MAX_NAME_BYTES || !is_valid_name(name) {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

/// `keyId` is required for key auth and forbidden otherwise.
pub(crate) fn check_key_ref(method: AuthMethod, key_id: Option<&str>) -> Result<(), RoomError> {
    match (method, key_id) {
        (AuthMethod::Key, Some(k)) => check_id(k).map_err(|_| RoomError::Invalid),
        (AuthMethod::Key, None) => Err(RoomError::Invalid),
        (AuthMethod::Password | AuthMethod::KeyboardInteractive, None) => Ok(()),
        (AuthMethod::Password | AuthMethod::KeyboardInteractive, Some(_)) => {
            Err(RoomError::Invalid)
        }
    }
}

/// Remote account name. Never starts with `-` (option injection into ssh tooling).
fn check_user(u: &str) -> Result<(), RoomError> {
    let ok = !u.is_empty()
        && u.len() <= MAX_USER_BYTES
        && !u.starts_with('-')
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

/// IP literal (no zone, not unspecified) or an LDH host name whose last label starts with a
/// letter (same rule as the pairing QR host).
pub(crate) fn check_host(h: &str) -> Result<(), RoomError> {
    if h.is_empty() || h.len() > MAX_HOST_BYTES {
        return Err(RoomError::Invalid);
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return if ip.is_unspecified() {
            Err(RoomError::Invalid)
        } else {
            Ok(())
        };
    }
    let labels: Vec<&str> = h.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let last_alpha = labels
        .last()
        .and_then(|l| l.bytes().next())
        .is_some_and(|b| b.is_ascii_alphabetic());
    if labels.iter().all(label_ok) && last_alpha {
        Ok(())
    } else {
        Err(RoomError::Invalid)
    }
}

/// MySQL schema name, restricted to a safe subset so it never needs quoting.
pub(crate) fn check_database(d: &str) -> Result<(), RoomError> {
    let ok = !d.is_empty()
        && d.len() <= MAX_DATABASE_BYTES
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::acl::RoomPermission;
    use crate::profile::tests::{db_profile, registry_with, ssh_profile};

    pub(crate) fn room_spec(profile_id: &str) -> RoomSpec {
        RoomSpec {
            profile_id: profile_id.into(),
            name: "app-server".into(),
            strict: false,
        }
    }

    #[test]
    fn create_ssh_room_only_creator_can_use_it() {
        let (reg, ids) = registry_with(vec![ssh_profile()]);
        let (room, acl) = Room::create("room-1", "dev-a", room_spec(&ids[0]), &reg).unwrap();
        assert_eq!(room.kind(), RoomKind::Ssh);
        assert_eq!(
            room.profile(&reg).unwrap().target().display(),
            "support@host.example:22"
        );
        for p in RoomPermission::ALL {
            assert!(acl.allows("dev-a", p));
            assert!(!acl.allows("dev-b", p));
        }
    }

    #[test]
    fn room_needs_enabled_registered_profile() {
        let (mut reg, ids) = registry_with(vec![ssh_profile(), db_profile()]);
        assert_eq!(
            Room::create("r", "d", room_spec("prof-unknown"), &reg).unwrap_err(),
            RoomError::ProfileNotFound
        );
        let (room, _) = Room::create("r", "d", room_spec(&ids[1]), &reg).unwrap();
        assert_eq!(room.kind(), RoomKind::Db);
        let policy = room.policy(&reg).unwrap();
        assert!(policy.read_only);
        assert_eq!(policy.dialect, Some(DbDialect::MySql));
        reg.disable(&ids[1]).unwrap();
        assert_eq!(
            Room::create("r2", "d", room_spec(&ids[1]), &reg).unwrap_err(),
            RoomError::ProfileNotFound
        );
        assert_eq!(room.policy(&reg), Err(RoomError::ProfileNotFound));
        let mut s = room_spec(&ids[0]);
        s.name = "bad\u{202e}name".into();
        assert!(Room::create("r", "d", s, &reg).is_err());
    }

    #[test]
    fn rejects_bad_endpoint_fields() {
        for (u, h, p) in [
            ("-oProxyCommand=x", "h.example", 22),
            ("a b", "h.example", 22),
            ("u", "0.0.0.0", 22),
            ("u", "h_x.example", 22),
            ("u", "host.123", 22),
            ("u", "h.example", 0),
            ("u", "-h.example", 22),
        ] {
            assert!(Endpoint::new(u, h, p).is_err(), "{u} {h} {p}");
        }
        assert_eq!(
            Endpoint::new("ro", "::1", 3306).unwrap().display(),
            "ro@[::1]:3306"
        );
    }

    #[test]
    fn generation_increases() {
        let (reg, ids) = registry_with(vec![ssh_profile()]);
        let (mut room, _) = Room::create("r", "d", room_spec(&ids[0]), &reg).unwrap();
        assert_eq!(room.next_generation().unwrap(), 1);
        assert_eq!(room.next_generation().unwrap(), 2);
    }
}
