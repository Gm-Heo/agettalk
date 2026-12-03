//! Connection targets come only from PC-registered profiles (owner decision 2026-12-02).
//!
//! [`SshTarget`] has no public constructor that takes a host: the only way to build one is
//! [`SshTarget::from_registry`], which reads an enabled [`ConnectionProfile`]. A phone names a
//! `profileId`; it never supplies a host, port, user or tunnel.
//!
//! Every address a host name resolves to is re-checked with
//! [`bridge_rooms::profile::is_forbidden_ip`] before any TCP connection, and the adapter
//! connects only to addresses from that checked list (no second lookup, so no DNS rebinding
//! between check and connect).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;

use bridge_rooms::profile::{ConnectionProfile, ProfileRegistry, is_forbidden_ip};
use bridge_rooms::room::{AuthMethod, Endpoint, RoomTarget};

use crate::error::RemoteError;

/// Maximum resolved addresses tried per connection.
pub const MAX_RESOLVED_ADDRS: usize = 16;

/// What the SSH connection is for. Fixed by the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// SSH room: managed exec and SFTP; `registered_logs` may be tailed.
    Shell { registered_logs: Vec<String> },
    /// DB room with an SSH hop: only a `direct-tcpip` channel to this one destination.
    DbTunnel { dest_host: String, dest_port: u16 },
}

/// An SSH endpoint taken from an enabled profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    profile_id: String,
    profile_digest: [u8; 32],
    endpoint: Endpoint,
    auth_method: AuthMethod,
    key_id: Option<String>,
    purpose: Purpose,
}

impl SshTarget {
    /// Build the SSH target of an enabled profile: the SSH endpoint of an SSH profile, or the
    /// tunnel hop of a DB profile. A DB profile without a tunnel has no SSH target.
    pub fn from_registry(reg: &ProfileRegistry, profile_id: &str) -> Result<Self, RemoteError> {
        let p = reg.active(profile_id)?;
        Self::from_profile(p)
    }

    fn from_profile(p: &ConnectionProfile) -> Result<Self, RemoteError> {
        let (endpoint, auth_method, key_id, purpose) = match p.target() {
            RoomTarget::Ssh(e) => (
                e.clone(),
                p.auth_method(),
                p.key_id().map(str::to_owned),
                Purpose::Shell {
                    registered_logs: p.registered_logs().to_vec(),
                },
            ),
            RoomTarget::Db {
                endpoint,
                tunnel: Some(t),
                ..
            } => (
                t.endpoint.clone(),
                t.auth_method,
                t.key_id.clone(),
                Purpose::DbTunnel {
                    dest_host: endpoint.host().to_owned(),
                    dest_port: endpoint.port(),
                },
            ),
            RoomTarget::Db { tunnel: None, .. } => return Err(RemoteError::ProfileMismatch),
        };
        Ok(Self {
            profile_id: p.id().to_owned(),
            profile_digest: p.digest(),
            endpoint,
            auth_method,
            key_id,
            purpose,
        })
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    /// Digest of the profile at the time the target was built; S5 compares it with the
    /// registry before each step.
    pub fn profile_digest(&self) -> [u8; 32] {
        self.profile_digest
    }
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn auth_method(&self) -> AuthMethod {
        self.auth_method
    }
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }
    pub fn purpose(&self) -> &Purpose {
        &self.purpose
    }
}

pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Name resolution. The default is the system resolver; tests inject a fixed answer.
pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .take(MAX_RESOLVED_ADDRS)
                .collect())
        })
    }
}

/// Fail closed if any resolved address is forbidden or nothing was resolved. One bad address
/// refuses the whole name: a name that mixes a LAN address with a metadata address is not
/// something the owner registered on purpose.
pub fn check_resolved(addrs: &[SocketAddr]) -> Result<(), RemoteError> {
    if addrs.is_empty() {
        return Err(RemoteError::Resolve);
    }
    if addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        return Err(RemoteError::ForbiddenTarget);
    }
    Ok(())
}

/// Tunnel destination literal check. A host name is resolved by the SSH server, out of our
/// reach; registration already refused metadata names.
pub(crate) fn check_tunnel_dest(host: &str) -> Result<(), RemoteError> {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) if is_forbidden_ip(ip) => Err(RemoteError::ForbiddenTarget),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_resolved_addresses_refused() {
        let ok: SocketAddr = "127.0.0.1:22".parse().unwrap();
        let lan: SocketAddr = "10.0.0.5:22".parse().unwrap();
        assert_eq!(check_resolved(&[ok, lan]), Ok(()));
        for bad in [
            "169.254.169.254:22",
            "[fe80::1]:22",
            "[::ffff:169.254.169.254]:22",
            "100.100.100.200:22",
            "0.0.0.0:22",
            // NAT64 (64:ff9b::/96) and IPv4-compatible forms of forbidden IPv4 addresses.
            "[64:ff9b::a9fe:a9fe]:22",
            "[64:ff9b::100.100.100.200]:22",
            "[::169.254.169.254]:22",
        ] {
            let bad: SocketAddr = bad.parse().unwrap();
            assert_eq!(
                check_resolved(&[ok, bad]),
                Err(RemoteError::ForbiddenTarget),
                "{bad}"
            );
        }
        assert_eq!(check_resolved(&[]), Err(RemoteError::Resolve));
        assert_eq!(
            check_tunnel_dest("169.254.169.254"),
            Err(RemoteError::ForbiddenTarget)
        );
        assert_eq!(check_tunnel_dest("db.lan"), Ok(()));
        assert_eq!(
            check_tunnel_dest("64:ff9b::169.254.169.254"),
            Err(RemoteError::ForbiddenTarget)
        );
        let nat64_lan: SocketAddr = "[64:ff9b::10.0.0.5]:22".parse().unwrap();
        assert_eq!(check_resolved(&[nat64_lan]), Ok(()));
    }
}
