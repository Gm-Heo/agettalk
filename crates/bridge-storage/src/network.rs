//! The network settings record (schema 4): server name, same-network (LAN) access, the chosen
//! LAN address and the two ports. Sealed and covered by the root like every other state record,
//! so an old copy can't be put back without the start noticing.
//!
//! This module only checks the form of the record. What the values allow (which addresses may be
//! bound, which names a phone accepts) is decided by the daemon, which falls back to loopback for
//! anything it does not accept. A record that can't be read at all refuses the start, like any
//! other damaged record: it is never read as "off".

use serde::{Deserialize, Serialize};

/// The defaults of a new store and of every store before schema 4.
pub const DEFAULT_SERVICE_PORT: u16 = 18443;
pub const DEFAULT_PAIRING_PORT: u16 = 18444;

/// Longest stored server name, in bytes (the daemon applies the stricter rule for names).
const MAX_NAME: usize = 256;
/// Longest stored address text (an IPv6 address without zone fits easily).
const MAX_ADDRESS: usize = 45;

/// What the PC owner chose. Only the local admin path changes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NetworkSettings {
    /// `None`: the built-in name.
    #[serde(deserialize_with = "present")]
    pub server_name: Option<String>,
    /// Phones on the same home network may connect. Off by default.
    pub lan_access: bool,
    /// The PC's private address that is bound and goes into the QR code, as text. Kept when
    /// `lan_access` is off, so that switching it on again needs no new choice.
    #[serde(deserialize_with = "present")]
    pub lan_address: Option<String>,
    pub service_port: u16,
    pub pairing_port: u16,
}

/// A nullable field that must be present.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            server_name: None,
            lan_access: false,
            lan_address: None,
            service_port: DEFAULT_SERVICE_PORT,
            pairing_port: DEFAULT_PAIRING_PORT,
        }
    }
}

impl NetworkSettings {
    /// The form only: lengths, ports, and that LAN access always names an address.
    pub fn well_formed(&self) -> bool {
        let name_ok = self
            .server_name
            .as_deref()
            .is_none_or(|n| !n.is_empty() && n.len() <= MAX_NAME);
        let address_ok = self.lan_address.as_deref().is_none_or(|a| {
            !a.is_empty() && a.len() <= MAX_ADDRESS && a.parse::<std::net::IpAddr>().is_ok()
        });
        name_ok
            && address_ok
            && (!self.lan_access || self.lan_address.is_some())
            && self.service_port != 0
            && self.pairing_port != 0
            && self.service_port != self.pairing_port
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoding_is_strict() {
        let good = r#"{"serverName":null,"lanAccess":false,"lanAddress":null,"servicePort":18443,"pairingPort":18444}"#;
        let s: NetworkSettings = serde_json::from_str(good).unwrap();
        assert_eq!(s, NetworkSettings::default());
        assert!(s.well_formed());
        for bad in [
            // A missing nullable field is not read as `null`.
            r#"{"lanAccess":false,"lanAddress":null,"servicePort":18443,"pairingPort":18444}"#,
            r#"{"serverName":null,"lanAccess":false,"servicePort":18443,"pairingPort":18444}"#,
            r#"{"serverName":null,"lanAccess":false,"lanAddress":null,"servicePort":18443}"#,
            r#"{"serverName":null,"lanAccess":"yes","lanAddress":null,"servicePort":18443,"pairingPort":18444}"#,
            r#"{"serverName":null,"lanAccess":false,"lanAddress":null,"servicePort":18443,"pairingPort":18444,"x":1}"#,
            r#"{"serverName":null,"lanAccess":false,"lanAddress":null,"servicePort":70000,"pairingPort":18444}"#,
        ] {
            assert!(
                serde_json::from_str::<NetworkSettings>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn form_checks() {
        let ok = |f: &dyn Fn(&mut NetworkSettings)| {
            let mut s = NetworkSettings::default();
            f(&mut s);
            s.well_formed()
        };
        assert!(ok(&|s| {
            s.lan_access = true;
            s.lan_address = Some("192.168.0.10".into());
        }));
        assert!(ok(&|s| s.lan_address = Some("fd00::1".into())));
        assert!(!ok(&|s| s.lan_access = true));
        assert!(!ok(&|s| s.lan_address = Some("home".into())));
        assert!(!ok(&|s| s.lan_address = Some(String::new())));
        assert!(!ok(&|s| s.server_name = Some(String::new())));
        assert!(!ok(&|s| s.server_name = Some("a".repeat(257))));
        assert!(!ok(&|s| s.service_port = 0));
        assert!(!ok(&|s| s.pairing_port = s.service_port));
    }
}
