//! The network settings record (schema 4): server name, same-network (LAN) access, the chosen
//! LAN address, the two ports, and (owner decision 2026-12-08) internet access with the host name
//! or address that phones use from outside. Sealed and covered by the root like every other state record,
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
/// Longest stored external host text (a DNS name).
const MAX_HOST: usize = 253;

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
    /// Internet access (owner decision 2026-12-08): the Bridge listens on every address of this
    /// PC and accepts public source addresses. Off by default. Port forwarding on the router is
    /// the owner's own action; the program never does it.
    ///
    /// Written only when on, so a record with it off is the same bytes as before the field
    /// existed; a build without the field refuses a record with it on (fail closed).
    #[serde(default, skip_serializing_if = "is_false")]
    pub external_access: bool,
    /// The host name or public address that phones use from the internet (it goes into the QR
    /// code while internet access is on). Kept when internet access is off. Written only when
    /// set, like `external_access`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_host: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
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
            external_access: false,
            external_host: None,
        }
    }
}

impl NetworkSettings {
    /// The form only: lengths, ports, that LAN access always names an address, and that internet
    /// access always names the external host.
    pub fn well_formed(&self) -> bool {
        let name_ok = self
            .server_name
            .as_deref()
            .is_none_or(|n| !n.is_empty() && n.len() <= MAX_NAME);
        let address_ok = self.lan_address.as_deref().is_none_or(|a| {
            !a.is_empty() && a.len() <= MAX_ADDRESS && a.parse::<std::net::IpAddr>().is_ok()
        });
        let host_ok = self.external_host.as_deref().is_none_or(|h| {
            !h.is_empty() && h.len() <= MAX_HOST && h.bytes().all(|b| b.is_ascii_graphic())
        });
        name_ok
            && address_ok
            && host_ok
            && (!self.lan_access || self.lan_address.is_some())
            && (!self.external_access || self.external_host.is_some())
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
        // Internet access off: written exactly as before the field existed.
        assert_eq!(serde_json::to_string(&s).unwrap(), good);
        let on = NetworkSettings {
            external_access: true,
            external_host: Some("home.example.net".into()),
            ..NetworkSettings::default()
        };
        let text = serde_json::to_string(&on).unwrap();
        assert!(text.ends_with(r#""externalAccess":true,"externalHost":"home.example.net"}"#));
        assert_eq!(serde_json::from_str::<NetworkSettings>(&text).unwrap(), on);
        assert!(serde_json::from_str::<NetworkSettings>(&text.replace("true", "1")).is_err());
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
        assert!(ok(&|s| {
            s.external_access = true;
            s.external_host = Some("home.example.net".into());
        }));
        assert!(ok(&|s| s.external_host = Some("203.0.113.5".into())));
        assert!(!ok(&|s| s.external_access = true));
        assert!(!ok(&|s| s.external_host = Some(String::new())));
        assert!(!ok(&|s| s.external_host = Some("a b".into())));
        assert!(!ok(&|s| s.external_host = Some("a".repeat(254))));
    }
}
