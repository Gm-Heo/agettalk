//! Daemon configuration and the bind policy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use bridge_protocol::limits::MAX_NAME_BYTES;
use bridge_protocol::text::is_valid_name;

/// G4 (external exposure) gate. Connection-flood limits, rate limiting, quotas and a real
/// external network test have NOT been completed, so external binds stay refused even if the
/// user enabled external access. Flip only together with the G4 evidence in
/// docs/security/SECURITY_TEST_RESULTS.md.
pub const G4_GATE_PASSED: bool = false;

pub const DEFAULT_SERVICE_PORT: u16 = 18443;
pub const DEFAULT_PAIRING_PORT: u16 = 18444;

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Where keys and state are kept. There is deliberately no default: only the binary resolves
    /// [`default_data_dir`], so library users and tests can never touch the real one by accident.
    pub data_dir: Option<PathBuf>,
    /// The registry key below HKCU for the rollback records. Like `data_dir`, it deliberately has
    /// no default: only the binary names [`RECORD_ROOT`], and each test names its own key.
    pub record_root: Option<String>,
    /// Goes into the QR code. Phones reject the whole QR code if it breaks the rule for names,
    /// so [`BridgeConfig::validate`] applies the same rule.
    pub server_name: String,
    pub service_addr: SocketAddr,
    pub pairing_addr: SocketAddr,
    /// External access switch. Must only be set through the local admin path (admin IPC is not
    /// implemented, so the binary never sets it). Even when set, [`G4_GATE_PASSED`] blocks it.
    pub allow_external: bool,
    /// Host/IP mobiles use to reach the bridge (goes into the QR code). An IPv4 address, a host
    /// name, or an IPv6 address with or without brackets. No scheme, port or zone id.
    pub advertised_host: String,
    /// Periodic re-validation of long-lived WebSocket connections (≤ 30 s by policy).
    pub recheck_interval: Duration,
    /// WebSocket liveness: the server pings on every `recheck_interval` tick and closes a socket
    /// from which nothing (data, ping, pong) arrived for this long, so a half-open connection
    /// (peer vanished without FIN) releases its per-device WS slot and listener permit.
    /// Must be at least `recheck_interval`.
    pub ws_idle_timeout: Duration,
    /// How long handing one WebSocket message to the OS may take before the connection is
    /// dropped, for example because the client has stopped reading. A cut never waits for this.
    pub ws_send_timeout: Duration,
    pub handshake_timeout: Duration,
    pub max_service_connections: usize,
    pub max_pairing_connections: usize,
    /// Total time a pairing request may take, body read included, before the bridge answers
    /// 408. Stops slow-body clients from pinning the few pairing slots for the whole window.
    pub pairing_request_timeout: Duration,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            record_root: None,
            server_name: "AGETTALK Bridge".into(),
            service_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_SERVICE_PORT),
            pairing_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PAIRING_PORT),
            allow_external: false,
            advertised_host: "127.0.0.1".into(),
            recheck_interval: bridge_security::policy::CONNECTION_RECHECK_INTERVAL,
            ws_idle_timeout: bridge_security::policy::CONNECTION_RECHECK_INTERVAL * 2,
            ws_send_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            max_service_connections: 64,
            max_pairing_connections: 4,
            pairing_request_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "refusing to bind {0}: non-loopback addresses require external access to be enabled \
         explicitly on the PC (admin path)"
    )]
    ExternalNotEnabled(SocketAddr),
    #[error(
        "refusing to bind {0}: external access is blocked until the G4 security gate \
         (connection limits, rate limits, quotas, external network test) has passed"
    )]
    G4GateNotPassed(SocketAddr),
    #[error("recheck interval must be between 1 ms and 30 s")]
    BadRecheckInterval,
    #[error("websocket idle timeout must be at least the recheck interval")]
    BadWsIdleTimeout,
    #[error(
        "the server name is invalid: it must not be blank, must be at most {MAX_NAME_BYTES} bytes, \
         and must not contain emoji, control characters or invisible characters"
    )]
    BadServerName,
    #[error(
        "the advertised host is invalid: it must be a host name, an IPv4 address or an IPv6 \
         address, without a scheme, port, path or zone id"
    )]
    BadAdvertisedHost,
    #[error("no data directory is configured")]
    NoDataDir,
    #[error(
        "no registry location for the rollback record is configured, so the Bridge does not start"
    )]
    NoRecordRoot,
}

/// Where the shipped program keeps its rollback records, below HKCU. Nothing else may use it. A
/// build with `test-hooks` refuses it.
pub const RECORD_ROOT: &str = r"Software\AGETTALK\Bridge\Rollback";

/// The per-user data directory: `%LOCALAPPDATA%/AGETTALK`. `None` if the variable is missing or
/// not absolute, and on other platforms (no key protection there yet).
pub fn default_data_dir() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    base.is_absolute().then(|| base.join("AGETTALK"))
}

/// Bind policy: loopback always allowed; anything else needs `allow_external` AND the G4 gate.
pub fn check_bind(addr: SocketAddr, allow_external: bool) -> Result<(), ConfigError> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if !allow_external {
        return Err(ConfigError::ExternalNotEnabled(addr));
    }
    if !G4_GATE_PASSED {
        return Err(ConfigError::G4GateNotPassed(addr));
    }
    Ok(())
}

/// Host names that both phone URL parsers accept. Kotlin's `java.net.URI` is the stricter one:
/// no underscores, and the last label must start with a letter.
fn is_host_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && s.rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_alphabetic()))
}

impl BridgeConfig {
    /// The advertised host without brackets, as used in the server certificate.
    pub(crate) fn host(&self) -> Result<String, ConfigError> {
        let host = self.advertised_host.as_str();
        let bracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        let usable = if let Ok(ip) = bracketed.unwrap_or(host).parse::<Ipv6Addr>() {
            return if ip.is_unspecified() {
                Err(ConfigError::BadAdvertisedHost)
            } else {
                Ok(ip.to_string())
            };
        } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
            !ip.is_unspecified()
        } else {
            is_host_name(host)
        };
        usable
            .then(|| host.to_string())
            .ok_or(ConfigError::BadAdvertisedHost)
    }

    /// `host:port` for URLs. The port is always written, even if it is the default one.
    fn authority(&self, port: u16) -> Result<String, ConfigError> {
        let host = self.host()?;
        Ok(if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        })
    }

    pub(crate) fn service_endpoint(&self, port: u16) -> Result<String, ConfigError> {
        Ok(format!("wss://{}/v1/ws", self.authority(port)?))
    }

    pub(crate) fn pairing_endpoint(&self, port: u16) -> Result<String, ConfigError> {
        Ok(format!("https://{}", self.authority(port)?))
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        check_bind(self.service_addr, self.allow_external)?;
        check_bind(self.pairing_addr, self.allow_external)?;
        if self.server_name.len() > MAX_NAME_BYTES || !is_valid_name(&self.server_name) {
            return Err(ConfigError::BadServerName);
        }
        self.host()?;
        if self.recheck_interval.is_zero()
            || self.recheck_interval > bridge_security::policy::CONNECTION_RECHECK_INTERVAL
        {
            return Err(ConfigError::BadRecheckInterval);
        }
        if self.ws_idle_timeout < self.recheck_interval {
            return Err(ConfigError::BadWsIdleTimeout);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone applies the same rule and limit to `serverName` in the QR code.
    #[test]
    fn server_name_follows_the_rule_for_names() {
        let check = |name: &str| {
            let c = BridgeConfig {
                server_name: name.into(),
                ..BridgeConfig::default()
            };
            c.validate()
        };
        // Korean letters take three bytes each: the limit is in bytes.
        for ok in ["Home Mac", "거실 PC", &"a".repeat(256), &"가".repeat(85)] {
            assert_eq!(check(ok), Ok(()), "{ok:?}");
        }
        for bad in [
            "",
            "  ",
            "PC \u{1F600}",
            "PC\u{202E}",
            "PC\u{200B}",
            "PC\n",
            &"a".repeat(257),
            &"가".repeat(86),
        ] {
            assert_eq!(check(bad), Err(ConfigError::BadServerName), "{bad:?}");
        }
    }

    fn with_host(host: &str) -> BridgeConfig {
        BridgeConfig {
            advertised_host: host.into(),
            ..BridgeConfig::default()
        }
    }

    /// IPv6 is bracketed exactly once, and the port is always there. The certificate gets the
    /// address without brackets.
    #[test]
    fn urls_bracket_ipv6_and_always_have_a_port() {
        let long = format!("{}.example", "a".repeat(63));
        for (input, host, in_url) in [
            ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("home-pc", "home-pc", "home-pc"),
            ("Home.Example", "Home.Example", "Home.Example"),
            ("3pc.local", "3pc.local", "3pc.local"),
            (&long, &long, &long),
            ("::1", "::1", "[::1]"),
            ("[::1]", "::1", "[::1]"),
            ("2001:DB8:0::5", "2001:db8::5", "[2001:db8::5]"),
            ("[fd00::1]", "fd00::1", "[fd00::1]"),
        ] {
            let c = with_host(input);
            assert_eq!(c.validate(), Ok(()), "{input:?}");
            assert_eq!(c.host().unwrap(), host);
            for port in [443, 18443] {
                assert_eq!(
                    c.service_endpoint(port).unwrap(),
                    format!("wss://{in_url}:{port}/v1/ws")
                );
                assert_eq!(
                    c.pairing_endpoint(port).unwrap(),
                    format!("https://{in_url}:{port}")
                );
            }
        }
    }

    #[test]
    fn invalid_advertised_host_is_refused() {
        for host in [
            "",
            " ",
            " home",
            "home\n",
            "0.0.0.0",
            "::",
            "[::]",
            "[::1",
            "::1]",
            "[[::1]]",
            "[]",
            "[127.0.0.1]",
            "[home]",
            "fe80::1%eth0",
            "[fe80::1%25eth0]",
            "[::1]:443",
            "home:443",
            "127.0.0.1:443",
            "https://home",
            "home/path",
            "home?x",
            "home#x",
            "user@home",
            "256.1.1.1",
            "1.2.3",
            "3pc",
            "home.1x",
            "my_pc",
            "-home",
            "home-",
            "a..b",
            ".home",
            "home.",
            "집",
            &"a".repeat(64),
            &"a.".repeat(127),
        ] {
            assert_eq!(
                with_host(host).validate(),
                Err(ConfigError::BadAdvertisedHost),
                "{host:?}"
            );
        }
    }

    /// SEC-NET-01: non-loopback binds refused by default and while G4 is not passed.
    #[test]
    fn sec_net_01_non_loopback_bind_refused() {
        for a in [
            "0.0.0.0:18443",
            "[::]:18443",
            "192.168.0.10:18443",
            "203.0.113.5:1",
        ] {
            let addr: SocketAddr = a.parse().unwrap();
            assert_eq!(
                check_bind(addr, false),
                Err(ConfigError::ExternalNotEnabled(addr))
            );
            assert_eq!(
                check_bind(addr, true),
                Err(ConfigError::G4GateNotPassed(addr))
            );
        }
        for a in ["127.0.0.1:18443", "[::1]:18443", "127.0.0.2:0"] {
            assert!(check_bind(a.parse().unwrap(), false).is_ok());
        }
        assert!(BridgeConfig::default().validate().is_ok());
        let c = BridgeConfig {
            recheck_interval: Duration::from_secs(31),
            ..BridgeConfig::default()
        };
        assert_eq!(c.validate(), Err(ConfigError::BadRecheckInterval));
        let c = BridgeConfig {
            recheck_interval: Duration::from_secs(10),
            ws_idle_timeout: Duration::from_secs(5),
            ..BridgeConfig::default()
        };
        assert_eq!(c.validate(), Err(ConfigError::BadWsIdleTimeout));
    }
}
