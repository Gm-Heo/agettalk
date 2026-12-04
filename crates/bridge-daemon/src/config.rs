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
    /// Same-network access (owner decision 2026-12-03): binding a private address of this PC
    /// ([`crate::netpolicy::is_lan_bindable`]) is allowed. Only [`apply_saved`] sets it, from the
    /// settings that the PC owner saved through the admin channel. Public and unspecified
    /// addresses stay refused whatever this says.
    pub lan_access: bool,
    /// Read the saved network settings at start ([`apply_saved`]). Only the program sets it;
    /// library users and tests bind exactly the addresses they name.
    pub use_saved_network: bool,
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
    /// Per-source limits of the service and the pairing listener ([`crate::netpolicy`]). Only
    /// tests change them, to check the limits on loopback; [`BridgeConfig::validate`] refuses
    /// anything looser than the built-in ones.
    pub service_sources: crate::netpolicy::SourceLimits,
    pub pairing_sources: crate::netpolicy::SourceLimits,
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
            lan_access: false,
            use_saved_network: false,
            advertised_host: "127.0.0.1".into(),
            recheck_interval: bridge_security::policy::CONNECTION_RECHECK_INTERVAL,
            ws_idle_timeout: bridge_security::policy::CONNECTION_RECHECK_INTERVAL * 2,
            ws_send_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            max_service_connections: 64,
            max_pairing_connections: 4,
            pairing_request_timeout: Duration::from_secs(10),
            service_sources: crate::netpolicy::SourceLimits::SERVICE,
            pairing_sources: crate::netpolicy::SourceLimits::PAIRING,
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
    #[error("the per-source connection limits must not be looser than the built-in ones")]
    LooseSourceLimits,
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

/// Linux: the passphrase-locked key file that `init-key` makes and a start will unlock (design
/// unix-bridge.md 2.1, W16): `$XDG_STATE_HOME/agettalk/bridge-key`, or
/// `$HOME/.local/state/agettalk/bridge-key` when `XDG_STATE_HOME` is unset or empty (the XDG
/// default). A variable that is set but not an absolute path is refused, not skipped.
#[cfg(target_os = "linux")]
pub fn default_key_file() -> Result<PathBuf, &'static str> {
    key_file_from(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"))
}

/// [`default_key_file`] for given values of `XDG_STATE_HOME` and `HOME`.
#[cfg(target_os = "linux")]
pub fn key_file_from(
    state_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf, &'static str> {
    let state = match state_home.filter(|v| !v.is_empty()) {
        Some(v) => {
            let p = PathBuf::from(v);
            if !p.is_absolute() {
                return Err("XDG_STATE_HOME is set but is not an absolute path");
            }
            p
        }
        None => {
            let home = PathBuf::from(home.filter(|v| !v.is_empty()).ok_or("HOME is not set")?);
            if !home.is_absolute() {
                return Err("HOME is not an absolute path");
            }
            home.join(".local/state")
        }
    };
    Ok(state.join("agettalk/bridge-key"))
}

/// Bind policy: loopback always allowed; a private address of this PC with same-network access
/// on (`lan_access`); anything else needs `allow_external` AND the G4 gate. The unspecified
/// address (`0.0.0.0`, `[::]`) is never a private address.
pub fn check_bind(
    addr: SocketAddr,
    allow_external: bool,
    lan_access: bool,
) -> Result<(), ConfigError> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if lan_access && crate::netpolicy::is_lan_bindable(addr.ip()) {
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
        check_bind(self.service_addr, self.allow_external, self.lan_access)?;
        check_bind(self.pairing_addr, self.allow_external, self.lan_access)?;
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
        use crate::netpolicy::SourceLimits;
        if !self.service_sources.within(&SourceLimits::SERVICE)
            || !self.pairing_sources.within(&SourceLimits::PAIRING)
        {
            return Err(ConfigError::LooseSourceLimits);
        }
        Ok(())
    }
}

/// What the network of this run is, after [`apply_saved`]. Shown on the PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkStatus {
    /// The saved settings are not used: addresses named on the command line, or a library
    /// user's own configuration.
    NotUsed,
    /// Same-network access is off: this PC only.
    LoopbackOnly,
    /// Phones on the same network can connect to this address.
    Lan(IpAddr),
    /// Same-network access is on, but the chosen address is not one of this PC's addresses now
    /// (for example after the router gave the PC another one). This PC only, until the owner
    /// picks an address again and restarts.
    AddressMissing(IpAddr),
    /// The saved settings break a rule of this build. This PC only, with the default name and
    /// ports.
    Refused,
    /// The service listener could not be opened with the saved settings (the port is held by
    /// another program or in a range that Windows keeps for itself, or the address can't be
    /// bound yet). This PC only (127.0.0.1) with the default ports ([`bind_fallback`]), so that
    /// the owner can pick other settings on the PC and restart.
    BindFailed,
}

/// The configuration to start with when the service listener can't be opened with `applied`
/// (from [`apply_saved`]): this PC only, on the ports of `base` (for the program, the default
/// ports), with the saved name kept. `None` when the saved settings are not in use (addresses
/// named on the command line fail as they are), or when `applied` already listens there, so a
/// second try could only fail the same way.
pub fn bind_fallback(base: &BridgeConfig, applied: &BridgeConfig) -> Option<BridgeConfig> {
    if !base.use_saved_network {
        return None;
    }
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut c = applied.clone();
    c.lan_access = false;
    c.advertised_host = loopback.to_string();
    c.service_addr = SocketAddr::new(loopback, base.service_addr.port());
    c.pairing_addr = SocketAddr::new(loopback, base.pairing_addr.port());
    (c.service_addr != applied.service_addr).then_some(c)
}

/// Lowest port the settings accept: below this are well-known service ports.
pub const MIN_PORT: u16 = 1024;

/// Whether a server name may go into the QR code (the phones apply the same rule).
pub fn server_name_ok(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES && is_valid_name(name)
}

/// The saved settings that this build accepts: the name follows the rule for names, the ports
/// are at least [`MIN_PORT`] and differ, and a LAN address is one that may be bound.
pub fn saved_ok(s: &bridge_storage::network::NetworkSettings) -> bool {
    let address_ok = s.lan_address.as_deref().is_none_or(|a| {
        a.parse::<IpAddr>()
            .is_ok_and(crate::netpolicy::is_lan_bindable)
    });
    s.well_formed()
        && s.server_name.as_deref().is_none_or(server_name_ok)
        && s.service_port >= MIN_PORT
        && s.pairing_port >= MIN_PORT
        && address_ok
}

/// The configuration of this run from `base` and the saved settings, given the PC's current
/// private addresses (`local`, from `netif::lan_addresses`). Fails closed: anything not accepted
/// stays on loopback. Never widens anything when `base.use_saved_network` is off.
pub fn apply_saved(
    base: &BridgeConfig,
    saved: &bridge_storage::network::NetworkSettings,
    local: &[IpAddr],
) -> (BridgeConfig, NetworkStatus) {
    let mut c = base.clone();
    c.lan_access = false;
    if !base.use_saved_network {
        return (c, NetworkStatus::NotUsed);
    }
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    c.advertised_host = loopback.to_string();
    if !saved_ok(saved) {
        c.service_addr = SocketAddr::new(loopback, DEFAULT_SERVICE_PORT);
        c.pairing_addr = SocketAddr::new(loopback, DEFAULT_PAIRING_PORT);
        return (c, NetworkStatus::Refused);
    }
    if let Some(name) = &saved.server_name {
        c.server_name = name.clone();
    }
    let chosen = saved.lan_address.as_deref().and_then(|a| a.parse().ok());
    let (ip, status) = match chosen {
        Some(ip) if saved.lan_access && local.contains(&ip) => (ip, NetworkStatus::Lan(ip)),
        Some(ip) if saved.lan_access => (loopback, NetworkStatus::AddressMissing(ip)),
        _ => (loopback, NetworkStatus::LoopbackOnly),
    };
    if let NetworkStatus::Lan(_) = status {
        c.lan_access = true;
        c.advertised_host = ip.to_string();
    }
    c.service_addr = SocketAddr::new(ip, saved.service_port);
    c.pairing_addr = SocketAddr::new(ip, saved.pairing_port);
    (c, status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_storage::network::NetworkSettings;

    fn program() -> BridgeConfig {
        BridgeConfig {
            use_saved_network: true,
            ..BridgeConfig::default()
        }
    }

    fn lan(addr: &str) -> NetworkSettings {
        NetworkSettings {
            server_name: Some("거실 PC".into()),
            lan_access: true,
            lan_address: Some(addr.into()),
            service_port: 28443,
            pairing_port: 28444,
        }
    }

    /// Same-network access binds the chosen private address of this PC, and nothing wider.
    #[test]
    fn saved_settings_bind_the_chosen_private_address() {
        let ip: IpAddr = "192.168.0.10".parse().unwrap();
        let (c, status) = apply_saved(&program(), &lan("192.168.0.10"), &[ip]);
        assert_eq!(status, NetworkStatus::Lan(ip));
        assert_eq!(c.service_addr, "192.168.0.10:28443".parse().unwrap());
        assert_eq!(c.pairing_addr, "192.168.0.10:28444".parse().unwrap());
        assert_eq!(c.advertised_host, "192.168.0.10");
        assert_eq!(c.server_name, "거실 PC");
        assert!(c.lan_access);
        assert_eq!(c.validate(), Ok(()));
        assert_eq!(
            c.pairing_endpoint(28444).unwrap(),
            "https://192.168.0.10:28444"
        );
    }

    /// Off by default, and every doubt falls back to loopback.
    #[test]
    fn anything_else_stays_on_loopback() {
        let ip: IpAddr = "192.168.0.10".parse().unwrap();
        let loopback = |c: &BridgeConfig| {
            c.service_addr.ip().is_loopback()
                && c.pairing_addr.ip().is_loopback()
                && c.advertised_host == "127.0.0.1"
                && !c.lan_access
                && c.validate().is_ok()
        };
        let (c, s) = apply_saved(&program(), &NetworkSettings::default(), &[ip]);
        assert_eq!(s, NetworkStatus::LoopbackOnly);
        assert!(loopback(&c));
        assert_eq!(c.service_addr.port(), DEFAULT_SERVICE_PORT);
        // Off, with an address kept for later.
        let off = NetworkSettings {
            lan_access: false,
            ..lan("192.168.0.10")
        };
        let (c, s) = apply_saved(&program(), &off, &[ip]);
        assert_eq!(s, NetworkStatus::LoopbackOnly);
        assert!(loopback(&c));
        assert_eq!(c.service_addr.port(), 28443);
        // The address is gone (DHCP gave the PC another one).
        let (c, s) = apply_saved(
            &program(),
            &lan("192.168.0.10"),
            &["192.168.0.11".parse().unwrap()],
        );
        assert_eq!(s, NetworkStatus::AddressMissing(ip));
        assert!(loopback(&c));
        // Saved values this build doesn't accept: defaults, loopback.
        for bad in [
            lan("8.8.8.8"),
            lan("0.0.0.0"),
            lan("127.0.0.1"),
            lan("fe80::1"),
            NetworkSettings {
                service_port: 80,
                ..lan("192.168.0.10")
            },
            NetworkSettings {
                server_name: Some("PC\u{202E}".into()),
                ..lan("192.168.0.10")
            },
        ] {
            let local: Vec<IpAddr> = bad
                .lan_address
                .iter()
                .filter_map(|a| a.parse().ok())
                .collect();
            let (c, s) = apply_saved(&program(), &bad, &local);
            assert_eq!(s, NetworkStatus::Refused, "{bad:?}");
            assert!(loopback(&c), "{bad:?}");
            assert_eq!(c.service_addr.port(), DEFAULT_SERVICE_PORT);
        }
        // Not the program: the saved settings are never used.
        let (c, s) = apply_saved(&BridgeConfig::default(), &lan("192.168.0.10"), &[ip]);
        assert_eq!(s, NetworkStatus::NotUsed);
        assert_eq!(c.service_addr, BridgeConfig::default().service_addr);
        assert!(!c.lan_access);
    }

    /// M1: a start whose saved settings can't be bound falls back to this PC only, on the
    /// program's default ports, and keeps the saved name. Addresses from the command line, or
    /// settings that already are the fallback, never fall back.
    #[test]
    fn bind_fallback_is_this_pc_on_the_default_ports() {
        let ip: IpAddr = "192.168.0.10".parse().unwrap();
        let (applied, _) = apply_saved(&program(), &lan("192.168.0.10"), &[ip]);
        let c = bind_fallback(&program(), &applied).unwrap();
        assert_eq!(c.service_addr, "127.0.0.1:18443".parse().unwrap());
        assert_eq!(c.pairing_addr, "127.0.0.1:18444".parse().unwrap());
        assert_eq!(c.advertised_host, "127.0.0.1");
        assert_eq!(c.server_name, "거실 PC");
        assert!(!c.lan_access);
        assert_eq!(c.validate(), Ok(()));
        // Loopback with ports of its own falls back too.
        let off = NetworkSettings {
            lan_access: false,
            ..lan("192.168.0.10")
        };
        let (applied, _) = apply_saved(&program(), &off, &[ip]);
        assert!(bind_fallback(&program(), &applied).is_some());
        // Already on the default ports: nothing else to try.
        let (applied, _) = apply_saved(&program(), &NetworkSettings::default(), &[ip]);
        assert!(bind_fallback(&program(), &applied).is_none());
        // Addresses named on the command line.
        let named = BridgeConfig {
            service_addr: "127.0.0.1:28443".parse().unwrap(),
            ..BridgeConfig::default()
        };
        assert!(bind_fallback(&named, &named).is_none());
    }

    #[test]
    fn looser_source_limits_are_refused() {
        use crate::netpolicy::SourceLimits;
        let strict = BridgeConfig {
            service_sources: SourceLimits {
                exempt_loopback: false,
                ..SourceLimits::SERVICE
            },
            ..BridgeConfig::default()
        };
        assert_eq!(strict.validate(), Ok(()));
        let loose = BridgeConfig {
            pairing_sources: SourceLimits::SERVICE,
            ..BridgeConfig::default()
        };
        assert_eq!(loose.validate(), Err(ConfigError::LooseSourceLimits));
    }

    /// Same-network access never opens a public or unspecified address, and the G4 gate still
    /// refuses everything else.
    #[test]
    fn lan_access_only_allows_private_addresses() {
        for a in [
            "192.168.0.10:1",
            "10.0.0.2:1",
            "172.16.5.5:1",
            "[fd00::1]:1",
        ] {
            let addr: SocketAddr = a.parse().unwrap();
            assert_eq!(check_bind(addr, false, true), Ok(()), "{a}");
            assert_eq!(
                check_bind(addr, false, false),
                Err(ConfigError::ExternalNotEnabled(addr))
            );
        }
        for a in [
            "0.0.0.0:1",
            "[::]:1",
            "203.0.113.5:1",
            "8.8.8.8:1",
            "[2001:db8::1]:1",
        ] {
            let addr: SocketAddr = a.parse().unwrap();
            assert_eq!(
                check_bind(addr, false, true),
                Err(ConfigError::ExternalNotEnabled(addr)),
                "{a}"
            );
            assert_eq!(
                check_bind(addr, true, true),
                Err(ConfigError::G4GateNotPassed(addr)),
                "{a}"
            );
        }
    }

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
                check_bind(addr, false, false),
                Err(ConfigError::ExternalNotEnabled(addr))
            );
            assert_eq!(
                check_bind(addr, true, false),
                Err(ConfigError::G4GateNotPassed(addr))
            );
        }
        for a in ["127.0.0.1:18443", "[::1]:18443", "127.0.0.2:0"] {
            assert!(check_bind(a.parse().unwrap(), false, false).is_ok());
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

#[cfg(all(test, target_os = "linux"))]
mod key_file_tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::key_file_from;

    fn os(s: &str) -> Option<OsString> {
        Some(s.into())
    }

    #[test]
    fn xdg_state_home_or_the_xdg_default() {
        assert_eq!(
            key_file_from(os("/var/state"), os("/home/me")),
            Ok(PathBuf::from("/var/state/agettalk/bridge-key"))
        );
        for unset in [None, os("")] {
            assert_eq!(
                key_file_from(unset, os("/home/me")),
                Ok(PathBuf::from("/home/me/.local/state/agettalk/bridge-key"))
            );
        }
    }

    /// A relative value would depend on the current folder: refused, never skipped or joined.
    #[test]
    fn relative_or_missing_values_are_refused() {
        assert!(key_file_from(os("state"), os("/home/me")).is_err());
        assert!(key_file_from(os("./state"), os("/home/me")).is_err());
        assert!(key_file_from(None, os("home/me")).is_err());
        assert!(key_file_from(None, None).is_err());
        assert!(key_file_from(os(""), os("")).is_err());
    }
}
