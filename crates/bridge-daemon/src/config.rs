//! Daemon configuration and the bind policy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use bridge_protocol::limits::MAX_NAME_BYTES;
use bridge_protocol::text::is_valid_name;

// The former build-time G4 gate (`G4_GATE_PASSED`) is gone: the owner decided on 2026-12-08 to
// make internet access an owner switch on the PC, off by default (`allow_external`, set only by
// `apply_saved` from the saved settings). The owner does the real external-network test and any
// port forwarding on the router (docs/NETWORK.md).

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
    /// Internet access (owner decision 2026-12-08): any address may be bound (the unspecified one
    /// and public ones included), and both listeners accept public source addresses
    /// ([`crate::netpolicy::Sources::Internet`]). In the program only [`apply_saved`] sets it,
    /// from the switch that the PC owner saved through the admin channel; off by default.
    /// Per-source limits, mTLS and the owner's pairing approval stay as they are.
    pub allow_external: bool,
    /// Same-network access (owner decision 2026-12-03): binding a private address of this PC
    /// ([`crate::netpolicy::is_lan_bindable`]) is allowed. Only [`apply_saved`] sets it, from the
    /// settings that the PC owner saved through the admin channel. Public and unspecified
    /// addresses stay refused whatever this says.
    pub lan_access: bool,
    /// Read the saved network settings at start ([`apply_saved`]). Only the program sets it;
    /// library users and tests bind exactly the addresses they name.
    pub use_saved_network: bool,
    /// The key protector to use instead of the platform's. Linux: the key file, unlocked with the
    /// owner's passphrase before the start (`agettalk-bridge` asks for it; design unix-bridge.md
    /// 2.1). `None` everywhere else: Windows uses DPAPI and macOS the Keychain.
    pub key_protector: Option<UnlockedKey>,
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
    /// How long a TLS handshake may hold its pre-auth place. [`INTERNET_HANDSHAKE_TIMEOUT`] at
    /// most while internet access is on ([`apply_saved`]).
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
            key_protector: None,
            advertised_host: "127.0.0.1".into(),
            recheck_interval: bridge_security::policy::CONNECTION_RECHECK_INTERVAL,
            ws_idle_timeout: bridge_security::policy::CONNECTION_RECHECK_INTERVAL * 2,
            ws_send_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            max_service_connections: 64,
            max_pairing_connections: DEFAULT_PAIRING_CONNECTIONS,
            pairing_request_timeout: Duration::from_secs(10),
            service_sources: crate::netpolicy::SourceLimits::SERVICE,
            pairing_sources: crate::netpolicy::SourceLimits::PAIRING,
        }
    }
}

/// A key protector that was unlocked before the start ([`BridgeConfig::key_protector`]). Its
/// `Debug` shows nothing of the key.
#[derive(Clone)]
pub struct UnlockedKey(pub std::sync::Arc<dyn bridge_storage::protect::KeyProtector>);

impl std::fmt::Debug for UnlockedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockedKey(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "refusing to bind {0}: this address needs same-network access (a private address of \
         this PC) or internet access, switched on by the owner on the PC"
    )]
    ExternalNotEnabled(SocketAddr),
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
    #[cfg_attr(
        windows,
        error(
            "no registry location for the rollback record is configured, so the Bridge does not \
             start"
        )
    )]
    #[cfg_attr(
        not(windows),
        error(
            "the folder for the rollback records is not known (it is below $XDG_STATE_HOME or \
             $HOME on Linux, $HOME on macOS, which must be absolute paths), so the Bridge does \
             not start"
        )
    )]
    NoRecordRoot,
}

/// Where the shipped program keeps its rollback records, below HKCU. Nothing else may use it. A
/// build with `test-hooks` refuses it.
pub const RECORD_ROOT: &str = r"Software\AGETTALK\Bridge\Rollback";

/// The per-user data directory (`bridge_admin::paths`, the one place for every program):
/// Windows `%LOCALAPPDATA%\AGETTALK`, Linux `$XDG_DATA_HOME/agettalk`, macOS
/// `~/Library/Application Support/AGETTALK`. `None` if it can't be known safely.
pub fn default_data_dir() -> Option<PathBuf> {
    bridge_admin::paths::default_data_dir()
}

/// The program's rollback record root: [`RECORD_ROOT`] on Windows; on Linux and macOS the
/// `rollback` folder of `bridge_admin::paths::state_dir`. `None` if it can't be known safely, or
/// is not Unicode text.
pub fn default_record_root() -> Option<String> {
    #[cfg(windows)]
    {
        Some(RECORD_ROOT.into())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let root = bridge_admin::paths::default_record_root().ok()?;
        root.into_os_string().into_string().ok()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Linux: the passphrase-locked key file that `init-key` makes and a start unlocks (design
/// unix-bridge.md 2.1, W16): `$XDG_STATE_HOME/agettalk/bridge-key`, or
/// `$HOME/.local/state/agettalk/bridge-key` (`bridge_admin::paths`).
#[cfg(target_os = "linux")]
pub fn default_key_file() -> Result<PathBuf, &'static str> {
    bridge_admin::paths::default_key_file()
}

/// Bind policy: loopback always allowed; a private address of this PC with same-network access
/// on (`lan_access`); anything else (the unspecified address `0.0.0.0`/`[::]`, public addresses)
/// only with internet access on (`allow_external`, the owner's saved switch). The unspecified
/// address is never a private address.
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
    if allow_external {
        return Ok(());
    }
    Err(ConfigError::ExternalNotEnabled(addr))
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

    /// Which source addresses both listeners accept: public ones only with internet access on.
    pub fn accepted_sources(&self) -> crate::netpolicy::Sources {
        if self.allow_external {
            crate::netpolicy::Sources::Internet
        } else {
            crate::netpolicy::Sources::Local
        }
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
        let sources = self.accepted_sources();
        if !self
            .service_sources
            .within(&SourceLimits::max_for(false, sources))
            || !self
                .pairing_sources
                .within(&SourceLimits::max_for(true, sources))
        {
            return Err(ConfigError::LooseSourceLimits);
        }
        Ok(())
    }

    /// Internet access is on (A3): a shorter TLS handshake ([`INTERNET_HANDSHAKE_TIMEOUT`]) and
    /// the listener limits for it (`SourceLimits::SERVICE_INTERNET`, `PAIRING_INTERNET`,
    /// [`INTERNET_PAIRING_CONNECTIONS`]). Limits that are tighter than the built-in local ones
    /// (tests) only get the group share; nothing gets looser than the internet ones.
    fn use_internet_limits(&mut self) {
        use crate::netpolicy::SourceLimits;
        let pick = |own: SourceLimits, local: SourceLimits, internet: SourceLimits| {
            if own == local {
                internet
            } else {
                SourceLimits {
                    per_group_handshakes: own
                        .per_group_handshakes
                        .min(internet.per_group_handshakes),
                    ..own
                }
            }
        };
        self.handshake_timeout = self.handshake_timeout.min(INTERNET_HANDSHAKE_TIMEOUT);
        self.service_sources = pick(
            self.service_sources,
            SourceLimits::SERVICE,
            SourceLimits::SERVICE_INTERNET,
        );
        self.pairing_sources = pick(
            self.pairing_sources,
            SourceLimits::PAIRING,
            SourceLimits::PAIRING_INTERNET,
        );
        if self.max_pairing_connections == DEFAULT_PAIRING_CONNECTIONS {
            self.max_pairing_connections = INTERNET_PAIRING_CONNECTIONS;
        }
    }
}

/// The TLS handshake time limit while internet access is on (A3): pre-auth places are freed
/// twice as fast as on the home network ([`BridgeConfig::handshake_timeout`], 10 s by default).
pub const INTERNET_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections of the pairing listener at once, by default and while internet access is on (A3).
pub const DEFAULT_PAIRING_CONNECTIONS: usize = 4;
pub const INTERNET_PAIRING_CONNECTIONS: usize = 8;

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
    /// Internet access is on: listening on every address of this PC, public sources accepted,
    /// and the saved external host in the QR code.
    External,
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
    c.allow_external = false;
    // Internet access off again: the home-network limits of `base`.
    c.handshake_timeout = base.handshake_timeout;
    c.service_sources = base.service_sources;
    c.pairing_sources = base.pairing_sources;
    c.max_pairing_connections = base.max_pairing_connections;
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

/// Whether an external host may go into the QR code: what the phones accept as a host (a host
/// name, an IPv4 address or an IPv6 address without brackets), and never a loopback or the
/// unspecified address.
pub fn external_host_ok(host: &str) -> bool {
    if host.starts_with('[') {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast();
    }
    BridgeConfig {
        advertised_host: host.to_owned(),
        ..BridgeConfig::default()
    }
    .host()
    .is_ok()
}

/// The saved settings that this build accepts: the name follows the rule for names, the ports
/// are at least [`MIN_PORT`] and differ, a LAN address is one that may be bound, and an external
/// host is one that the phones accept.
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
        && s.external_host.as_deref().is_none_or(external_host_ok)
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
    c.allow_external = false;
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
    // Internet access (owner decision 2026-12-08): every address of this PC, so that what the
    // router forwards arrives whatever the PC's private address is. IPv4 unless the external
    // host is an IPv6 address (a `[::]` socket on Windows takes IPv6 only).
    if let (true, Some(host)) = (saved.external_access, saved.external_host.as_deref()) {
        let any = if host.parse::<Ipv6Addr>().is_ok() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        c.allow_external = true;
        c.use_internet_limits();
        c.advertised_host = host.to_owned();
        c.service_addr = SocketAddr::new(any, saved.service_port);
        c.pairing_addr = SocketAddr::new(any, saved.pairing_port);
        return (c, NetworkStatus::External);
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
            external_access: false,
            external_host: None,
        }
    }

    fn internet(host: &str) -> NetworkSettings {
        NetworkSettings {
            external_access: true,
            external_host: Some(host.into()),
            ..lan("192.168.0.10")
        }
    }

    /// Internet access (owner decision 2026-12-08): every address of this PC, public sources,
    /// and the external host in the QR code. Off unless the owner saved it on.
    #[test]
    fn saved_internet_access_binds_every_address() {
        use crate::netpolicy::Sources;
        let ip: IpAddr = "192.168.0.10".parse().unwrap();
        let (c, status) = apply_saved(&program(), &internet("home.example.net"), &[ip]);
        assert_eq!(status, NetworkStatus::External);
        assert_eq!(c.service_addr, "0.0.0.0:28443".parse().unwrap());
        assert_eq!(c.pairing_addr, "0.0.0.0:28444".parse().unwrap());
        assert_eq!(c.advertised_host, "home.example.net");
        assert!(c.allow_external);
        assert_eq!(c.accepted_sources(), Sources::Internet);
        assert_eq!(c.validate(), Ok(()));
        assert_eq!(
            c.service_endpoint(28443).unwrap(),
            "wss://home.example.net:28443/v1/ws"
        );
        // Works without same-network access, and with an address the PC doesn't have now.
        let (c, status) = apply_saved(
            &program(),
            &NetworkSettings {
                lan_access: false,
                ..internet("203.0.113.5")
            },
            &[],
        );
        assert_eq!(status, NetworkStatus::External);
        assert_eq!(c.advertised_host, "203.0.113.5");
        // An IPv6 external host listens on IPv6.
        let (c, _) = apply_saved(&program(), &internet("2001:db8::5"), &[ip]);
        assert_eq!(c.service_addr, "[::]:28443".parse().unwrap());
        assert_eq!(
            c.pairing_endpoint(28444).unwrap(),
            "https://[2001:db8::5]:28444"
        );
        // Off, with the host kept for later: same-network access as before, local sources only.
        let off = NetworkSettings {
            external_access: false,
            ..internet("home.example.net")
        };
        let (c, status) = apply_saved(&program(), &off, &[ip]);
        assert_eq!(status, NetworkStatus::Lan(ip));
        assert!(!c.allow_external);
        assert_eq!(c.accepted_sources(), Sources::Local);
        // Hosts the phones don't accept, or that can't be reached: refused, loopback.
        for bad in [
            "localhost.",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "[2001:db8::5]",
            "my_pc",
        ] {
            let (c, status) = apply_saved(&program(), &internet(bad), &[ip]);
            assert_eq!(status, NetworkStatus::Refused, "{bad}");
            assert!(!c.allow_external && c.service_addr.ip().is_loopback());
        }
        // Not the program: never.
        let (c, status) = apply_saved(
            &BridgeConfig::default(),
            &internet("home.example.net"),
            &[ip],
        );
        assert_eq!(status, NetworkStatus::NotUsed);
        assert!(!c.allow_external);
        // A bind failure falls back to this PC only, with internet access off.
        let (applied, _) = apply_saved(&program(), &internet("home.example.net"), &[ip]);
        let f = bind_fallback(&program(), &applied).unwrap();
        assert!(!f.allow_external && f.service_addr.ip().is_loopback());
        assert_eq!(f.accepted_sources(), Sources::Local);
        // ... and the home-network limits again.
        assert_eq!(f.handshake_timeout, program().handshake_timeout);
        assert_eq!(f.service_sources, program().service_sources);
        assert_eq!(f.pairing_sources, program().pairing_sources);
        assert_eq!(f.max_pairing_connections, DEFAULT_PAIRING_CONNECTIONS);
        assert_eq!(f.validate(), Ok(()));
    }

    /// A3: internet access shortens the handshake to 5 s and uses the internet listener limits
    /// (more pre-auth places, a /24 share); without it nothing changes and nothing looser passes.
    #[test]
    fn internet_access_uses_its_own_pre_auth_limits() {
        use crate::netpolicy::SourceLimits;
        let ip: IpAddr = "192.168.0.10".parse().unwrap();
        let (c, _) = apply_saved(&program(), &internet("home.example.net"), &[ip]);
        assert_eq!(c.handshake_timeout, Duration::from_secs(5));
        assert_eq!(c.service_sources, SourceLimits::SERVICE_INTERNET);
        assert_eq!(c.pairing_sources, SourceLimits::PAIRING_INTERNET);
        assert_eq!(c.max_pairing_connections, INTERNET_PAIRING_CONNECTIONS);
        assert_eq!(c.validate(), Ok(()));
        // Same network only, or nothing saved on: as before.
        for saved in [lan("192.168.0.10"), NetworkSettings::default()] {
            let (c, _) = apply_saved(&program(), &saved, &[ip]);
            assert_eq!(c.handshake_timeout, Duration::from_secs(10));
            assert_eq!(c.service_sources, SourceLimits::SERVICE);
            assert_eq!(c.pairing_sources, SourceLimits::PAIRING);
            assert_eq!(c.max_pairing_connections, DEFAULT_PAIRING_CONNECTIONS);
        }
        // The internet limits without internet access are too loose.
        let loose = BridgeConfig {
            service_sources: SourceLimits::SERVICE_INTERNET,
            ..BridgeConfig::default()
        };
        assert_eq!(loose.validate(), Err(ConfigError::LooseSourceLimits));
        let loose = BridgeConfig {
            pairing_sources: SourceLimits::PAIRING_INTERNET,
            ..BridgeConfig::default()
        };
        assert_eq!(loose.validate(), Err(ConfigError::LooseSourceLimits));
        // Tighter limits (tests) stay tight, with the group share added; a shorter handshake
        // stays shorter.
        let tight = SourceLimits {
            handshakes: 2,
            per_group_handshakes: 2,
            ..SourceLimits::SERVICE
        };
        let base = BridgeConfig {
            service_sources: tight,
            handshake_timeout: Duration::from_secs(1),
            ..program()
        };
        let (c, _) = apply_saved(&base, &internet("home.example.net"), &[ip]);
        assert_eq!(c.service_sources, tight);
        assert_eq!(c.handshake_timeout, Duration::from_secs(1));
        assert_eq!(c.validate(), Ok(()));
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

    /// Same-network access never opens a public or unspecified address; only internet access
    /// does.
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
            assert_eq!(check_bind(addr, true, false), Ok(()), "{a}");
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

    /// SEC-NET-01: non-loopback binds refused by default; the unspecified and public addresses
    /// only with the owner's internet-access switch on (owner decision 2026-12-08).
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
            assert_eq!(check_bind(addr, true, false), Ok(()));
        }
        // The default configuration has the switch off, and the saved settings default to off.
        assert!(!BridgeConfig::default().allow_external);
        let (c, _) = apply_saved(&program(), &NetworkSettings::default(), &[]);
        assert!(!c.allow_external);
        let wide = BridgeConfig {
            service_addr: "0.0.0.0:18443".parse().unwrap(),
            ..BridgeConfig::default()
        };
        assert_eq!(
            wide.validate(),
            Err(ConfigError::ExternalNotEnabled(wide.service_addr))
        );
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
