//! Connection profiles (owner decision 2026-12-02: connection targets are registered on the PC
//! only).
//!
//! **PC-side API only.** [`ProfileRegistry::create`], [`ProfileRegistry::update`],
//! [`ProfileRegistry::disable`] and [`ProfileRegistry::restore`] are called from the admin GUI
//! or CLI on the PC (S4/S5). The daemon must never call them for a phone message. A phone only
//! names a registered `profileId` in `room.create`; no phone message carries a host, port, user
//! or tunnel, so nothing connects to a target the owner did not register.
//!
//! A profile holds the target (`user@host:port`, DB name, optional SSH tunnel hop), the auth
//! method and `keyId`, the read-only flag and the registered log files. It holds no secret.
//! Each profile has a stable random `profileId` and a content digest (see [`profile_digest`])
//! that approval challenges bind, so a profile edited or disabled after a challenge was issued
//! makes that challenge stale.
//!
//! Registration refuses link-local (169.254.0.0/16, fe80::/10, and their IPv4-mapped forms)
//! and well-known cloud-metadata addresses and names (`profile.forbidden_target`). Loopback and
//! private LAN addresses are allowed: the owner registers them on purpose. Host names are not
//! resolved here; the connecting adapter must re-check every resolved address with
//! [`is_forbidden_ip`] before it connects (S3/S4/S5).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bridge_protocol::validate::check_id;

use crate::challenge::{push_lp, sha256};
use crate::error::RoomError;
use crate::query::normalize_path;
use crate::random;
use crate::room::{
    AuthMethod, EnvLabel, MAX_DATABASE_BYTES, RoomKind, RoomTarget, check_database, check_host,
    check_key_ref,
};

pub const PROFILE_DIGEST_DOMAIN: &[u8] = b"agettalk-profile-v1";
pub const MAX_PROFILES: usize = 256;
pub const MAX_REGISTERED_LOGS: usize = 64;
/// Largest DB TLS trust anchor (one DER certificate).
pub const MAX_TLS_ANCHOR_BYTES: usize = 16 * 1024;

/// Host names that resolve to a cloud metadata service.
const METADATA_HOSTS: [&str; 5] = [
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

/// SQL dialect of a DB profile (owner decision 2026-12-02: MySQL, MariaDB, PostgreSQL,
/// Oracle). It selects the `@c` SQL allowlist ([`crate::classify_sql::classify_sql_for`]),
/// the plain-query metadata statements and identifier quoting
/// ([`crate::query::db_statement_for`]). Registered on the PC with the profile and bound into
/// its digest. It is kept beside [`ProfileSpec`] (not inside it) so existing `ProfileSpec`
/// literals keep compiling; [`ProfileRegistry::create`] and [`ProfileRegistry::restore`]
/// register DB profiles as [`DbDialect::MySql`], the only dialect that existed before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbDialect {
    MySql,
    MariaDb,
    Postgres,
    Oracle,
}

impl DbDialect {
    pub const ALL: [DbDialect; 4] = [
        DbDialect::MySql,
        DbDialect::MariaDb,
        DbDialect::Postgres,
        DbDialect::Oracle,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DbDialect::MySql => "mysql",
            DbDialect::MariaDb => "mariadb",
            DbDialect::Postgres => "postgres",
            DbDialect::Oracle => "oracle",
        }
    }

    /// Exact inverse of [`DbDialect::as_str`] (PC CLI / storage).
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }

    pub fn is_mysql_family(self) -> bool {
        matches!(self, DbDialect::MySql | DbDialect::MariaDb)
    }
}

/// The dialect a profile gets when the caller does not name one: MySQL for DB, none otherwise.
fn default_dialect(kind: RoomKind) -> Option<DbDialect> {
    (kind == RoomKind::Db).then_some(DbDialect::MySql)
}

/// PostgreSQL only: the SCRAM channel binding policy of a DB profile (`tls-server-end-point`,
/// design "PostgreSQL 리뷰 수정" (4)). PC-registered, never set from the phone.
/// [`DbChannelBinding::Required`] is the default and refuses a server that does not offer
/// `SCRAM-SHA-256-PLUS`. [`DbChannelBinding::IfOffered`] is for servers behind a pooler or proxy
/// that ends TLS itself (PgBouncer, RDS Proxy, Cloud SQL Auth Proxy): binding is still used, and
/// must work, whenever the server offers it. Part of the digest only when it is not the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DbChannelBinding {
    #[default]
    Required,
    IfOffered,
}

impl DbChannelBinding {
    pub fn as_str(self) -> &'static str {
        match self {
            DbChannelBinding::Required => "required",
            DbChannelBinding::IfOffered => "ifOffered",
        }
    }

    /// Exact inverse of [`DbChannelBinding::as_str`] (PC CLI / admin protocol / storage).
    pub fn parse(s: &str) -> Option<Self> {
        [DbChannelBinding::Required, DbChannelBinding::IfOffered]
            .into_iter()
            .find(|c| c.as_str() == s)
    }
}

/// Everything the PC owner registers. No secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSpec {
    pub kind: RoomKind,
    pub env_label: EnvLabel,
    pub target: RoomTarget,
    pub auth_method: AuthMethod,
    pub key_id: Option<String>,
    /// DB only: the account is read-only, so allow-listed `@c` SQL may run without approval.
    pub read_only: bool,
    /// SSH only: absolute, normalised log paths that plain queries may tail
    /// ([`crate::query::registered_log`]).
    pub registered_logs: Vec<String>,
    /// DB only: how the DB server's TLS certificate is verified (S4). `None` = not registered
    /// yet; the MySQL adapter then refuses to connect (`db.tls_required`). It never falls back
    /// to plaintext or to public web roots.
    pub db_tls: Option<DbTlsTrust>,
    /// PostgreSQL DB profiles only: SCRAM channel binding ([`DbChannelBinding`]). Anything but
    /// the default on another kind or dialect is refused.
    pub db_channel_binding: DbChannelBinding,
}

/// PC-registered TLS trust of one DB profile. Public data, no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbTlsTrust {
    /// One DER certificate used as the **only** trust anchor: the private CA that issued the
    /// DB server's certificate, or the server's own self-signed certificate (a pin). The
    /// adapter checks that it parses (`bridge_remote::db::check_trust_anchor`).
    pub anchor_der: Vec<u8>,
    /// Name the certificate must carry (DNS or IP SAN). `None` = the profile's DB host. Needed
    /// when a tunnel reaches the DB by a name its certificate does not carry.
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProfile {
    id: String,
    spec: ProfileSpec,
    /// `Some` exactly for DB profiles.
    dialect: Option<DbDialect>,
    /// DB only: the sensitive column patterns (L8, [`crate::sensitive`]), canonical. Kept
    /// beside [`ProfileSpec`] like the dialect, so existing `ProfileSpec` literals keep
    /// compiling; a profile update keeps them ([`ProfileRegistry::update_with_dialect`]).
    sensitive: Vec<String>,
    digest: [u8; 32],
    enabled: bool,
}

impl ConnectionProfile {
    /// DB only: the sensitive column patterns the Bridge masks results with (L8).
    pub fn sensitive_columns(&self) -> &[String] {
        &self.sensitive
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn spec(&self) -> &ProfileSpec {
        &self.spec
    }
    pub fn kind(&self) -> RoomKind {
        self.spec.kind
    }
    pub fn env_label(&self) -> EnvLabel {
        self.spec.env_label
    }
    pub fn target(&self) -> &RoomTarget {
        &self.spec.target
    }
    pub fn auth_method(&self) -> AuthMethod {
        self.spec.auth_method
    }
    pub fn key_id(&self) -> Option<&str> {
        self.spec.key_id.as_deref()
    }
    pub fn read_only(&self) -> bool {
        self.spec.read_only
    }
    pub fn registered_logs(&self) -> &[String] {
        &self.spec.registered_logs
    }
    pub fn db_channel_binding(&self) -> DbChannelBinding {
        self.spec.db_channel_binding
    }
    pub fn db_tls(&self) -> Option<&DbTlsTrust> {
        self.spec.db_tls.as_ref()
    }
    /// The SQL dialect (`Some` exactly for DB profiles).
    pub fn db_dialect(&self) -> Option<DbDialect> {
        self.dialect
    }
    /// SHA-256 over every content field (see [`profile_digest`]).
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

/// True for addresses a profile must never point at: link-local (169.254.0.0/16, fe80::/10),
/// cloud metadata (169.254.169.254 is link-local; also 100.100.100.200, fd00:ec2::254),
/// multicast and broadcast. IPv6 forms that carry an IPv4 address are checked as that IPv4
/// address: IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`, deprecated) and
/// NAT64 well-known prefix (`64:ff9b::a.b.c.d`, RFC 6052). Loopback and private ranges are
/// allowed.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return forbidden_v4(v4);
            }
            let s = v6.segments();
            let o = v6.octets();
            let low_v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            let ipv4_compatible = s[..6] == [0; 6];
            let nat64 = s[..6] == [0x0064, 0xff9b, 0, 0, 0, 0];
            if (ipv4_compatible || nat64) && forbidden_v4(low_v4) {
                return true;
            }
            let fd00_ec2_254 = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6 == fd00_ec2_254
        }
    }
}

fn forbidden_v4(v4: Ipv4Addr) -> bool {
    v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

fn check_target_host(host: &str) -> Result<(), RoomError> {
    let forbidden = match host.parse::<IpAddr>() {
        Ok(ip) => is_forbidden_ip(ip),
        Err(_) => METADATA_HOSTS.contains(&host),
    };
    if forbidden {
        Err(RoomError::ProfileForbiddenTarget)
    } else {
        Ok(())
    }
}

/// The database name rule of a dialect. Oracle: the name is a **service name**, which may be a
/// domain name (`pdb1.example.com`) or hold `$`, `#` and `-`: letters, digits, `_`, `.`, `$`, `#`,
/// `-`, the characters the Oracle driver accepts in a service name (never `(`, `)`, `=`,
/// quotes or spaces, which could change its connect descriptor). Other dialects:
/// [`check_database`] (letters, digits, `_`), unchanged. The name goes into the digest as it is,
/// so no existing digest changes.
fn check_database_for(d: &str, dialect: Option<DbDialect>) -> Result<(), RoomError> {
    if dialect != Some(DbDialect::Oracle) {
        return check_database(d);
    }
    let ok = !d.is_empty()
        && d.len() <= MAX_DATABASE_BYTES
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'#' | b'-'));
    if ok { Ok(()) } else { Err(RoomError::Invalid) }
}

fn validate_profile(spec: &ProfileSpec, dialect: Option<DbDialect>) -> Result<(), RoomError> {
    match (spec.kind, &spec.target) {
        (RoomKind::Ai, _) => return Err(RoomError::NotImplemented),
        (RoomKind::Ssh, RoomTarget::Ssh(e)) => check_target_host(e.host())?,
        (
            RoomKind::Db,
            RoomTarget::Db {
                endpoint,
                database,
                tunnel,
            },
        ) => {
            check_database_for(database, dialect)?;
            check_target_host(endpoint.host())?;
            if let Some(t) = tunnel {
                check_key_ref(t.auth_method, t.key_id.as_deref())?;
                check_target_host(t.endpoint.host())?;
            }
        }
        (RoomKind::Ssh, RoomTarget::Db { .. }) | (RoomKind::Db, RoomTarget::Ssh(_)) => {
            return Err(RoomError::Invalid);
        }
    }
    // Keyboard-interactive is an SSH mechanism; DB accounts use a password.
    match (spec.kind, spec.auth_method) {
        (RoomKind::Db, AuthMethod::Password)
        | (
            RoomKind::Ssh,
            AuthMethod::Password | AuthMethod::KeyboardInteractive | AuthMethod::Key,
        ) => {}
        (RoomKind::Db, AuthMethod::KeyboardInteractive | AuthMethod::Key) => {
            return Err(RoomError::Invalid);
        }
        (RoomKind::Ai, _) => return Err(RoomError::NotImplemented),
    }
    check_key_ref(spec.auth_method, spec.key_id.as_deref())?;
    if dialect.is_some() != (spec.kind == RoomKind::Db) {
        return Err(RoomError::Invalid);
    }
    if spec.db_channel_binding != DbChannelBinding::Required && dialect != Some(DbDialect::Postgres)
    {
        return Err(RoomError::Invalid);
    }
    if spec.read_only && spec.kind != RoomKind::Db {
        return Err(RoomError::Invalid);
    }
    if let Some(tls) = &spec.db_tls {
        if spec.kind != RoomKind::Db
            || tls.anchor_der.is_empty()
            || tls.anchor_der.len() > MAX_TLS_ANCHOR_BYTES
        {
            return Err(RoomError::Invalid);
        }
        if let Some(name) = &tls.server_name {
            check_host(name)?;
        }
    }
    if spec.kind != RoomKind::Ssh && !spec.registered_logs.is_empty() {
        return Err(RoomError::Invalid);
    }
    if spec.registered_logs.len() > MAX_REGISTERED_LOGS {
        return Err(RoomError::Invalid);
    }
    for (i, log) in spec.registered_logs.iter().enumerate() {
        // Absolute and already normalised, so the comparison in `registered_log` is exact.
        if log == "/" || normalize_path("/", log)? != *log {
            return Err(RoomError::Invalid);
        }
        if spec.registered_logs[..i].contains(log) {
            return Err(RoomError::Invalid);
        }
    }
    Ok(())
}

/// The rules that [`ProfileRegistry`] applies to a spec when it registers or updates it, without
/// registering anything. The PC admin GUI checks a form with it before it offers to send it;
/// the daemon checks again when it registers. `dialect` must be `Some` exactly for DB profiles.
pub fn validate_spec(spec: &ProfileSpec, dialect: Option<DbDialect>) -> Result<(), RoomError> {
    validate_profile(spec, dialect)
}

/// One way a profile update does not only narrow the profile (see [`loosenings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Loosening {
    /// A DB account is no longer marked read-only.
    ReadOnlyOff,
    /// A log file is registered that wasn't.
    LogAdded,
    /// PostgreSQL channel binding goes from `required` to `if-offered`.
    ChannelBindingRelaxed,
    /// The TLS anchor is removed.
    TlsAnchorRemoved,
    /// A TLS anchor is added where there was none.
    TlsAnchorAdded,
    /// Another TLS anchor (other bytes).
    TlsAnchorChanged,
    /// Another TLS server name (or none where there was one, or the reverse).
    TlsServerNameChanged,
    TunnelAdded,
    TunnelChanged,
    TunnelRemoved,
    /// SSH and DB swapped (never sent by the PC tools, but a rule is a rule).
    KindChanged,
    /// Another user, host or port.
    EndpointChanged,
    /// Another DB name (Oracle: service name).
    DatabaseChanged,
    /// Another DB dialect.
    DialectChanged,
    /// Another authentication method or SSH key.
    AuthChanged,
    /// Production and development swapped.
    EnvLabelChanged,
}

/// **The one rule** of what a profile update loosens, shared by the daemon (a change that only
/// narrows stays in effect after a write whose outcome is unknown, and is the only update
/// allowed during the emergency lock) and by the PC tools (which show each item and ask for a
/// typed word). Empty exactly when the update only narrows: everything as before, except that
/// the account becomes read-only, logs are dropped, or channel binding goes back to `required`.
/// Anything else that differs is listed, even a change that looks harmless.
pub fn loosenings(
    old: &ProfileSpec,
    old_dialect: Option<DbDialect>,
    new: &ProfileSpec,
    new_dialect: Option<DbDialect>,
) -> Vec<Loosening> {
    let mut out = Vec::new();
    if old.read_only && !new.read_only {
        out.push(Loosening::ReadOnlyOff);
    }
    if new
        .registered_logs
        .iter()
        .any(|l| !old.registered_logs.contains(l))
    {
        out.push(Loosening::LogAdded);
    }
    if new.db_channel_binding != old.db_channel_binding
        && new.db_channel_binding != DbChannelBinding::Required
    {
        out.push(Loosening::ChannelBindingRelaxed);
    }
    match (&old.db_tls, &new.db_tls) {
        (None, None) => {}
        (Some(_), None) => out.push(Loosening::TlsAnchorRemoved),
        (None, Some(_)) => out.push(Loosening::TlsAnchorAdded),
        (Some(a), Some(b)) => {
            if a.anchor_der != b.anchor_der {
                out.push(Loosening::TlsAnchorChanged);
            }
            if a.server_name != b.server_name {
                out.push(Loosening::TlsServerNameChanged);
            }
        }
    }
    if old.kind != new.kind {
        out.push(Loosening::KindChanged);
    }
    let before = out.len();
    match (&old.target, &new.target) {
        (RoomTarget::Ssh(a), RoomTarget::Ssh(b)) => {
            if a != b {
                out.push(Loosening::EndpointChanged);
            }
        }
        (
            RoomTarget::Db {
                endpoint: ea,
                database: da,
                tunnel: ta,
            },
            RoomTarget::Db {
                endpoint: eb,
                database: db,
                tunnel: tb,
            },
        ) => {
            if ea != eb {
                out.push(Loosening::EndpointChanged);
            }
            if da != db {
                out.push(Loosening::DatabaseChanged);
            }
            match (ta, tb) {
                (None, None) => {}
                (None, Some(_)) => out.push(Loosening::TunnelAdded),
                (Some(_), None) => out.push(Loosening::TunnelRemoved),
                (Some(a), Some(b)) if a != b => out.push(Loosening::TunnelChanged),
                (Some(_), Some(_)) => {}
            }
        }
        _ => {}
    }
    // Targets of different shapes: at least one item, whatever the kinds say.
    if old.target != new.target && out.len() == before && old.kind == new.kind {
        out.push(Loosening::EndpointChanged);
    }
    if old_dialect != new_dialect {
        out.push(Loosening::DialectChanged);
    }
    if old.auth_method != new.auth_method || old.key_id != new.key_id {
        out.push(Loosening::AuthChanged);
    }
    if old.env_label != new.env_label {
        out.push(Loosening::EnvLabelChanged);
    }
    out
}

/// `SHA-256(LP("agettalk-profile-v1") ‖ LP(profileId) ‖ LP(kind) ‖ LP(envLabel) ‖ LP(user) ‖
/// LP(host) ‖ LP(u16be(port)) ‖ LP(database or "") ‖ LP(tunnel? 1 : 0) ‖ LP(tunnel user) ‖
/// LP(tunnel host) ‖ LP(u16be(tunnel port)) ‖ LP(tunnel authMethod) ‖ LP(tunnel keyId) ‖
/// LP(authMethod) ‖ LP(keyId or "") ‖ LP(readOnly? 1 : 0) ‖ LP(u32be(log count)) ‖ LP(log)…)`.
/// Absent tunnel fields are empty. When DB TLS trust is registered, `‖ LP("tls") ‖
/// LP(SHA-256(anchor DER)) ‖ LP(serverName or "")` follows; without it nothing follows, so
/// digests of profiles without TLS trust are unchanged. When the DB dialect is not MySQL,
/// `‖ LP("dialect") ‖ LP(dialect name)` follows; MySQL and non-DB profiles append nothing,
/// so every digest computed before dialects existed is unchanged. A PostgreSQL profile whose
/// channel binding is not the default ([`DbChannelBinding::Required`]) ends with
/// `‖ LP("channelBinding") ‖ LP("ifOffered")`; with the default nothing follows, so earlier
/// digests stay as they were. Only the Bridge computes it; the phone signs it as opaque bytes.
///
/// This form uses the default dialect (MySQL for DB); see [`profile_digest_with`].
pub fn profile_digest(id: &str, spec: &ProfileSpec) -> Result<[u8; 32], RoomError> {
    profile_digest_with(id, spec, default_dialect(spec.kind))
}

/// [`profile_digest`] with an explicit dialect.
pub fn profile_digest_with(
    id: &str,
    spec: &ProfileSpec,
    dialect: Option<DbDialect>,
) -> Result<[u8; 32], RoomError> {
    profile_digest_full(id, spec, dialect, &[])
}

/// [`profile_digest_with`] with the sensitive column patterns (L8). When there are any,
/// `‖ LP("sensitive") ‖ LP(u32be(count)) ‖ LP(pattern)…` (canonical order) follows the rest;
/// without any, nothing follows, so every earlier digest is unchanged.
pub fn profile_digest_full(
    id: &str,
    spec: &ProfileSpec,
    dialect: Option<DbDialect>,
    sensitive: &[String],
) -> Result<[u8; 32], RoomError> {
    let mut out = Vec::with_capacity(256);
    push_lp(&mut out, PROFILE_DIGEST_DOMAIN)?;
    push_lp(&mut out, id.as_bytes())?;
    push_lp(&mut out, spec.kind.as_str().as_bytes())?;
    push_lp(&mut out, spec.env_label.as_str().as_bytes())?;
    let (endpoint, database, tunnel) = match &spec.target {
        RoomTarget::Ssh(e) => (e, "", None),
        RoomTarget::Db {
            endpoint,
            database,
            tunnel,
        } => (endpoint, database.as_str(), tunnel.as_ref()),
    };
    push_lp(&mut out, endpoint.user().as_bytes())?;
    push_lp(&mut out, endpoint.host().as_bytes())?;
    push_lp(&mut out, &endpoint.port().to_be_bytes())?;
    push_lp(&mut out, database.as_bytes())?;
    match tunnel {
        Some(t) => {
            push_lp(&mut out, &[1])?;
            push_lp(&mut out, t.endpoint.user().as_bytes())?;
            push_lp(&mut out, t.endpoint.host().as_bytes())?;
            push_lp(&mut out, &t.endpoint.port().to_be_bytes())?;
            push_lp(&mut out, t.auth_method.as_str().as_bytes())?;
            push_lp(&mut out, t.key_id.as_deref().unwrap_or("").as_bytes())?;
        }
        None => {
            push_lp(&mut out, &[0])?;
            for _ in 0..5 {
                push_lp(&mut out, b"")?;
            }
        }
    }
    push_lp(&mut out, spec.auth_method.as_str().as_bytes())?;
    push_lp(&mut out, spec.key_id.as_deref().unwrap_or("").as_bytes())?;
    push_lp(&mut out, &[u8::from(spec.read_only)])?;
    let n = u32::try_from(spec.registered_logs.len()).map_err(|_| RoomError::Invalid)?;
    push_lp(&mut out, &n.to_be_bytes())?;
    for log in &spec.registered_logs {
        push_lp(&mut out, log.as_bytes())?;
    }
    if let Some(tls) = &spec.db_tls {
        push_lp(&mut out, b"tls")?;
        push_lp(&mut out, &sha256(&tls.anchor_der))?;
        push_lp(
            &mut out,
            tls.server_name.as_deref().unwrap_or("").as_bytes(),
        )?;
    }
    if let Some(d) = dialect.filter(|d| *d != DbDialect::MySql) {
        push_lp(&mut out, b"dialect")?;
        push_lp(&mut out, d.as_str().as_bytes())?;
    }
    if spec.db_channel_binding != DbChannelBinding::Required {
        push_lp(&mut out, b"channelBinding")?;
        push_lp(&mut out, spec.db_channel_binding.as_str().as_bytes())?;
    }
    if !sensitive.is_empty() {
        push_lp(&mut out, b"sensitive")?;
        let n = u32::try_from(sensitive.len()).map_err(|_| RoomError::Invalid)?;
        push_lp(&mut out, &n.to_be_bytes())?;
        for p in sensitive {
            push_lp(&mut out, p.as_bytes())?;
        }
    }
    Ok(sha256(&out))
}

/// The sensitive column rule of a profile: DB profiles only, and a canonical list
/// ([`crate::sensitive::check_patterns`]).
fn check_sensitive(kind: RoomKind, sensitive: &[String]) -> Result<(), RoomError> {
    if !sensitive.is_empty() && kind != RoomKind::Db {
        return Err(RoomError::Invalid);
    }
    crate::sensitive::check_patterns(sensitive)
}

/// Registered connection profiles of one Bridge. PC-side mutation only (see module docs).
/// `Clone` lets the daemon check a change on a copy and swap it in only once it is on disk.
#[derive(Debug, Default, Clone)]
pub struct ProfileRegistry {
    profiles: BTreeMap<String, ConnectionProfile>,
}

impl ProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn build(
        id: &str,
        spec: ProfileSpec,
        dialect: Option<DbDialect>,
        enabled: bool,
        sensitive: Vec<String>,
    ) -> Result<ConnectionProfile, RoomError> {
        check_id(id).map_err(|_| RoomError::Invalid)?;
        validate_profile(&spec, dialect)?;
        check_sensitive(spec.kind, &sensitive)?;
        let digest = profile_digest_full(id, &spec, dialect, &sensitive)?;
        Ok(ConnectionProfile {
            id: id.to_owned(),
            spec,
            dialect,
            sensitive,
            digest,
            enabled,
        })
    }

    /// PC only. Register a new profile; returns its new stable `profileId`. A DB profile gets
    /// [`DbDialect::MySql`]; use [`ProfileRegistry::create_with_dialect`] for the others.
    pub fn create(&mut self, spec: ProfileSpec) -> Result<String, RoomError> {
        let dialect = default_dialect(spec.kind);
        self.create_with_dialect(spec, dialect)
    }

    /// PC only. Register a new profile. `dialect` must be `Some` exactly for DB profiles.
    pub fn create_with_dialect(
        &mut self,
        spec: ProfileSpec,
        dialect: Option<DbDialect>,
    ) -> Result<String, RoomError> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(RoomError::RateLimited);
        }
        let id = random::id("prof-")?;
        let p = Self::build(&id, spec, dialect, true, Vec::new())?;
        self.profiles.insert(id.clone(), p);
        Ok(id)
    }

    /// PC only. Load a stored profile (daemon start). Refuses an id already present. A DB
    /// profile stored before dialects existed is MySQL.
    pub fn restore(&mut self, id: &str, spec: ProfileSpec, enabled: bool) -> Result<(), RoomError> {
        let dialect = default_dialect(spec.kind);
        self.restore_with_dialect(id, spec, dialect, enabled)
    }

    /// PC only. [`ProfileRegistry::restore`] with the stored dialect.
    pub fn restore_with_dialect(
        &mut self,
        id: &str,
        spec: ProfileSpec,
        dialect: Option<DbDialect>,
        enabled: bool,
    ) -> Result<(), RoomError> {
        self.restore_full(id, spec, dialect, enabled, Vec::new())
    }

    /// PC only. [`ProfileRegistry::restore_with_dialect`] with the stored sensitive column
    /// patterns (L8). Also the restore of an encrypted backup (L5) registers through this.
    pub fn restore_full(
        &mut self,
        id: &str,
        spec: ProfileSpec,
        dialect: Option<DbDialect>,
        enabled: bool,
        sensitive: Vec<String>,
    ) -> Result<(), RoomError> {
        if self.profiles.contains_key(id) {
            return Err(RoomError::Invalid);
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(RoomError::RateLimited);
        }
        let p = Self::build(id, spec, dialect, enabled, sensitive)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. Replace the sensitive column patterns of an enabled DB profile (L8). The
    /// digest changes (unless the list is the same), so outstanding challenges become stale.
    /// `sensitive` must be canonical ([`crate::sensitive::check_patterns`]).
    pub fn set_sensitive_columns(
        &mut self,
        id: &str,
        sensitive: Vec<String>,
    ) -> Result<(), RoomError> {
        let old = self.active(id)?;
        if old.kind() != RoomKind::Db {
            return Err(RoomError::Invalid);
        }
        let p = Self::build(id, old.spec.clone(), old.dialect, true, sensitive)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. Replace the content of an enabled profile. The kind cannot change (rooms
    /// copied it). The digest changes, so outstanding challenges become stale; the daemon
    /// should also call `ChallengeBook::invalidate_profile` and close sessions of its rooms.
    /// The dialect stays as registered.
    pub fn update(&mut self, id: &str, spec: ProfileSpec) -> Result<(), RoomError> {
        let dialect = self.active(id)?.db_dialect();
        self.update_with_dialect(id, spec, dialect)
    }

    /// PC only. [`ProfileRegistry::update`] that may also change the dialect (the digest then
    /// changes, except between "no change" and MySQL).
    pub fn update_with_dialect(
        &mut self,
        id: &str,
        spec: ProfileSpec,
        dialect: Option<DbDialect>,
    ) -> Result<(), RoomError> {
        let old = self.active(id)?;
        if old.kind() != spec.kind {
            return Err(RoomError::Invalid);
        }
        // The sensitive column patterns are not part of the spec: an update keeps them.
        let sensitive = old.sensitive.clone();
        let p = Self::build(id, spec, dialect, true, sensitive)?;
        self.profiles.insert(id.to_owned(), p);
        Ok(())
    }

    /// PC only. Disable a profile: rooms using it can no longer connect or approve. Disabling
    /// is final in this API (register a new profile instead).
    pub fn disable(&mut self, id: &str) -> Result<(), RoomError> {
        let p = self
            .profiles
            .get_mut(id)
            .ok_or(RoomError::ProfileNotFound)?;
        p.enabled = false;
        Ok(())
    }

    /// Any profile, enabled or not (PC listing).
    pub fn get(&self, id: &str) -> Option<&ConnectionProfile> {
        self.profiles.get(id)
    }

    /// An enabled profile, or `profile.not_found`. Everything that connects or approves uses
    /// this.
    pub fn active(&self, id: &str) -> Result<&ConnectionProfile, RoomError> {
        self.profiles
            .get(id)
            .filter(|p| p.enabled)
            .ok_or(RoomError::ProfileNotFound)
    }

    /// Digest of the enabled profile, `None` when missing or disabled.
    pub fn current_digest(&self, id: &str) -> Option<[u8; 32]> {
        self.active(id).ok().map(ConnectionProfile::digest)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ConnectionProfile> {
        self.profiles.values()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::room::{Endpoint, Tunnel};

    pub(crate) fn ssh_profile() -> ProfileSpec {
        ProfileSpec {
            kind: RoomKind::Ssh,
            env_label: EnvLabel::Production,
            target: RoomTarget::Ssh(Endpoint::new("support", "host.example", 22).unwrap()),
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: false,
            registered_logs: vec!["/var/log/app.log".into()],
            db_channel_binding: Default::default(),
            db_tls: None,
        }
    }

    pub(crate) fn db_profile() -> ProfileSpec {
        ProfileSpec {
            kind: RoomKind::Db,
            env_label: EnvLabel::Development,
            target: RoomTarget::Db {
                endpoint: Endpoint::new("ro", "127.0.0.1", 3306).unwrap(),
                database: "shop".into(),
                tunnel: Some(Tunnel {
                    endpoint: Endpoint::new("jump", "10.0.0.1", 22).unwrap(),
                    auth_method: AuthMethod::Key,
                    key_id: Some("key-1".into()),
                }),
            },
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: true,
            registered_logs: Vec::new(),
            db_channel_binding: Default::default(),
            db_tls: None,
        }
    }

    pub(crate) fn registry_with(specs: Vec<ProfileSpec>) -> (ProfileRegistry, Vec<String>) {
        let mut reg = ProfileRegistry::new();
        let ids = specs.into_iter().map(|s| reg.create(s).unwrap()).collect();
        (reg, ids)
    }

    fn with_host(host: &str) -> ProfileSpec {
        let mut s = ssh_profile();
        s.target = RoomTarget::Ssh(Endpoint::new("u", host, 22).unwrap());
        s
    }

    #[test]
    fn link_local_and_metadata_targets_refused_loopback_and_lan_allowed() {
        let mut reg = ProfileRegistry::new();
        for h in [
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "febf::1",
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::100.100.100.200",
            "64:ff9b::224.0.0.1",
            "::169.254.169.254",
            "::100.100.100.200",
            "fd00:ec2::254",
            "100.100.100.200",
            "224.0.0.1",
            "metadata.google.internal",
        ] {
            assert_eq!(
                reg.create(with_host(h)).unwrap_err(),
                RoomError::ProfileForbiddenTarget,
                "{h}"
            );
        }
        for h in [
            "127.0.0.1",
            "::1",
            "64:ff9b::10.0.0.5",
            "::10.0.0.5",
            "10.0.0.5",
            "192.168.1.20",
            "fd12::1",
            "nas.lan",
        ] {
            reg.create(with_host(h))
                .unwrap_or_else(|e| panic!("{h}: {e}"));
        }
        let mut db = db_profile();
        if let RoomTarget::Db { tunnel, .. } = &mut db.target {
            tunnel.as_mut().unwrap().endpoint = Endpoint::new("j", "169.254.0.9", 22).unwrap();
        }
        assert_eq!(
            reg.create(db).unwrap_err(),
            RoomError::ProfileForbiddenTarget,
            "tunnel hop checked too"
        );
    }

    #[test]
    fn registered_logs_feed_plain_query_resolution() {
        let (reg, ids) = registry_with(vec![ssh_profile()]);
        let logs = reg.active(&ids[0]).unwrap().registered_logs();
        assert_eq!(
            crate::query::registered_log("/var/log", "app.log", logs),
            Ok("/var/log/app.log")
        );
        assert_eq!(
            crate::query::registered_log("/var/log", "secure", logs),
            Err(RoomError::PermDenied)
        );
    }

    #[test]
    fn profile_rules() {
        let mut reg = ProfileRegistry::new();
        let mut s = ssh_profile();
        s.key_id = Some("k".into());
        assert!(reg.create(s).is_err(), "keyId without key auth");
        let mut s = ssh_profile();
        s.auth_method = AuthMethod::Key;
        assert!(reg.create(s).is_err(), "key auth without keyId");
        let mut s = ssh_profile();
        s.read_only = true;
        assert!(reg.create(s).is_err(), "read_only is DB only");
        let mut s = db_profile();
        s.auth_method = AuthMethod::Key;
        assert!(reg.create(s).is_err());
        let mut s = db_profile();
        s.registered_logs = vec!["/var/log/x".into()];
        assert!(reg.create(s).is_err(), "logs are SSH only");
        for bad in ["relative.log", "/var/log/../x", "/", "/var//log"] {
            let mut s = ssh_profile();
            s.registered_logs = vec![bad.into()];
            assert!(reg.create(s).is_err(), "{bad}");
        }
        let mut s = ssh_profile();
        s.registered_logs = vec!["/a".into(), "/a".into()];
        assert!(reg.create(s).is_err(), "duplicate log");
        let mut s = ssh_profile();
        s.kind = RoomKind::Ai;
        assert_eq!(reg.create(s).unwrap_err(), RoomError::NotImplemented);
    }

    #[test]
    fn db_tls_trust_rules_and_digest() {
        let base = profile_digest("p", &db_profile()).unwrap();
        let mut s = db_profile();
        s.db_tls = Some(DbTlsTrust {
            anchor_der: vec![0x30, 0x03, 1, 2, 3],
            server_name: None,
        });
        let with = profile_digest("p", &s).unwrap();
        assert_ne!(base, with, "anchor is bound");
        let mut s2 = s.clone();
        s2.db_tls.as_mut().unwrap().anchor_der[4] = 4;
        assert_ne!(profile_digest("p", &s2).unwrap(), with);
        let mut s3 = s.clone();
        s3.db_tls.as_mut().unwrap().server_name = Some("db.lan".into());
        assert_ne!(profile_digest("p", &s3).unwrap(), with);
        let mut reg = ProfileRegistry::new();
        reg.create(s3).unwrap();
        for bad in [
            DbTlsTrust {
                anchor_der: Vec::new(),
                server_name: None,
            },
            DbTlsTrust {
                anchor_der: vec![0; MAX_TLS_ANCHOR_BYTES + 1],
                server_name: None,
            },
            DbTlsTrust {
                anchor_der: vec![1],
                server_name: Some("bad name".into()),
            },
        ] {
            let mut s = db_profile();
            s.db_tls = Some(bad);
            assert!(reg.create(s).is_err());
        }
        let mut ssh = ssh_profile();
        ssh.db_tls = s.db_tls.clone();
        assert!(reg.create(ssh).is_err(), "DB only");
    }

    /// Oracle service names may be domain names and hold `$`, `#`, `-`; the other dialects
    /// keep letters, digits and `_`. The digest function is unchanged (the name is hashed as
    /// it is), so existing digests stay the same.
    #[test]
    fn oracle_service_names_may_be_dotted() {
        let with_db = |name: &str| {
            let mut s = db_profile();
            if let RoomTarget::Db { database, .. } = &mut s.target {
                *database = name.into();
            }
            s
        };
        let mut reg = ProfileRegistry::new();
        for name in [
            "pdb1.example.com",
            "SYS$USERS",
            "sales#1",
            "pdb-1.example.com",
            "FREEPDB1",
        ] {
            assert!(
                reg.create_with_dialect(with_db(name), Some(DbDialect::Oracle))
                    .is_ok(),
                "{name}"
            );
            if name != "FREEPDB1" {
                for d in [DbDialect::MySql, DbDialect::MariaDb, DbDialect::Postgres] {
                    assert_eq!(
                        reg.create_with_dialect(with_db(name), Some(d)),
                        Err(RoomError::Invalid),
                        "{name} {d:?}"
                    );
                }
            }
        }
        for name in [
            "",
            "pdb1)(HOST=x",
            "a=b",
            "a b",
            "a\"b",
            "a'b",
            "a;b",
            "p".repeat(MAX_DATABASE_BYTES + 1).as_str(),
        ] {
            assert_eq!(
                reg.create_with_dialect(with_db(name), Some(DbDialect::Oracle)),
                Err(RoomError::Invalid),
                "{name}"
            );
        }
        // The digest of a profile that was valid before is the same function of the same bytes.
        assert_eq!(
            profile_digest_with("p", &with_db("shop"), Some(DbDialect::Oracle)).unwrap(),
            profile_digest_with("p", &db_profile(), Some(DbDialect::Oracle)).unwrap()
        );
        assert_ne!(
            profile_digest_with("p", &with_db("shop.example"), Some(DbDialect::Oracle)).unwrap(),
            profile_digest_with("p", &db_profile(), Some(DbDialect::Oracle)).unwrap()
        );
    }

    #[test]
    fn db_dialect_rules_and_digest() {
        // MySQL (the default) keeps every pre-dialect digest unchanged.
        let base = profile_digest("p", &db_profile()).unwrap();
        assert_eq!(
            profile_digest_with("p", &db_profile(), Some(DbDialect::MySql)).unwrap(),
            base
        );
        let ssh = profile_digest("p", &ssh_profile()).unwrap();
        assert_eq!(profile_digest_with("p", &ssh_profile(), None).unwrap(), ssh);
        let mut seen = vec![base];
        for d in [DbDialect::MariaDb, DbDialect::Postgres, DbDialect::Oracle] {
            let x = profile_digest_with("p", &db_profile(), Some(d)).unwrap();
            assert!(!seen.contains(&x), "{d:?} is bound");
            seen.push(x);
        }
        for d in DbDialect::ALL {
            assert_eq!(DbDialect::parse(d.as_str()), Some(d));
        }
        assert_eq!(DbDialect::parse("MySQL"), None);

        let mut reg = ProfileRegistry::new();
        let id = reg.create(db_profile()).unwrap();
        assert_eq!(reg.get(&id).unwrap().db_dialect(), Some(DbDialect::MySql));
        let pg = reg
            .create_with_dialect(db_profile(), Some(DbDialect::Postgres))
            .unwrap();
        assert_eq!(
            reg.get(&pg).unwrap().db_dialect(),
            Some(DbDialect::Postgres)
        );
        // `update` keeps the dialect; `update_with_dialect` changes it and the digest.
        let d0 = reg.current_digest(&pg).unwrap();
        reg.update(&pg, db_profile()).unwrap();
        assert_eq!(
            reg.get(&pg).unwrap().db_dialect(),
            Some(DbDialect::Postgres)
        );
        assert_eq!(reg.current_digest(&pg).unwrap(), d0);
        reg.update_with_dialect(&pg, db_profile(), Some(DbDialect::Oracle))
            .unwrap();
        assert_ne!(reg.current_digest(&pg).unwrap(), d0);
        // A dialect exactly for DB profiles.
        assert_eq!(
            reg.create_with_dialect(db_profile(), None).unwrap_err(),
            RoomError::Invalid
        );
        assert_eq!(
            reg.create_with_dialect(ssh_profile(), Some(DbDialect::MySql))
                .unwrap_err(),
            RoomError::Invalid
        );
        let ssh_id = reg.create(ssh_profile()).unwrap();
        assert_eq!(reg.get(&ssh_id).unwrap().db_dialect(), None);
        reg.restore_with_dialect("prof-o", db_profile(), Some(DbDialect::Oracle), true)
            .unwrap();
        assert_eq!(
            reg.current_digest("prof-o").unwrap(),
            profile_digest_with("prof-o", &db_profile(), Some(DbDialect::Oracle)).unwrap()
        );
    }

    #[test]
    fn channel_binding_rules_and_digest() {
        // The default adds nothing to the digest; a relaxed binding is bound into it.
        let pg = Some(DbDialect::Postgres);
        let base = profile_digest_with("p", &db_profile(), pg).unwrap();
        let mut relaxed = db_profile();
        relaxed.db_channel_binding = DbChannelBinding::IfOffered;
        assert_ne!(profile_digest_with("p", &relaxed, pg).unwrap(), base);
        let mut reg = ProfileRegistry::new();
        let id = reg.create_with_dialect(relaxed.clone(), pg).unwrap();
        assert_eq!(
            reg.get(&id).unwrap().db_channel_binding(),
            DbChannelBinding::IfOffered
        );
        // PostgreSQL only.
        for dialect in [DbDialect::MySql, DbDialect::MariaDb, DbDialect::Oracle] {
            assert_eq!(
                reg.create_with_dialect(relaxed.clone(), Some(dialect)),
                Err(RoomError::Invalid)
            );
        }
        let mut ssh = ssh_profile();
        ssh.db_channel_binding = DbChannelBinding::IfOffered;
        assert_eq!(reg.create(ssh), Err(RoomError::Invalid));
        for c in [DbChannelBinding::Required, DbChannelBinding::IfOffered] {
            assert_eq!(DbChannelBinding::parse(c.as_str()), Some(c));
        }
        assert_eq!(DbChannelBinding::parse("ifoffered"), None);
    }

    #[test]
    fn sensitive_columns_rules_digest_and_update_keeps_them() {
        let my = Some(DbDialect::MySql);
        let none: Vec<String> = Vec::new();
        let cols = vec!["*token*".to_owned(), "password".to_owned()];
        // No patterns: the digest is the one from before patterns existed.
        assert_eq!(
            profile_digest_full("p", &db_profile(), my, &none).unwrap(),
            profile_digest_with("p", &db_profile(), my).unwrap()
        );
        let with = profile_digest_full("p", &db_profile(), my, &cols).unwrap();
        assert_ne!(with, profile_digest_with("p", &db_profile(), my).unwrap());

        let (mut reg, ids) = registry_with(vec![db_profile(), ssh_profile()]);
        let (db, ssh) = (&ids[0], &ids[1]);
        let before = reg.current_digest(db).unwrap();
        reg.set_sensitive_columns(db, cols.clone()).unwrap();
        assert_eq!(reg.get(db).unwrap().sensitive_columns(), cols.as_slice());
        assert_eq!(reg.current_digest(db).unwrap(), {
            let p = reg.get(db).unwrap();
            profile_digest_full(db, p.spec(), p.db_dialect(), &cols).unwrap()
        });
        assert_ne!(reg.current_digest(db).unwrap(), before);
        // An update of the spec keeps them.
        let mut spec = reg.get(db).unwrap().spec().clone();
        spec.read_only = !spec.read_only;
        reg.update(db, spec).unwrap();
        assert_eq!(reg.get(db).unwrap().sensitive_columns(), cols.as_slice());
        // Not canonical, not DB, disabled: refused, nothing changes.
        let digest = reg.current_digest(db);
        for bad in [
            vec!["password".to_owned(), "*token*".to_owned()],
            vec!["Password".to_owned()],
            vec!["*".to_owned()],
        ] {
            assert_eq!(reg.set_sensitive_columns(db, bad), Err(RoomError::Invalid));
        }
        assert_eq!(reg.current_digest(db), digest);
        assert_eq!(
            reg.set_sensitive_columns(ssh, cols.clone()),
            Err(RoomError::Invalid)
        );
        let mut reg2 = ProfileRegistry::new();
        assert_eq!(
            reg2.restore_full("p1", ssh_profile(), None, true, cols.clone()),
            Err(RoomError::Invalid)
        );
        reg2.restore_full("p2", db_profile(), my, true, cols.clone())
            .unwrap();
        assert_eq!(
            reg2.current_digest("p2").unwrap(),
            profile_digest_full("p2", &db_profile(), my, &cols).unwrap()
        );
        reg.disable(db).unwrap();
        assert_eq!(
            reg.set_sensitive_columns(db, Vec::new()),
            Err(RoomError::ProfileNotFound)
        );
    }

    #[test]
    fn update_changes_digest_and_disable_hides() {
        let (mut reg, ids) = registry_with(vec![db_profile()]);
        let id = &ids[0];
        let d0 = reg.current_digest(id).unwrap();
        assert!(id.starts_with("prof-"));
        // Every content change moves the digest: tunnel hop, readOnly, authMethod.
        let mut s = db_profile();
        if let RoomTarget::Db { tunnel, .. } = &mut s.target {
            tunnel.as_mut().unwrap().endpoint = Endpoint::new("jump", "10.0.0.2", 22).unwrap();
        }
        reg.update(id, s).unwrap();
        let d1 = reg.current_digest(id).unwrap();
        assert_ne!(d0, d1);
        let mut s = db_profile();
        s.read_only = false;
        reg.update(id, s).unwrap();
        assert_ne!(reg.current_digest(id).unwrap(), d1);
        reg.update(id, db_profile()).unwrap();
        assert_eq!(
            reg.current_digest(id).unwrap(),
            d0,
            "digest is content-only"
        );
        let mut ssh = ssh_profile();
        ssh.auth_method = AuthMethod::KeyboardInteractive;
        assert_ne!(
            profile_digest("p", &ssh).unwrap(),
            profile_digest("p", &ssh_profile()).unwrap()
        );
        assert!(reg.update(id, ssh_profile()).is_err(), "kind is fixed");
        reg.disable(id).unwrap();
        assert_eq!(reg.current_digest(id), None);
        assert_eq!(reg.active(id).unwrap_err(), RoomError::ProfileNotFound);
        assert!(reg.get(id).is_some());
        assert!(reg.update(id, db_profile()).is_err(), "disabled is final");
    }
}

#[cfg(test)]
mod loosening_tests {
    use super::tests::{db_profile, ssh_profile};
    use super::*;
    use crate::room::{Endpoint, Tunnel};

    /// The daemon's former rule, written out: the list is empty exactly when it holds.
    fn narrows_by_hand(
        old: &ProfileSpec,
        od: Option<DbDialect>,
        new: &ProfileSpec,
        nd: Option<DbDialect>,
    ) -> bool {
        let rest_same = ProfileSpec {
            read_only: old.read_only,
            registered_logs: old.registered_logs.clone(),
            db_channel_binding: old.db_channel_binding,
            ..new.clone()
        } == *old;
        rest_same
            && od == nd
            && (new.read_only || !old.read_only)
            && new
                .registered_logs
                .iter()
                .all(|l| old.registered_logs.contains(l))
            && (new.db_channel_binding == old.db_channel_binding
                || new.db_channel_binding == DbChannelBinding::Required)
    }

    #[test]
    fn each_loosening_is_named_and_narrowing_lists_nothing() {
        let tls = |der: u8, name: Option<&str>| DbTlsTrust {
            anchor_der: vec![der],
            server_name: name.map(str::to_owned),
        };
        let mut db = db_profile();
        db.db_tls = Some(tls(1, None));
        db.db_channel_binding = DbChannelBinding::Required;
        let pg = Some(DbDialect::Postgres);
        let with = |f: &dyn Fn(&mut ProfileSpec)| {
            let mut s = db.clone();
            f(&mut s);
            s
        };
        let target = |f: &dyn Fn(&mut Option<Tunnel>, &mut String, &mut Endpoint)| {
            with(&|s| {
                if let RoomTarget::Db {
                    endpoint,
                    database,
                    tunnel,
                } = &mut s.target
                {
                    f(tunnel, database, endpoint);
                }
            })
        };
        let cases: Vec<(ProfileSpec, Option<DbDialect>, Vec<Loosening>)> = vec![
            (db.clone(), pg, vec![]),
            (
                with(&|s| s.read_only = false),
                pg,
                vec![Loosening::ReadOnlyOff],
            ),
            (
                with(&|s| s.db_channel_binding = DbChannelBinding::IfOffered),
                pg,
                vec![Loosening::ChannelBindingRelaxed],
            ),
            (
                with(&|s| s.db_tls = None),
                pg,
                vec![Loosening::TlsAnchorRemoved],
            ),
            (
                with(&|s| s.db_tls = Some(tls(2, None))),
                pg,
                vec![Loosening::TlsAnchorChanged],
            ),
            (
                with(&|s| s.db_tls = Some(tls(1, Some("db.internal")))),
                pg,
                vec![Loosening::TlsServerNameChanged],
            ),
            (
                target(&|t, _, _| *t = None),
                pg,
                vec![Loosening::TunnelRemoved],
            ),
            (
                target(&|t, _, _| {
                    if let Some(t) = t {
                        t.key_id = Some("key-2".into());
                    }
                }),
                pg,
                vec![Loosening::TunnelChanged],
            ),
            (
                target(&|_, d, _| *d = "other".into()),
                pg,
                vec![Loosening::DatabaseChanged],
            ),
            (
                target(&|_, _, e| *e = Endpoint::new("rw", "127.0.0.1", 3306).unwrap()),
                pg,
                vec![Loosening::EndpointChanged],
            ),
            (
                db.clone(),
                Some(DbDialect::MySql),
                vec![Loosening::DialectChanged],
            ),
            (
                with(&|s| s.env_label = EnvLabel::Production),
                pg,
                vec![Loosening::EnvLabelChanged],
            ),
            (
                with(&|s| s.auth_method = AuthMethod::KeyboardInteractive),
                pg,
                vec![Loosening::AuthChanged],
            ),
            (ssh_profile(), None, vec![]),
        ];
        for (new, nd, expected) in cases {
            let got = loosenings(&db, pg, &new, nd);
            if new.kind == db.kind {
                assert_eq!(got, expected, "{new:?}");
            } else {
                assert!(got.contains(&Loosening::KindChanged), "{got:?}");
            }
            assert_eq!(
                got.is_empty(),
                narrows_by_hand(&db, pg, &new, nd),
                "{new:?}"
            );
        }
        // Narrowing: read-only on, logs dropped, binding back to required.
        let mut ssh = ssh_profile();
        ssh.registered_logs.push("/var/log/b.log".into());
        let fewer = ProfileSpec {
            registered_logs: vec!["/var/log/b.log".into()],
            ..ssh.clone()
        };
        assert!(loosenings(&ssh, None, &fewer, None).is_empty());
        assert_eq!(
            loosenings(&fewer, None, &ssh, None),
            vec![Loosening::LogAdded]
        );
        let relaxed = with(&|s| s.db_channel_binding = DbChannelBinding::IfOffered);
        let ro_off = with(&|s| s.read_only = false);
        assert!(loosenings(&relaxed, pg, &db, pg).is_empty());
        assert!(loosenings(&ro_off, pg, &db, pg).is_empty());
        // No tunnel before: one added.
        let bare = target(&|t, _, _| *t = None);
        assert_eq!(loosenings(&bare, pg, &db, pg), vec![Loosening::TunnelAdded]);
        let no_tls = with(&|s| s.db_tls = None);
        assert_eq!(
            loosenings(&no_tls, pg, &db, pg),
            vec![Loosening::TlsAnchorAdded]
        );
    }
}
