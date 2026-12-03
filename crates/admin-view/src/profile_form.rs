//! The profile form (SSH, and DB in each dialect: MySQL, MariaDB, PostgreSQL, Oracle) and its
//! check, **with the daemon's own rules**:
//!
//! 1. Each value as text, with the wire types (`RemoteUser`, `RemoteHost`, `DbName`, `LogPath`,
//!    `PcPath`) and the CLI's port and absolute-path rules, with the CLI's messages.
//! 2. The two shape rules that the daemon applies before `bridge-rooms` (in
//!    `bridge-daemon/src/admin/config.rs` `profile_input` and `rooms::plan_profile`): an SSH
//!    profile has no DB name and no tunnel (the form never sends them), and a TLS server name
//!    needs a TLS anchor; keeping the anchor needs one that is registered.
//! 3. Everything else with `bridge_rooms::profile::validate_spec`, the very function behind
//!    `ProfileRegistry::create_with_dialect` and `update_with_dialect`: forbidden targets
//!    (link-local, cloud metadata), DB name per dialect (an Oracle service name may hold dots),
//!    auth and key per kind, tunnel, read-only only for DB, channel binding only for PostgreSQL,
//!    normalised and distinct log paths.
//!
//! What only the daemon can check: that the chosen keys are imported, and that the TLS file
//! can be read and holds one certificate.

use bridge_admin::proto::{
    AuthMethod, Bounded, DbChannelBinding, DbDialect, DbName, Empty, EnvLabel, ErrorCode,
    InstanceId, LogPath, PROFILE_LOGS_MAX, PathRef, ProfileId, ProfileKind, ProfileSpec,
    ProfileView, RemoteHost, RemoteUser, SshKeyId, TlsAnchor, TunnelSpec,
};
use bridge_rooms::RoomError;
use bridge_rooms::profile as rooms;
pub use bridge_rooms::profile::Loosening;
use bridge_rooms::room;

use crate::config::pc_path;
use crate::text;

/// Which input a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    User,
    Host,
    Port,
    Database,
    TunnelUser,
    TunnelHost,
    TunnelPort,
    Logs,
    TlsPath,
    TlsName,
    /// The profile as a whole: `bridge-rooms` or the daemon's shape rules refused it.
    Profile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormProblem {
    pub field: Field,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsChoice {
    None,
    /// Update only: the anchor that is registered now.
    Keep,
    /// A DER or PEM certificate file on this PC, read by the daemon.
    Path,
}

/// What the owner types. Editing it changes nothing; only a confirmed dialog does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileForm {
    /// `Some` when it edits a registered profile, whose kind can't change.
    pub update: Option<ProfileId>,
    pub kind: ProfileKind,
    pub dialect: DbDialect,
    pub env: EnvLabel,
    pub user: String,
    pub host: String,
    pub port: String,
    /// DB name; for Oracle, the service name.
    pub database: String,
    pub auth: AuthMethod,
    pub key_id: Option<SshKeyId>,
    pub read_only: bool,
    pub tunnel: bool,
    pub tunnel_user: String,
    pub tunnel_host: String,
    pub tunnel_port: String,
    pub tunnel_auth: AuthMethod,
    pub tunnel_key_id: Option<SshKeyId>,
    /// SSH: registered log files, one absolute path per line.
    pub logs: String,
    pub tls: TlsChoice,
    pub tls_path: String,
    pub tls_server_name: String,
    /// PostgreSQL only. `required` is the default.
    pub channel_binding: DbChannelBinding,
    /// The registered profile has a TLS anchor, which can be kept.
    pub has_anchor: bool,
    /// Update only: the profile as listed, to show what changes and what loosens.
    pub original: Option<ProfileView>,
    /// Update only: the daemon run whose list showed `original`. A dialog for another run is
    /// never opened.
    pub listed_in: Option<InstanceId>,
}

/// The usual port of a kind and dialect, to start with.
pub fn default_port(kind: ProfileKind, dialect: DbDialect) -> u16 {
    match (kind, dialect) {
        (ProfileKind::Ssh, _) => 22,
        (ProfileKind::Db, DbDialect::Mysql | DbDialect::Mariadb) => 3306,
        (ProfileKind::Db, DbDialect::Postgres) => 5432,
        (ProfileKind::Db, DbDialect::Oracle) => 1521,
    }
}

impl ProfileForm {
    /// An empty form for a new profile.
    pub fn new(kind: ProfileKind, dialect: DbDialect) -> Self {
        ProfileForm {
            update: None,
            kind,
            dialect,
            env: EnvLabel::Dev,
            user: String::new(),
            host: String::new(),
            port: default_port(kind, dialect).to_string(),
            database: String::new(),
            auth: AuthMethod::Password,
            key_id: None,
            read_only: false,
            tunnel: false,
            tunnel_user: String::new(),
            tunnel_host: String::new(),
            tunnel_port: "22".to_owned(),
            tunnel_auth: AuthMethod::Password,
            tunnel_key_id: None,
            logs: String::new(),
            tls: TlsChoice::None,
            tls_path: String::new(),
            tls_server_name: String::new(),
            channel_binding: DbChannelBinding::Required,
            has_anchor: false,
            original: None,
            listed_in: None,
        }
    }

    /// A form with a registered profile's values, to update it. Its TLS anchor is kept unless
    /// the owner picks another.
    pub fn edit(view: &ProfileView, listed_in: Option<InstanceId>) -> Self {
        let tunnel = view.tunnel.as_ref();
        ProfileForm {
            update: Some(view.profile_id.clone()),
            kind: view.kind,
            dialect: view.dialect.unwrap_or(DbDialect::Mysql),
            env: view.env_label,
            user: view.user.as_str().to_owned(),
            host: view.host.as_str().to_owned(),
            port: view.port.to_string(),
            database: view
                .database
                .as_ref()
                .map_or(String::new(), |d| d.as_str().to_owned()),
            auth: view.auth_method,
            key_id: view.key_id.clone(),
            read_only: view.read_only,
            tunnel: tunnel.is_some(),
            tunnel_user: tunnel.map_or(String::new(), |t| t.user.as_str().to_owned()),
            tunnel_host: tunnel.map_or(String::new(), |t| t.host.as_str().to_owned()),
            tunnel_port: tunnel.map_or("22".to_owned(), |t| t.port.to_string()),
            tunnel_auth: tunnel.map_or(AuthMethod::Password, |t| t.auth_method),
            tunnel_key_id: tunnel.and_then(|t| t.key_id.clone()),
            logs: view
                .logs
                .as_slice()
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            tls: if view.tls_anchor_sha256.is_some() {
                TlsChoice::Keep
            } else {
                TlsChoice::None
            },
            tls_path: String::new(),
            tls_server_name: view
                .tls_server_name
                .as_ref()
                .map_or(String::new(), |h| h.as_str().to_owned()),
            channel_binding: view.channel_binding.unwrap_or(DbChannelBinding::Required),
            has_anchor: view.tls_anchor_sha256.is_some(),
            original: Some(view.clone()),
            listed_in,
        }
    }

    /// The spec to send, or every problem. `Ok` only for what the daemon would register (up to
    /// the checks that need its records or the file: see the module docs).
    pub fn validate(&self) -> Result<ProfileSpec, Vec<FormProblem>> {
        let mut problems = Vec::new();
        let mut problem = |field, text| problems.push(FormProblem { field, text });
        let db = self.kind == ProfileKind::Db;

        let user = RemoteUser::new(self.user.as_str())
            .map_err(|_| problem(Field::User, text::bad_user(&self.user)))
            .ok();
        let host = RemoteHost::new(self.host.as_str())
            .map_err(|_| problem(Field::Host, text::bad_host(&self.host)))
            .ok();
        let port =
            parse_port(&self.port).ok_or_else(|| problem(Field::Port, text::bad_port(&self.port)));
        let database = if db {
            DbName::new(self.database.as_str())
                .map(Some)
                .map_err(|_| problem(Field::Database, text::bad_database(&self.database)))
        } else {
            Ok(None)
        };
        let tunnel = if db && self.tunnel {
            let user = RemoteUser::new(self.tunnel_user.as_str())
                .map_err(|_| problem(Field::TunnelUser, text::bad_user(&self.tunnel_user)))
                .ok();
            let host = RemoteHost::new(self.tunnel_host.as_str())
                .map_err(|_| problem(Field::TunnelHost, text::bad_host(&self.tunnel_host)))
                .ok();
            let port = parse_port(&self.tunnel_port)
                .ok_or_else(|| problem(Field::TunnelPort, text::bad_port(&self.tunnel_port)))
                .ok();
            match (user, host, port) {
                (Some(user), Some(host), Some(port)) => Ok(Some(TunnelSpec {
                    user,
                    host,
                    port,
                    auth_method: self.tunnel_auth,
                    key_id: key_for(self.tunnel_auth, &self.tunnel_key_id),
                })),
                _ => Err(()),
            }
        } else {
            Ok(None)
        };
        let mut logs = Vec::new();
        if !db {
            for line in self.logs.lines().filter(|l| !l.is_empty()) {
                match LogPath::new(line) {
                    Ok(path) => logs.push(path),
                    Err(_) => problem(Field::Logs, text::bad_log(line)),
                }
            }
        }
        let logs = Bounded::<_, PROFILE_LOGS_MAX>::new(logs)
            .map_err(|_| problem(Field::Logs, text::TOO_MANY_LOGS.to_owned()))
            .ok();
        let tls_anchor = match (db, self.tls) {
            (false, _) | (true, TlsChoice::None) => Some(TlsAnchor::None(Empty {})),
            (true, TlsChoice::Keep) if self.update.is_none() => {
                problem(Field::TlsPath, text::KEEP_TLS_UPDATE_ONLY.to_owned());
                None
            }
            (true, TlsChoice::Keep) => Some(TlsAnchor::Keep(Empty {})),
            (true, TlsChoice::Path) => match pc_path(&self.tls_path) {
                Ok(path) => Some(TlsAnchor::Path(PathRef { path })),
                Err(e) => {
                    problem(Field::TlsPath, e);
                    None
                }
            },
        };
        let tls_server_name = match (db, self.tls_server_name.as_str()) {
            (false, _) | (true, "") => Ok(None),
            (true, name) => RemoteHost::new(name)
                .map(Some)
                .map_err(|_| problem(Field::TlsName, text::bad_host(name))),
        };
        let (
            Some(user),
            Some(host),
            Ok(port),
            Ok(database),
            Ok(tunnel),
            Some(logs),
            Some(tls_anchor),
            Ok(tls_server_name),
        ) = (
            user,
            host,
            port,
            database,
            tunnel,
            logs,
            tls_anchor,
            tls_server_name,
        )
        else {
            return Err(problems);
        };
        let spec = ProfileSpec {
            kind: self.kind,
            env_label: self.env,
            user,
            host,
            port,
            database,
            dialect: db.then_some(self.dialect),
            auth_method: self.auth,
            key_id: key_for(self.auth, &self.key_id),
            read_only: self.read_only,
            tunnel,
            logs,
            tls_anchor,
            tls_server_name,
            channel_binding: (db && self.dialect == DbDialect::Postgres)
                .then_some(self.channel_binding),
        };
        if let Err(e) = daemon_rules(&spec, self.has_anchor) {
            problems.push(FormProblem {
                field: Field::Profile,
                text: text::error_code(e).to_owned(),
            });
            return Err(problems);
        }
        Ok(spec)
    }
}

/// A key only with key authentication; the choice is kept in the form while another method is
/// picked, but never sent with it.
fn key_for(auth: AuthMethod, key: &Option<SshKeyId>) -> Option<SshKeyId> {
    match auth {
        AuthMethod::Key => key.clone(),
        AuthMethod::Password | AuthMethod::KeyboardInteractive => None,
    }
}

/// The CLI's port rule: 1 to 65535, digits only.
fn parse_port(text: &str) -> Option<u16> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits
        .then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|p| *p != 0)
}

/// The daemon's check of a wire spec, in its order: the shape (`profile_input`), the TLS input
/// (`plan_profile`), then `bridge-rooms`. The anchor bytes are the daemon's to read: a
/// placeholder of one byte stands in for them here, which `bridge-rooms` accepts like any
/// anchor that fits.
fn daemon_rules(w: &ProfileSpec, has_anchor: bool) -> Result<(), ErrorCode> {
    let server_name = w.tls_server_name.as_ref().map(|h| h.as_str().to_owned());
    let db_tls = match &w.tls_anchor {
        TlsAnchor::None(_) if server_name.is_some() => return Err(ErrorCode::InvalidProfile),
        TlsAnchor::None(_) => None,
        TlsAnchor::Keep(_) if !has_anchor => return Err(ErrorCode::InvalidProfile),
        TlsAnchor::Keep(_) | TlsAnchor::Path(_) => Some(rooms::DbTlsTrust {
            anchor_der: vec![0x30],
            server_name,
        }),
    };
    let (spec, dialect) = rooms_spec(w, db_tls)?;
    rooms::validate_spec(&spec, dialect).map_err(|e| match e {
        RoomError::ProfileForbiddenTarget => ErrorCode::ForbiddenTarget,
        _ => ErrorCode::InvalidProfile,
    })
}

/// A wire spec as `bridge-rooms` types, as the daemon's `profile_input` makes it, with the TLS
/// trust given.
fn rooms_spec(
    w: &ProfileSpec,
    db_tls: Option<rooms::DbTlsTrust>,
) -> Result<(rooms::ProfileSpec, Option<rooms::DbDialect>), ErrorCode> {
    let invalid = |_| ErrorCode::InvalidProfile;
    let endpoint =
        room::Endpoint::new(w.user.as_str(), w.host.as_str(), w.port).map_err(invalid)?;
    let (kind, target) = match (w.kind, &w.database) {
        (ProfileKind::Ssh, None) if w.tunnel.is_none() => {
            (room::RoomKind::Ssh, room::RoomTarget::Ssh(endpoint))
        }
        (ProfileKind::Db, Some(db)) => {
            let tunnel = match &w.tunnel {
                None => None,
                Some(t) => Some(room::Tunnel {
                    endpoint: room::Endpoint::new(t.user.as_str(), t.host.as_str(), t.port)
                        .map_err(invalid)?,
                    auth_method: room_auth(t.auth_method),
                    key_id: t.key_id.as_ref().map(|k| k.as_str().to_owned()),
                }),
            };
            (
                room::RoomKind::Db,
                room::RoomTarget::Db {
                    endpoint,
                    database: db.as_str().to_owned(),
                    tunnel,
                },
            )
        }
        _ => return Err(ErrorCode::InvalidProfile),
    };
    let spec = rooms::ProfileSpec {
        kind,
        env_label: match w.env_label {
            EnvLabel::Prod => room::EnvLabel::Production,
            EnvLabel::Dev => room::EnvLabel::Development,
        },
        target,
        auth_method: room_auth(w.auth_method),
        key_id: w.key_id.as_ref().map(|k| k.as_str().to_owned()),
        read_only: w.read_only,
        registered_logs: w
            .logs
            .as_slice()
            .iter()
            .map(|l| l.as_str().to_owned())
            .collect(),
        db_tls,
        db_channel_binding: match w.channel_binding {
            None | Some(DbChannelBinding::Required) => rooms::DbChannelBinding::Required,
            Some(DbChannelBinding::IfOffered) => rooms::DbChannelBinding::IfOffered,
        },
    };
    let dialect = w.dialect.map(|d| match d {
        DbDialect::Mysql => rooms::DbDialect::MySql,
        DbDialect::Mariadb => rooms::DbDialect::MariaDb,
        DbDialect::Postgres => rooms::DbDialect::Postgres,
        DbDialect::Oracle => rooms::DbDialect::Oracle,
    });
    Ok((spec, dialect))
}

/// What an update of `old` (as listed) to `new` loosens, by **the daemon's own rule**
/// (`bridge_rooms::profile::loosenings`). `None`: it can't be told (the listed profile or the
/// new spec doesn't convert), which the PC tools treat as loosening.
///
/// The anchor's bytes are only on the daemon: the listed SHA-256 stands in for the old ones and
/// for a kept one, and a new file always counts as another anchor. So a new file with the same
/// certificate is shown as a change here, while the daemon sees none (the safe side).
pub fn update_loosenings(old: &ProfileView, new: &ProfileSpec) -> Option<Vec<Loosening>> {
    let old_anchor = old
        .tls_anchor_sha256
        .as_ref()
        .map(|h| h.as_str().as_bytes().to_vec());
    let name = |n: &Option<RemoteHost>| n.as_ref().map(|h| h.as_str().to_owned());
    let old_tls = old_anchor.clone().map(|anchor_der| rooms::DbTlsTrust {
        anchor_der,
        server_name: name(&old.tls_server_name),
    });
    let as_spec = ProfileSpec {
        kind: old.kind,
        env_label: old.env_label,
        user: old.user.clone(),
        host: old.host.clone(),
        port: old.port,
        database: old.database.clone(),
        dialect: old.dialect,
        auth_method: old.auth_method,
        key_id: old.key_id.clone(),
        read_only: old.read_only,
        tunnel: old.tunnel.clone(),
        logs: old.logs.clone(),
        tls_anchor: TlsAnchor::None(Empty {}),
        tls_server_name: old.tls_server_name.clone(),
        channel_binding: old.channel_binding,
    };
    let (o, od) = rooms_spec(&as_spec, old_tls).ok()?;
    let new_tls = match &new.tls_anchor {
        TlsAnchor::None(_) => None,
        TlsAnchor::Keep(_) => Some(rooms::DbTlsTrust {
            anchor_der: old_anchor?,
            server_name: name(&new.tls_server_name),
        }),
        TlsAnchor::Path(p) => Some(rooms::DbTlsTrust {
            anchor_der: format!("file:{}", p.path.as_str()).into_bytes(),
            server_name: name(&new.tls_server_name),
        }),
    };
    let (n, nd) = rooms_spec(new, new_tls).ok()?;
    Some(rooms::loosenings(&o, od, &n, nd))
}

fn room_auth(a: AuthMethod) -> room::AuthMethod {
    match a {
        AuthMethod::Password => room::AuthMethod::Password,
        AuthMethod::KeyboardInteractive => room::AuthMethod::KeyboardInteractive,
        AuthMethod::Key => room::AuthMethod::Key,
    }
}
