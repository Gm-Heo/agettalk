//! The SSH/DB configuration commands of the admin channel (S5-1): wire values to and from the
//! daemon's room state (`crate::rooms`). Reads answer from memory. Changes go through
//! [`BridgeHandle::config_change`] and are answered once they are on disk, or refused; every
//! refusal here is one that the rule table (`bridge_admin::proto::config_error_rule`) lists as
//! "started nothing", except `configSaveUnknown` and `internal`.

use std::path::PathBuf;
use std::time::Duration;

use bridge_admin::proto::{
    AlgorithmName, ApprovalKeyRef, ApprovalKeyStatus, ApprovalKeyView, ApprovalKeysPage,
    AuthMethod as WireAuth, Bounded, CommandResult, ConfigDone, ConfigSave, ConfigSaved,
    DbChannelBinding as WireBinding, DbDialect as WireDialect, DbName, DeviceId, DisplayName,
    EndpointRef, EnvLabel as WireEnv, ErrorBody, ErrorCode, Fingerprint, HostKeyView, HostKeysPage,
    LogPath, NotStarted, NotStartedReason, OkResult, PROFILES_PAGE_MAX, ProfileId, ProfileKind,
    ProfileRef, ProfileSpec as WireSpec, ProfileView, ProfilesList, ProfilesPage, RemoteHost,
    RemoteUser, RoomId, RoomRef, RoomView, RoomsPage, Sha256Hex, SshFingerprint, SshKeyId,
    SshKeyRef, SshKeyView, SshKeysPage, TlsAnchor, TunnelSpec, UnixTime,
};
use bridge_rooms::profile::{DbChannelBinding, DbDialect, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use bridge_storage::rooms::{HostKeyRecord, ProfileRecord};

use super::map::internal;
use crate::bridge::BridgeHandle;
use crate::rooms::{
    ChangeDone, ChangeError, ChangeOutcome, ChangeRequest, ProfileInput, SshKeyMeta, TlsInput,
    record_of, sha256_text,
};

/// How long a change is waited for. It goes on after that; the answer is then
/// `configSaveUnknown`.
pub(super) const CHANGE_LIMIT: Duration = Duration::from_secs(10);

fn error(code: ErrorCode) -> CommandResult {
    CommandResult::Error(ErrorBody { code })
}

// ------------------------------------------------------------------ reads

pub(super) fn profiles(bridge: &BridgeHandle, list: &ProfilesList) -> CommandResult {
    let Some(g) = bridge.rooms().lock() else {
        return internal();
    };
    let after = list.after.as_ref().map(ProfileId::as_str);
    let mut all = g
        .profiles()
        .iter()
        .filter(|p| after.is_none_or(|a| p.id() > a));
    let mut items = Vec::new();
    let mut omitted = 0u32;
    let mut last = None;
    for p in all.by_ref().take(list.limit.get()) {
        match profile_view(&record_of(p)) {
            Some(view) => items.push(view),
            None => omitted += 1,
        }
        last = Some(p.id().to_owned());
    }
    let more = all.next().is_some();
    let next_after = match (more, last) {
        (true, Some(id)) => match ProfileId::new(id) {
            Ok(id) => Some(id),
            Err(_) => return internal(),
        },
        _ => None,
    };
    match Bounded::<_, PROFILES_PAGE_MAX>::new(items) {
        Ok(items) => CommandResult::Ok(OkResult::Profiles(ProfilesPage {
            items,
            omitted,
            next_after,
        })),
        Err(_) => internal(),
    }
}

pub(super) fn ssh_keys(bridge: &BridgeHandle) -> CommandResult {
    let Some(g) = bridge.rooms().lock() else {
        return internal();
    };
    let (mut items, mut omitted) = (Vec::new(), 0u32);
    for meta in g.ssh_keys() {
        match ssh_key_view(&meta) {
            Some(v) => items.push(v),
            None => omitted += 1,
        }
    }
    match Bounded::new(items) {
        Ok(items) => CommandResult::Ok(OkResult::SshKeys(SshKeysPage { items, omitted })),
        Err(_) => internal(),
    }
}

pub(super) fn host_keys(bridge: &BridgeHandle) -> CommandResult {
    let Some(g) = bridge.rooms().lock() else {
        return internal();
    };
    let (mut trusted, mut pending, mut omitted) = (Vec::new(), Vec::new(), 0u32);
    for k in g.records().host_keys.values() {
        match (host_key_view(k), k.trusted) {
            (Some(v), true) => trusted.push(v),
            (Some(v), false) => pending.push(v),
            (None, _) => omitted += 1,
        }
    }
    match (Bounded::new(trusted), Bounded::new(pending)) {
        (Ok(trusted), Ok(pending)) => CommandResult::Ok(OkResult::HostKeys(HostKeysPage {
            trusted,
            pending,
            omitted,
        })),
        _ => internal(),
    }
}

pub(super) fn approval_keys(bridge: &BridgeHandle) -> CommandResult {
    let Some(mut g) = bridge.rooms().lock() else {
        return internal();
    };
    // Pending keys past their time are not listed (nor approvable); see `PENDING_APPROVAL_TTL`.
    g.purge_expired_pending(time::OffsetDateTime::now_utc());
    let (mut items, mut omitted) = (Vec::new(), 0u32);
    for k in g.records().approval_keys.values() {
        let view = (|| {
            let key = bridge_rooms::challenge::ApprovalPublicKey::from_spki_der(&k.spki).ok()?;
            Some(ApprovalKeyView {
                device_id: DeviceId::parse(&k.device_id).ok()?,
                key_fingerprint: Fingerprint::new(key.fingerprint()).ok()?,
                status: match k.state {
                    bridge_storage::rooms::ApprovalKeyState::Pending => ApprovalKeyStatus::Pending,
                    bridge_storage::rooms::ApprovalKeyState::Approved => {
                        ApprovalKeyStatus::Approved
                    }
                },
                enrolled_at: time::OffsetDateTime::parse(
                    &k.enrolled_at,
                    &time::format_description::well_known::Rfc3339,
                )
                .map_or(UnixTime::from_seconds(-1), |t| {
                    UnixTime::from_seconds(t.unix_timestamp())
                }),
            })
        })();
        match view {
            Some(v) => items.push(v),
            None => omitted += 1,
        }
    }
    match Bounded::new(items) {
        Ok(items) => CommandResult::Ok(OkResult::ApprovalKeys(ApprovalKeysPage { items, omitted })),
        Err(_) => internal(),
    }
}

/// The rooms that phones made (S5-2). A room whose values can't be sent is counted in `omitted`.
pub(super) fn rooms(bridge: &BridgeHandle) -> CommandResult {
    let Some(g) = bridge.rooms().lock() else {
        return internal();
    };
    let (mut items, mut omitted) = (Vec::new(), 0u32);
    for (id, (room, _)) in g.rooms() {
        let view = (|| {
            Some(RoomView {
                room_id: RoomId::new(id.clone()).ok()?,
                name: DisplayName::new(room.name()).ok()?,
                kind: match room.kind() {
                    RoomKind::Ssh => ProfileKind::Ssh,
                    RoomKind::Db => ProfileKind::Db,
                    RoomKind::Ai => return None,
                },
                profile_id: ProfileId::new(room.profile_id().to_owned()).ok()?,
                creator_device_id: DeviceId::parse(room.creator_device_id()).ok()?,
                session: g.sessions.contains_key(id),
            })
        })();
        match view {
            Some(v) => items.push(v),
            None => omitted += 1,
        }
    }
    match Bounded::new(items) {
        Ok(items) => CommandResult::Ok(OkResult::Rooms(RoomsPage { items, omitted })),
        Err(_) => internal(),
    }
}

fn opt<T>(v: Option<&str>, f: impl FnOnce(String) -> Option<T>) -> Option<Option<T>> {
    match v {
        None => Some(None),
        Some(s) => f(s.to_owned()).map(Some),
    }
}

fn profile_view(r: &ProfileRecord) -> Option<ProfileView> {
    let kind = match r.kind.as_str() {
        "ssh" => ProfileKind::Ssh,
        "db" => ProfileKind::Db,
        _ => return None,
    };
    let env_label = match r.env_label.as_str() {
        "prod" => WireEnv::Prod,
        "dev" => WireEnv::Dev,
        _ => return None,
    };
    let tunnel = match &r.tunnel {
        None => None,
        Some(t) => Some(TunnelSpec {
            user: RemoteUser::new(t.user.clone()).ok()?,
            host: RemoteHost::new(t.host.clone()).ok()?,
            port: t.port,
            auth_method: wire_auth(&t.auth_method)?,
            key_id: opt(t.key_id.as_deref(), |s| SshKeyId::new(s).ok())?,
        }),
    };
    let logs = r
        .registered_logs
        .iter()
        .map(|l| LogPath::new(l.clone()).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(ProfileView {
        profile_id: ProfileId::new(r.profile_id.clone()).ok()?,
        kind,
        env_label,
        user: RemoteUser::new(r.user.clone()).ok()?,
        host: RemoteHost::new(r.host.clone()).ok()?,
        port: r.port,
        database: opt(r.database.as_deref(), |s| DbName::new(s).ok())?,
        dialect: opt(r.dialect.as_deref(), |s| wire_dialect(&s))?,
        auth_method: wire_auth(&r.auth_method)?,
        key_id: opt(r.key_id.as_deref(), |s| SshKeyId::new(s).ok())?,
        read_only: r.read_only,
        tunnel,
        logs: Bounded::new(logs).ok()?,
        tls_anchor_sha256: match &r.db_tls {
            None => None,
            Some(t) => Some(Sha256Hex::new(sha256_text(&t.anchor_der)).ok()?),
        },
        tls_server_name: opt(
            r.db_tls.as_ref().and_then(|t| t.server_name.as_deref()),
            |s| RemoteHost::new(s).ok(),
        )?,
        channel_binding: match (r.dialect.as_deref(), r.db_channel_binding.as_deref()) {
            (Some("postgres"), None) => Some(WireBinding::Required),
            (Some("postgres"), Some("ifOffered")) => Some(WireBinding::IfOffered),
            (_, None) => None,
            _ => return None,
        },
        enabled: r.enabled,
        digest: Sha256Hex::new(format!(
            "sha256:{}",
            r.digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ))
        .ok()?,
    })
}

fn wire_auth(s: &str) -> Option<WireAuth> {
    match s {
        "password" => Some(WireAuth::Password),
        "keyboard-interactive" => Some(WireAuth::KeyboardInteractive),
        "key" => Some(WireAuth::Key),
        _ => None,
    }
}

fn wire_dialect(s: &str) -> Option<WireDialect> {
    match DbDialect::parse(s)? {
        DbDialect::MySql => Some(WireDialect::Mysql),
        DbDialect::MariaDb => Some(WireDialect::Mariadb),
        DbDialect::Postgres => Some(WireDialect::Postgres),
        DbDialect::Oracle => Some(WireDialect::Oracle),
    }
}

fn ssh_key_view(m: &SshKeyMeta) -> Option<SshKeyView> {
    Some(SshKeyView {
        key_id: SshKeyId::new(m.key_id.clone()).ok()?,
        name: DisplayName::new(m.name.clone()).ok()?,
        algorithm: AlgorithmName::new(m.algorithm.clone()).ok()?,
        fingerprint: SshFingerprint::new(m.fingerprint.clone()).ok()?,
        cipher: AlgorithmName::new(m.cipher.clone()).ok()?,
        imported_at: m.imported_at.map_or(UnixTime::from_seconds(-1), |t| {
            UnixTime::from_seconds(t.unix_timestamp())
        }),
        in_use: m.in_use,
    })
}

fn host_key_view(k: &HostKeyRecord) -> Option<HostKeyView> {
    Some(HostKeyView {
        host: RemoteHost::new(k.host.clone()).ok()?,
        port: k.port,
        algorithm: AlgorithmName::new(k.algorithm.clone()).ok()?,
        fingerprint: SshFingerprint::new(k.fingerprint.clone()).ok()?,
    })
}

// ------------------------------------------------------------------ changes

fn room_auth(a: WireAuth) -> AuthMethod {
    match a {
        WireAuth::Password => AuthMethod::Password,
        WireAuth::KeyboardInteractive => AuthMethod::KeyboardInteractive,
        WireAuth::Key => AuthMethod::Key,
    }
}

/// The wire spec as the daemon's input. `Err`: it breaks a rule that `bridge-rooms` checks.
pub(super) fn profile_input(w: &WireSpec) -> Result<ProfileInput, ChangeError> {
    let bad = |_| ChangeError::InvalidProfile;
    let endpoint = Endpoint::new(w.user.as_str(), w.host.as_str(), w.port).map_err(bad)?;
    let (kind, target) = match (w.kind, &w.database) {
        (ProfileKind::Ssh, None) if w.tunnel.is_none() => {
            (RoomKind::Ssh, RoomTarget::Ssh(endpoint))
        }
        (ProfileKind::Db, Some(db)) => {
            let tunnel = match &w.tunnel {
                None => None,
                Some(t) => Some(Tunnel {
                    endpoint: Endpoint::new(t.user.as_str(), t.host.as_str(), t.port)
                        .map_err(bad)?,
                    auth_method: room_auth(t.auth_method),
                    key_id: t.key_id.as_ref().map(|k| k.as_str().to_owned()),
                }),
            };
            (
                RoomKind::Db,
                RoomTarget::Db {
                    endpoint,
                    database: db.as_str().to_owned(),
                    tunnel,
                },
            )
        }
        _ => return Err(ChangeError::InvalidProfile),
    };
    let dialect = w.dialect.map(|d| match d {
        WireDialect::Mysql => DbDialect::MySql,
        WireDialect::Mariadb => DbDialect::MariaDb,
        WireDialect::Postgres => DbDialect::Postgres,
        WireDialect::Oracle => DbDialect::Oracle,
    });
    let tls = match &w.tls_anchor {
        TlsAnchor::None(_) => TlsInput::None,
        TlsAnchor::Keep(_) => TlsInput::Keep,
        TlsAnchor::Path(p) => TlsInput::File(PathBuf::from(p.path.as_str())),
    };
    Ok(ProfileInput {
        spec: ProfileSpec {
            kind,
            env_label: match w.env_label {
                WireEnv::Prod => EnvLabel::Production,
                WireEnv::Dev => EnvLabel::Development,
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
            db_tls: None,
            db_channel_binding: match w.channel_binding {
                None | Some(WireBinding::Required) => DbChannelBinding::Required,
                Some(WireBinding::IfOffered) => DbChannelBinding::IfOffered,
            },
        },
        dialect,
        tls,
        tls_server_name: w.tls_server_name.as_ref().map(|h| h.as_str().to_owned()),
    })
}

/// A refused or failed change as its wire result.
pub(super) fn change_error(e: &ChangeError) -> CommandResult {
    let code = match e {
        ChangeError::InvalidProfile => ErrorCode::InvalidProfile,
        ChangeError::ForbiddenTarget => ErrorCode::ForbiddenTarget,
        ChangeError::NotFound => ErrorCode::ItemNotFound,
        ChangeError::FileUnreadable => ErrorCode::FileUnreadable,
        ChangeError::KeyNotEncrypted => ErrorCode::KeyNotEncrypted,
        ChangeError::KeyUnsupported => ErrorCode::KeyUnsupported,
        ChangeError::KeyInUse => ErrorCode::KeyInUse,
        ChangeError::AlreadyExists => ErrorCode::AlreadyExists,
        ChangeError::TooMany => ErrorCode::TooMany,
        ChangeError::NotPending => ErrorCode::NotPending,
        ChangeError::FingerprintMismatch => ErrorCode::FingerprintMismatch,
        ChangeError::CodeMismatch => ErrorCode::CodeMismatch,
        ChangeError::Locked => ErrorCode::ConfigLocked,
        ChangeError::ShuttingDown => ErrorCode::ShuttingDown,
        ChangeError::Busy => {
            return CommandResult::NotStarted(NotStarted {
                reason: NotStartedReason::TooManyOperations,
            });
        }
        ChangeError::NotSaved(_) => ErrorCode::ConfigNotSaved,
        ChangeError::SaveUnknown(_) => ErrorCode::ConfigSaveUnknown,
        ChangeError::Internal => return internal(),
    };
    error(code)
}

/// A change that is on disk, as its wire result. `internal` if a value can't be sent (it is in
/// effect anyway, and `internal` says nothing about that).
pub(super) fn change_done(done: &ChangeDone) -> CommandResult {
    let profile = |id: &str| {
        ProfileId::new(id.to_owned())
            .ok()
            .map(|profile_id| ProfileRef { profile_id })
    };
    let approval = |device: &str, fp: &str| {
        Some(ApprovalKeyRef {
            device_id: DeviceId::parse(device).ok()?,
            key_fingerprint: Fingerprint::new(fp.to_owned()).ok()?,
        })
    };
    let change = match &done.outcome {
        ChangeOutcome::ProfileCreated(id) => profile(id).map(ConfigDone::ProfileCreated),
        ChangeOutcome::ProfileUpdated(id) => profile(id).map(ConfigDone::ProfileUpdated),
        ChangeOutcome::ProfileDisabled(id) => profile(id).map(ConfigDone::ProfileDisabled),
        ChangeOutcome::SshKeyImported(meta) => ssh_key_view(meta).map(ConfigDone::SshKeyImported),
        ChangeOutcome::SshKeyRemoved(id) => SshKeyId::new(id.clone())
            .ok()
            .map(|key_id| ConfigDone::SshKeyRemoved(SshKeyRef { key_id })),
        ChangeOutcome::HostKeyApproved(k) => host_key_view(k).map(ConfigDone::HostKeyApproved),
        ChangeOutcome::HostKeyForgotten { host, port } => RemoteHost::new(host.clone())
            .ok()
            .map(|host| ConfigDone::HostKeyForgotten(EndpointRef { host, port: *port })),
        ChangeOutcome::ApprovalKeyApproved {
            device_id,
            key_fingerprint,
        } => approval(device_id, key_fingerprint).map(ConfigDone::ApprovalKeyApproved),
        ChangeOutcome::ApprovalKeyRevoked {
            device_id,
            key_fingerprint,
        } => approval(device_id, key_fingerprint).map(ConfigDone::ApprovalKeyRevoked),
        ChangeOutcome::RoomDeleted(id) => RoomId::new(id.clone())
            .ok()
            .map(|room_id| ConfigDone::RoomRemoved(RoomRef { room_id })),
        // Never from the admin channel.
        ChangeOutcome::ApprovalKeyEnrolled { .. } | ChangeOutcome::RoomCreated(_) => None,
    };
    let Some(change) = change else {
        return internal();
    };
    let save = if done.protection_behind {
        ConfigSave::SavedRollbackProtectionBehind
    } else {
        ConfigSave::Saved
    };
    CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved { change, save }))
}

/// The daemon's request for a configuration command. `Err`: refused before anything started
/// (the wire values break a rule). `None`: not a configuration change.
pub(super) fn change_request(
    cmd: &bridge_admin::proto::Command,
) -> Option<Result<ChangeRequest, ChangeError>> {
    use bridge_admin::proto::Command;
    Some(match cmd {
        Command::ProfileCreate(spec) => profile_input(spec).map(ChangeRequest::ProfileCreate),
        Command::ProfileUpdate(u) => profile_input(&u.spec)
            .map(|input| ChangeRequest::ProfileUpdate(u.profile_id.as_str().to_owned(), input)),
        Command::ProfileDisable(p) => Ok(ChangeRequest::ProfileDisable(
            p.profile_id.as_str().to_owned(),
        )),
        Command::SshKeyImport(k) => Ok(ChangeRequest::SshKeyImport {
            name: k.name.as_str().to_owned(),
            path: PathBuf::from(k.path.as_str()),
        }),
        Command::SshKeyRemove(k) => Ok(ChangeRequest::SshKeyRemove(k.key_id.as_str().to_owned())),
        Command::HostKeyApprove(h) => Ok(ChangeRequest::HostKeyApprove {
            host: h.host.as_str().to_owned(),
            port: h.port,
            fingerprint: h.fingerprint.as_str().to_owned(),
        }),
        Command::HostKeyForget(e) => Ok(ChangeRequest::HostKeyForget {
            host: e.host.as_str().to_owned(),
            port: e.port,
        }),
        Command::ApprovalKeyApprove(a) => Ok(ChangeRequest::ApprovalKeyApprove {
            device_id: a.device_id.to_string(),
            key_fingerprint: a.key_fingerprint.as_str().to_owned(),
            code: a.code.clone(),
        }),
        Command::ApprovalKeyRevoke(a) => Ok(ChangeRequest::ApprovalKeyRevoke {
            device_id: a.device_id.to_string(),
            key_fingerprint: a.key_fingerprint.as_str().to_owned(),
        }),
        // The PC removes any room (no creator check), with a `roomDeleted` entry `by=pc`.
        Command::RoomRemove(r) => Ok(ChangeRequest::RoomDelete {
            device_id: None,
            room_id: r.room_id.as_str().to_owned(),
        }),
        _ => return None,
    })
}
