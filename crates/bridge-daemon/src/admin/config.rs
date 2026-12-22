//! The SSH/DB configuration commands of the admin channel (S5-1): wire values to and from the
//! daemon's room state (`crate::rooms`). Reads answer from memory. Changes go through
//! [`BridgeHandle::config_change`] and are answered once they are on disk, or refused; every
//! refusal here is one that the rule table (`bridge_admin::proto::config_error_rule`) lists as
//! "started nothing", except `configSaveUnknown` and `internal`.

use std::path::PathBuf;
use std::time::Duration;

use bridge_admin::proto::{
    AI_ACTIVITY_MAX, AiRoomActivity, AiRoomPhase, CONNECTION_FAILURES_MAX, CliSessionsEnded,
    ConnectionFailureReason, ConnectionFailureTotals, ConnectionFailureView, DesktopVmSpec,
    KEY_PROFILES_MAX, PcActivity, RetentionSpec,
};
use bridge_admin::proto::{
    AlgorithmName, ApprovalKeyRef, ApprovalKeyStatus, ApprovalKeyView, ApprovalKeysPage,
    AuthMethod as WireAuth, Bounded, CommandResult, ConfigDone, ConfigSave, ConfigSaved,
    DbChannelBinding as WireBinding, DbDialect as WireDialect, DbName, DeviceId, DisplayName,
    Empty, EndpointRef, EnvLabel as WireEnv, ErrorBody, ErrorCode, Fingerprint, HostKeyView,
    HostKeysPage, LAN_CANDIDATES_MAX, LanAddress, LogPath, NetworkRunning, NetworkSpec,
    NetworkView, NotStarted, NotStartedReason, OkResult, PROFILES_PAGE_MAX, ProfileId, ProfileKind,
    ProfileRef, ProfileSpec as WireSpec, ProfileView, ProfilesList, ProfilesPage, RemoteHost,
    RemoteUser, RoomId, RoomRef, RoomView, RoomsPage, Sha256Hex, SshFingerprint, SshKeyId,
    SshKeyRef, SshKeyView, SshKeysPage, TlsAnchor, TunnelSpec, UnixTime,
};
use bridge_admin::proto::{
    BackupKeyView, BackupProfileView, BackupRestoredView, BackupStamp, BackupSummaryView,
};
use bridge_admin::proto::{
    ConfirmText, EXEC_ARGS_MAX, EXEC_ENTRY_FILES_MAX, EXEC_PROFILES_PAGE_MAX, EnvName, EnvValue,
    ExecAccess as WireExecAccess, ExecApproval as WireExecApproval, ExecArg,
    ExecClass as WireExecClass, ExecConfirm as WireExecConfirm, ExecCwdLabel, ExecDetectors,
    ExecEntryFileView, ExecEnvVar, ExecLooseningCode, ExecPath, ExecProfileId, ExecProfileRef,
    ExecProfileReview, ExecProfileSpec as WireExecSpec, ExecProfileView, ExecProfilesList,
    ExecProfilesPage, ExecPty, ExecReadiness, ExecReviewAction, ExecState, HashPrefix,
    ReapprovalCode, SafeU64,
};
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Detectors, EnvVar, ExecAccess, ExecClass, ExecLoosening, ExecProfileSpec,
    ExecProfileState, PtySize, Readiness, ReapprovalReason,
};
use bridge_rooms::profile::{DbChannelBinding, DbDialect, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use bridge_storage::rooms::{HostKeyRecord, ProfileRecord};

use super::map::internal;
use crate::bridge::BridgeHandle;
use crate::rooms::exec::{
    ExecConfirm, ExecDone, ExecInput, ExecOutcome, ExecRequest, ExecReview, ReviewAction,
};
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
        profiles: Bounded::new(
            m.profiles
                .iter()
                .take(KEY_PROFILES_MAX)
                .map(|p| ProfileId::new(p.clone()).ok())
                .collect::<Option<Vec<_>>>()?,
        )
        .ok()?,
        profiles_omitted: u32::try_from(m.profiles.len().saturating_sub(KEY_PROFILES_MAX))
            .unwrap_or(u32::MAX),
        active_sessions: u32::try_from(m.active_sessions).unwrap_or(u32::MAX),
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
        ChangeError::InvalidSetting => ErrorCode::InvalidSetting,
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
        ChangeError::NotSaved(reason) => {
            // The store's reason (fixed texts and OS error messages, never a path or a secret):
            // without it a refused write leaves no trace in bridge.log.
            tracing::warn!(reason = %reason, "a configuration change was not saved");
            ErrorCode::ConfigNotSaved
        }
        ChangeError::SaveUnknown(_) => ErrorCode::ConfigSaveUnknown,
        ChangeError::Internal => return internal(),
    };
    error(code)
}

/// A change that is on disk, as its wire result. `internal` if a value can't be sent (it is in
/// effect anyway, and `internal` says nothing about that).
/// `cmd` is the request: an `sshKeyReplace` has the outcome of an import (the key's new
/// metadata), and a `profileSensitiveSet` the one of a profile update.
pub(super) fn change_done(done: &ChangeDone, cmd: &bridge_admin::proto::Command) -> CommandResult {
    use bridge_admin::proto::Command;
    let replaced = matches!(cmd, Command::SshKeyReplace(_));
    let sensitive = matches!(cmd, Command::ProfileSensitiveSet(_));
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
        ChangeOutcome::ProfileUpdated(id) if sensitive => {
            profile(id).map(ConfigDone::ProfileSensitiveSaved)
        }
        ChangeOutcome::ProfileUpdated(id) => profile(id).map(ConfigDone::ProfileUpdated),
        ChangeOutcome::ProfileDisabled(id) => profile(id).map(ConfigDone::ProfileDisabled),
        ChangeOutcome::SshKeyImported(meta) if replaced => {
            ssh_key_view(meta).map(ConfigDone::SshKeyReplaced)
        }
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
        // Never from the admin channel. A backup (L5) is answered by `rooms::backup`.
        ChangeOutcome::ApprovalKeyEnrolled { .. }
        | ChangeOutcome::RoomCreated(_)
        | ChangeOutcome::BackupSnapshot(_)
        | ChangeOutcome::BackupRestored { .. } => None,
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

// ------------------------------------------------------------------ network, permissions

/// The wire spec as the stored settings. Its values are checked by the daemon
/// (`config::saved_ok`), not here.
fn network_settings(s: &NetworkSpec) -> bridge_storage::network::NetworkSettings {
    bridge_storage::network::NetworkSettings {
        server_name: s.server_name.as_ref().map(|n| n.as_str().to_owned()),
        lan_access: s.lan_access,
        lan_address: s.lan_address.as_ref().map(|a| a.as_str().to_owned()),
        external_access: s.external_access,
        external_host: s.external_host.as_ref().map(|h| h.as_str().to_owned()),
        service_port: s.service_port,
        pairing_port: s.pairing_port,
    }
}

/// The stored settings as their wire form. `None` if a value can't be sent.
fn network_spec(s: &bridge_storage::network::NetworkSettings) -> Option<NetworkSpec> {
    Some(NetworkSpec {
        server_name: opt(s.server_name.as_deref(), |n| DisplayName::new(n).ok())?,
        lan_access: s.lan_access,
        lan_address: opt(s.lan_address.as_deref(), |a| LanAddress::new(a).ok())?,
        external_access: s.external_access,
        external_host: opt(s.external_host.as_deref(), |h| RemoteHost::new(h).ok())?,
        service_port: s.service_port,
        pairing_port: s.pairing_port,
    })
}

/// Whether the saved settings take a restart to apply: they differ from the ones this run
/// started with, in any value (the server name too). A run that could not use what it read
/// (refused, or not bindable) runs on the defaults, so whatever is saved differs from what runs.
/// Never for a run on addresses from the command line, which doesn't use them.
fn restart_needed(info: &crate::bridge::NetworkInfo) -> bool {
    use crate::config::NetworkStatus;
    match info.running {
        NetworkStatus::NotUsed => false,
        NetworkStatus::Refused | NetworkStatus::BindFailed => true,
        NetworkStatus::LoopbackOnly
        | NetworkStatus::Lan(_)
        | NetworkStatus::AddressMissing(_)
        | NetworkStatus::External => info.saved != info.started,
    }
}

// ------------------------------------------------------------------ activity, retention

fn retention_of(s: &RetentionSpec) -> bridge_storage::retention::Retention {
    bridge_storage::retention::Retention {
        history_days: s.history_days,
        audit_days: s.audit_days,
    }
}

/// `retentionGet` (H4), from memory.
pub(super) fn retention(bridge: &BridgeHandle) -> CommandResult {
    let r = bridge.retention();
    CommandResult::Ok(OkResult::Retention(RetentionSpec {
        history_days: r.history_days,
        audit_days: r.audit_days,
    }))
}

// ------------------------------------------------------------------ the desktop VM

fn desktop_vm_of(s: &DesktopVmSpec) -> bridge_storage::desktop_vm::DesktopVmSettings {
    bridge_storage::desktop_vm::DesktopVmSettings {
        idle_off_minutes: s.idle_off_minutes,
    }
}

/// `desktopVmGet`, from memory.
pub(super) fn desktop_vm(bridge: &BridgeHandle) -> CommandResult {
    let d = bridge.desktop_vm();
    let spec = DesktopVmSpec {
        idle_off_minutes: d.idle_off_minutes,
    };
    CommandResult::Ok(OkResult::DesktopVm(spec))
}

// ------------------------------------------------------------------ server key and Device CA

/// The certificate's part of the status (SEC-KEY-02).
pub(super) fn server_cert_status(
    info: &crate::bridge::key_ops::KeysInfo,
) -> bridge_admin::proto::ServerCertStatus {
    let left = info.not_after - time::OffsetDateTime::now_utc();
    let days_left = u32::try_from(left.whole_days().max(0)).unwrap_or(u32::MAX);
    bridge_admin::proto::ServerCertStatus {
        not_after: UnixTime::from_seconds(info.not_after.unix_timestamp()),
        days_left,
        renew_due: days_left < bridge_admin::proto::SERVER_CERT_WARN_DAYS,
        key_change_pending: info.next.is_some(),
    }
}

fn next_key_view(
    n: &crate::bridge::key_ops::NextInfo,
) -> Option<bridge_admin::proto::NextServerKeyView> {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    Some(bridge_admin::proto::NextServerKeyView {
        fingerprint: Fingerprint::new(&n.fingerprint).ok()?,
        prepared_at: UnixTime::from_seconds(n.prepared_at.unix_timestamp()),
        until: UnixTime::from_seconds(n.until.unix_timestamp()),
        activate_by: UnixTime::from_seconds(n.activate_by.unix_timestamp()),
        acked_devices: count(n.acked),
        active_devices: count(n.active),
    })
}

/// `serverKeysGet` (SEC-KEY-*), from memory.
pub(super) fn server_keys(bridge: &BridgeHandle) -> CommandResult {
    let info = bridge.keys_info();
    let Ok(fingerprint) = Fingerprint::new(&info.fingerprint) else {
        return internal();
    };
    let next = match &info.next {
        None => None,
        Some(n) => match next_key_view(n) {
            Some(v) => Some(v),
            None => return internal(),
        },
    };
    CommandResult::Ok(OkResult::ServerKeys(bridge_admin::proto::ServerKeysView {
        fingerprint,
        cert: server_cert_status(&info),
        next,
    }))
}

fn failure_reason(r: crate::refusals::RefusedReason) -> ConnectionFailureReason {
    use crate::refusals::RefusedReason as R;
    match r {
        R::Tls => ConnectionFailureReason::Tls,
        R::TlsTimeout => ConnectionFailureReason::TlsTimeout,
        R::Revoked => ConnectionFailureReason::Revoked,
        R::Expired => ConnectionFailureReason::Expired,
        R::UnknownDevice => ConnectionFailureReason::UnknownDevice,
    }
}

fn ai_phase(p: crate::rooms::ai::Phase) -> AiRoomPhase {
    use crate::rooms::ai::Phase;
    match p {
        Phase::Validating => AiRoomPhase::Validating,
        Phase::Starting => AiRoomPhase::Starting,
        Phase::AwaitingReady => AiRoomPhase::AwaitingReady,
        Phase::Active => AiRoomPhase::Active,
        Phase::Ended => AiRoomPhase::Ended,
        Phase::Interrupted => AiRoomPhase::Interrupted,
        Phase::Failed => AiRoomPhase::Failed,
    }
}

fn ai_activity_view(a: &crate::rooms::live::ai_rooms::AiActivity) -> Option<AiRoomActivity> {
    Some(AiRoomActivity {
        room_id: RoomId::new(a.room_id.clone()).ok()?,
        name: DisplayName::new(a.name.clone()).ok()?,
        profile_id: ExecProfileId::new(a.profile_id.clone()).ok()?,
        // A name that can't be shown is shown as missing, not as a reason to drop the room.
        profile_name: a
            .profile_name
            .as_ref()
            .and_then(|n| DisplayName::new(n.clone()).ok()),
        creator_device_id: DeviceId::parse(&a.creator).ok()?,
        phase: ai_phase(a.phase),
        since: a.since_ms.map_or(UnixTime::from_seconds(-1), |ms| {
            UnixTime::from_seconds(i64::try_from(ms / 1000).unwrap_or(-1))
        }),
        pending_approvals: u32::try_from(a.pending_approvals).unwrap_or(u32::MAX),
        lease_holder: match &a.lease_holder {
            None => None,
            Some(d) => Some(DeviceId::parse(d).ok()?),
        },
    })
}

/// `pcActivity` (J2, J3, B5), from memory: refused connections and the AI rooms.
pub(super) fn pc_activity(bridge: &BridgeHandle) -> CommandResult {
    let (refused, totals) = bridge.connection_refusals();
    let failures: Vec<ConnectionFailureView> = refused
        .iter()
        .take(CONNECTION_FAILURES_MAX)
        .filter_map(|e| {
            Some(ConnectionFailureView {
                at: UnixTime::from_seconds(e.at),
                reason: failure_reason(e.reason),
                source: LanAddress::new(e.source.to_string()).ok()?,
                count: SafeU64::saturating(e.count),
            })
        })
        .collect();
    let safe = |n: u64| SafeU64::saturating(n);
    let failure_totals = ConnectionFailureTotals {
        tls: safe(totals[0]),
        tls_timeout: safe(totals[1]),
        revoked: safe(totals[2]),
        expired: safe(totals[3]),
        unknown_device: safe(totals[4]),
    };
    let activity = bridge.ai_activity();
    let ai_enabled = activity.is_some();
    let mut rooms = activity.unwrap_or_default();
    rooms.sort_by(|a, b| a.room_id.cmp(&b.room_id));
    let total = rooms.len();
    let shown: Vec<AiRoomActivity> = rooms
        .iter()
        .filter_map(ai_activity_view)
        .take(AI_ACTIVITY_MAX)
        .collect();
    let ai_omitted = u32::try_from(total - shown.len()).unwrap_or(u32::MAX);
    let (Ok(failures), Ok(ai_rooms)) = (Bounded::new(failures), Bounded::new(shown)) else {
        return internal();
    };
    CommandResult::Ok(OkResult::PcActivity(PcActivity {
        failures,
        failure_totals,
        ai_enabled,
        ai_rooms,
        ai_omitted,
    }))
}

/// `networkGet`: the saved settings, this PC's private addresses now, and what runs.
pub(super) fn network(bridge: &BridgeHandle) -> CommandResult {
    use crate::config::NetworkStatus;
    let (info, service_port, pairing_port) = bridge.network_info();
    let address = |ip: std::net::IpAddr| LanAddress::new(ip.to_string()).ok();
    let running = match info.running {
        NetworkStatus::NotUsed => Some(NetworkRunning::NotUsed(Empty {})),
        NetworkStatus::LoopbackOnly => Some(NetworkRunning::LoopbackOnly(Empty {})),
        NetworkStatus::Refused => Some(NetworkRunning::Refused(Empty {})),
        NetworkStatus::BindFailed => Some(NetworkRunning::BindFailed(Empty {})),
        NetworkStatus::Lan(ip) => address(ip).map(NetworkRunning::Lan),
        NetworkStatus::AddressMissing(ip) => address(ip).map(NetworkRunning::AddressMissing),
        NetworkStatus::External => info
            .started
            .external_host
            .as_deref()
            .and_then(|h| RemoteHost::new(h).ok())
            .map(NetworkRunning::External),
    };
    let candidates: Vec<LanAddress> = crate::netif::lan_addresses()
        .into_iter()
        .filter_map(address)
        .take(LAN_CANDIDATES_MAX)
        .collect();
    let restart_needed = restart_needed(&info);
    let (Some(saved), Some(running), Ok(candidates)) =
        (network_spec(&info.saved), running, Bounded::new(candidates))
    else {
        return internal();
    };
    CommandResult::Ok(OkResult::Network(NetworkView {
        saved,
        candidates,
        running,
        service_port,
        pairing_port,
        restart_needed,
    }))
}

/// `networkSet` and `devicePermissionSet`, answered once on disk or refused. `None`: another
/// command.
pub(super) fn settings_change(
    bridge: &BridgeHandle,
    cmd: &bridge_admin::proto::Command,
) -> Option<std::pin::Pin<Box<dyn Future<Output = CommandResult> + Send>>> {
    use bridge_admin::proto::Command;
    let saved = |behind: bool, change: ConfigDone| {
        let save = if behind {
            ConfigSave::SavedRollbackProtectionBehind
        } else {
            ConfigSave::Saved
        };
        CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved { change, save }))
    };
    match cmd {
        Command::NetworkSet(spec) => {
            let task = bridge.network_set(network_settings(spec));
            let spec = spec.clone();
            Some(Box::pin(async move {
                match task.await {
                    Ok(behind) => saved(behind, ConfigDone::NetworkSaved(spec)),
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::DevicePermissionSet(p) => {
            use bridge_security::registry::perm;
            let name = match p.permission {
                bridge_admin::proto::GrantablePermission::RoomCreate => perm::ROOM_CREATE,
                bridge_admin::proto::GrantablePermission::BrowserCredential => {
                    perm::BROWSER_CREDENTIAL
                }
            };
            let task = bridge.device_permission_set(&p.device_id.to_string(), name, p.granted);
            let p = p.clone();
            Some(Box::pin(async move {
                match task.await {
                    Ok(behind) => saved(behind, ConfigDone::DevicePermissionSet(p)),
                    Err(e) => change_error(&e),
                }
            }))
        }
        // J4: the audit entry first, then every CLI ends.
        Command::CliSessionsEndAll(_) => {
            let task = bridge.cli_end_all();
            Some(Box::pin(async move {
                match task.await {
                    Ok(done) => saved(
                        done.behind,
                        ConfigDone::CliSessionsEnded(CliSessionsEnded {
                            count: u32::try_from(done.count).unwrap_or(u32::MAX),
                        }),
                    ),
                    Err(e) => change_error(&e),
                }
            }))
        }
        // SEC-KEY-*: the server key and the Device CA. The GUI and the CLI asked for the words.
        Command::ServerCertRenew(_) => {
            let task = bridge.server_cert_renew();
            Some(Box::pin(async move {
                match task.await {
                    Ok((not_after, behind)) => saved(
                        behind,
                        ConfigDone::ServerCertRenewed(bridge_admin::proto::ServerCertRenewed {
                            not_after: UnixTime::from_seconds(not_after.unix_timestamp()),
                        }),
                    ),
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::ServerKeyPrepare(_) => {
            let task = bridge.server_key_prepare();
            Some(Box::pin(async move {
                match task.await {
                    Ok((next, behind)) => match next_key_view(&next) {
                        Some(v) => saved(behind, ConfigDone::ServerKeyPrepared(v)),
                        None => internal(),
                    },
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::ServerKeyCancel(_) => {
            let task = bridge.server_key_cancel();
            Some(Box::pin(async move {
                match task.await {
                    Ok((fingerprint, behind)) => match Fingerprint::new(&fingerprint) {
                        Ok(fingerprint) => saved(
                            behind,
                            ConfigDone::ServerKeyCancelled(bridge_admin::proto::ServerKeyRef {
                                fingerprint,
                            }),
                        ),
                        Err(_) => internal(),
                    },
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::ServerKeyActivate(k) => {
            let task = bridge.server_key_activate(k.fingerprint.as_str().to_owned());
            Some(Box::pin(async move {
                match task.await {
                    Ok(done) => match Fingerprint::new(&done.fingerprint) {
                        Ok(fingerprint) => saved(
                            done.behind,
                            ConfigDone::ServerKeyActivated(bridge_admin::proto::ServerKeyRef {
                                fingerprint,
                            }),
                        ),
                        Err(_) => internal(),
                    },
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::DeviceCaReset(_) => {
            let task = bridge.device_ca_reset();
            Some(Box::pin(async move {
                match task.await {
                    Ok(done) => match Fingerprint::new(&done.fingerprint) {
                        Ok(fingerprint) => saved(
                            done.behind,
                            ConfigDone::DeviceCaReplaced(bridge_admin::proto::DeviceCaReplaced {
                                revoked: u32::try_from(done.revoked).unwrap_or(u32::MAX),
                                fingerprint,
                            }),
                        ),
                        Err(_) => internal(),
                    },
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::RetentionSet(spec) => {
            let task = bridge.retention_set(retention_of(spec));
            let spec = *spec;
            Some(Box::pin(async move {
                match task.await {
                    Ok(behind) => saved(behind, ConfigDone::RetentionSaved(spec)),
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::DesktopVmSet(spec) => {
            let task = bridge.desktop_vm_set(desktop_vm_of(spec));
            let spec = *spec;
            Some(Box::pin(async move {
                match task.await {
                    Ok(behind) => saved(behind, ConfigDone::DesktopVmSaved(spec)),
                    Err(e) => change_error(&e),
                }
            }))
        }
        Command::HistoryClear(r) => {
            use crate::bridge::pc_admin::PcHistoryError;
            let task = bridge.pc_history_clear(r.room_id.as_str().to_owned());
            let r = r.clone();
            Some(Box::pin(async move {
                match task.await {
                    Ok(behind) => saved(behind, ConfigDone::HistoryCleared(r)),
                    Err(PcHistoryError::NotFound) => error(ErrorCode::ItemNotFound),
                    Err(PcHistoryError::Running) => error(ErrorCode::RoomRunning),
                    Err(PcHistoryError::Change(e)) => change_error(&e),
                }
            }))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ encrypted backup (L5)

fn backup_view(s: &crate::rooms::backup::BackupSummary) -> Option<BackupSummaryView> {
    let profiles = s
        .profiles
        .iter()
        .map(|(id, kind, env)| {
            Some(BackupProfileView {
                profile_id: ProfileId::new(id.clone()).ok()?,
                kind: match kind.as_str() {
                    "ssh" => ProfileKind::Ssh,
                    "db" => ProfileKind::Db,
                    _ => return None,
                },
                env_label: match env.as_str() {
                    "prod" => WireEnv::Prod,
                    "dev" => WireEnv::Dev,
                    _ => return None,
                },
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let ssh_keys = s
        .ssh_keys
        .iter()
        .map(|(id, name, fingerprint)| {
            Some(BackupKeyView {
                key_id: SshKeyId::new(id.clone()).ok()?,
                name: DisplayName::new(name.clone()).ok()?,
                fingerprint: SshFingerprint::new(fingerprint.clone()).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(BackupSummaryView {
        created_at: BackupStamp::new(s.created_at.clone()).ok()?,
        profiles: Bounded::new(profiles).ok()?,
        ssh_keys: Bounded::new(ssh_keys).ok()?,
        sha256: sha_text(&s.file_digest)?,
    })
}

/// A backup failure as its wire result. Nothing in it says anything about the passphrase.
fn backup_error(e: &crate::rooms::backup::BackupFailure) -> CommandResult {
    use crate::rooms::backup::BackupFailure;
    use bridge_storage::backup::BackupError;
    let code = match e {
        BackupFailure::Change(e) => return change_error(e),
        BackupFailure::DigestMismatch => ErrorCode::FingerprintMismatch,
        BackupFailure::File(e) => match e {
            BackupError::Exists => ErrorCode::AlreadyExists,
            BackupError::Decrypt => ErrorCode::WrongPassphrase,
            BackupError::Unsupported => ErrorCode::KeyUnsupported,
            BackupError::WeakPassphrase => ErrorCode::InvalidSetting,
            BackupError::Io(_)
            | BackupError::TooLarge
            | BackupError::NotABackup
            | BackupError::Malformed
            | BackupError::NotPrivate => ErrorCode::FileUnreadable,
            BackupError::Internal => return internal(),
        },
    };
    error(code)
}

/// `backupCreate`, `backupInspect` and `backupRestore`. `None`: another command. The
/// passphrase is copied into a wiped buffer, used once and never logged or sent back.
pub(super) async fn backup_change(
    bridge: &BridgeHandle,
    cmd: &bridge_admin::proto::Command,
) -> Option<CommandResult> {
    use crate::rooms::backup;
    use bridge_admin::proto::Command;
    use bridge_storage::backup::Zeroizing;
    let saved = |change: ConfigDone, behind: bool| {
        let save = if behind {
            ConfigSave::SavedRollbackProtectionBehind
        } else {
            ConfigSave::Saved
        };
        CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved { change, save }))
    };
    Some(match cmd {
        Command::BackupCreate(b) => {
            let path = PathBuf::from(b.path.as_str());
            match backup::create(
                bridge,
                path,
                Zeroizing::new(b.passphrase.expose().to_owned()),
            )
            .await
            {
                Ok(sum) => match backup_view(&sum) {
                    Some(v) => saved(ConfigDone::BackupCreated(v), false),
                    None => internal(),
                },
                Err(e) => backup_error(&e),
            }
        }
        Command::BackupInspect(b) => {
            let path = PathBuf::from(b.path.as_str());
            match backup::inspect(path, Zeroizing::new(b.passphrase.expose().to_owned())).await {
                Ok(sum) => match backup_view(&sum) {
                    Some(v) => saved(ConfigDone::BackupInspected(v), false),
                    None => internal(),
                },
                Err(e) => backup_error(&e),
            }
        }
        Command::BackupRestore(b) => {
            let path = PathBuf::from(b.path.as_str());
            let digest = match sha_bytes(&b.sha256_confirm) {
                Ok(d) => d,
                Err(e) => return Some(change_error(&e)),
            };
            let pass = Zeroizing::new(b.passphrase.expose().to_owned());
            match backup::restore(bridge, path, pass, digest).await {
                Ok(done) => match done.outcome {
                    ChangeOutcome::BackupRestored {
                        profiles,
                        ssh_keys,
                        skipped,
                    } => saved(
                        ConfigDone::BackupRestored(BackupRestoredView {
                            profiles,
                            ssh_keys,
                            skipped,
                        }),
                        done.protection_behind,
                    ),
                    _ => internal(),
                },
                Err(e) => backup_error(&e),
            }
        }
        _ => return None,
    })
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
        Command::SshKeyReplace(k) => Ok(ChangeRequest::SshKeyReplace {
            key_id: k.key_id.as_str().to_owned(),
            path: PathBuf::from(k.path.as_str()),
        }),
        // Canonical (lowercase, sorted, no repeats); the rooms code checks every pattern again.
        Command::ProfileSensitiveSet(p) => Ok(ChangeRequest::ProfileSensitiveSet(
            p.profile_id.as_str().to_owned(),
            bridge_rooms::sensitive::canonical(
                p.patterns.as_slice().iter().map(|x| x.as_str().to_owned()),
            ),
        )),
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

// ------------------------------------------------------------------ execution profiles (S5a)

/// What fits in one `execProfiles` reply (the limit is 256 KiB; this leaves room for the rest).
const EXEC_PAGE_BUDGET: usize = 192 * 1024;

fn lower_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(super) fn sha_text(b: &[u8; 32]) -> Option<Sha256Hex> {
    Sha256Hex::new(format!("sha256:{}", lower_hex(b))).ok()
}

fn hash_prefix(b: &[u8; 32]) -> Option<HashPrefix> {
    HashPrefix::new(lower_hex(&b[..6])).ok()
}

fn exec_paths<const N: usize>(paths: &[String]) -> Option<Bounded<ExecPath, N>> {
    let v = paths
        .iter()
        .map(|p| ExecPath::new(p.clone()).ok())
        .collect::<Option<Vec<_>>>()?;
    Bounded::new(v).ok()
}

fn exec_args(args: &[String]) -> Option<Bounded<ExecArg, EXEC_ARGS_MAX>> {
    let v = args
        .iter()
        .map(|a| ExecArg::new(a.clone()).ok())
        .collect::<Option<Vec<_>>>()?;
    Bounded::new(v).ok()
}

fn wire_class(c: ExecClass) -> WireExecClass {
    match c {
        ExecClass::Cli => WireExecClass::Cli,
        ExecClass::Shell => WireExecClass::Shell,
    }
}

fn reason_code(r: ReapprovalReason) -> ReapprovalCode {
    match r {
        ReapprovalReason::FileHashMismatch => ReapprovalCode::FileHash,
        ReapprovalReason::CanonicalPathChanged => ReapprovalCode::CanonicalPath,
        ReapprovalReason::SetIdBit => ReapprovalCode::SetidBit,
        ReapprovalReason::EntryFileHashMismatch => ReapprovalCode::EntryFileHash,
        ReapprovalReason::FileIdChanged => ReapprovalCode::FileId,
        ReapprovalReason::StoredDigestMismatch => ReapprovalCode::StoredRecord,
    }
}

fn loosening_code(l: ExecLoosening) -> ExecLooseningCode {
    use ExecLoosening as L;
    use ExecLooseningCode as C;
    match l {
        L::NameChanged => C::NameChanged,
        L::ClassChanged => C::ClassChanged,
        L::PathChanged => C::PathChanged,
        L::FileChanged => C::FileChanged,
        L::EntryFilesChanged => C::EntryFilesChanged,
        L::ArgsChanged => C::ArgsChanged,
        L::ResumeArgsChanged => C::ResumeArgsChanged,
        L::CwdAdded => C::CwdAdded,
        L::CwdReordered => C::CwdReordered,
        L::CwdIndexShifted => C::CwdIndexShifted,
        L::EnvSetChanged => C::EnvSetChanged,
        L::EnvPassAdded => C::EnvPassAdded,
        L::AccessChanged => C::AccessChanged,
        L::ConverterChanged => C::ConverterChanged,
        L::SignAllowOff => C::SignAllowOff,
        L::DetectorsOn => C::DetectorsOn,
        L::InteractionTtlChanged => C::InteractionTtlChanged,
        L::ReadinessChanged => C::ReadinessChanged,
        L::PtyDefaultChanged => C::PtyDefaultChanged,
    }
}

fn entry_views(s: &ExecProfileSpec) -> Option<Bounded<ExecEntryFileView, EXEC_ENTRY_FILES_MAX>> {
    let v = s
        .entry_files
        .iter()
        .map(|e| {
            Some(ExecEntryFileView {
                path: ExecPath::new(e.path.clone()).ok()?,
                sha256_prefix: hash_prefix(&e.sha256)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Bounded::new(v).ok()
}

/// One profile as its wire view. `None` if a value can't be sent.
fn exec_view(p: &crate::rooms::exec::ExecProfileView<'_>) -> Option<ExecProfileView> {
    let s = p.spec();
    let (state, reasons) = match p.state() {
        ExecProfileState::Approved => (ExecState::Approved, vec![]),
        ExecProfileState::NeedsReapproval(r) => (
            ExecState::NeedsReapproval,
            r.iter().map(|x| reason_code(*x)).collect(),
        ),
        ExecProfileState::Disabled => (ExecState::Disabled, vec![]),
    };
    Some(ExecProfileView {
        profile_id: ExecProfileId::new(p.id().to_owned()).ok()?,
        name: DisplayName::new(s.name.clone()).ok()?,
        class: wire_class(s.class),
        requested_path: ExecPath::new(s.requested_path.clone()).ok()?,
        canonical_path: ExecPath::new(s.canonical_path.clone()).ok()?,
        file_sha256_prefix: hash_prefix(&s.file_sha256)?,
        file_size: SafeU64::new(s.file_size).ok()?,
        state,
        reapproval_reasons: Bounded::new(reasons).ok()?,
        partial_check: p.partial_check(),
        entry_files: entry_views(s)?,
        args: exec_args(&s.args)?,
        resume_args: match &s.resume_args {
            None => None,
            Some(r) => Some(exec_args(r)?),
        },
        cwd_choices: exec_paths(&s.cwd_choices)?,
        // Checked when set and at load; one that still can't be sent shows as no label rather
        // than hiding the profile.
        cwd_labels: Bounded::new(
            p.cwd_labels()
                .iter()
                .map(|l| ExecCwdLabel::new(l.clone()).or_else(|_| ExecCwdLabel::new("")))
                .collect::<Result<Vec<_>, _>>()
                .ok()?,
        )
        .ok()?,
        env_set: Bounded::new(
            s.env_set
                .iter()
                .map(|v| {
                    Some(ExecEnvVar {
                        name: EnvName::new(v.name.clone()).ok()?,
                        value: EnvValue::new(v.value.clone()).ok()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?,
        )
        .ok()?,
        env_pass: Bounded::new(
            s.env_pass
                .iter()
                .map(|n| EnvName::new(n.clone()).ok())
                .collect::<Option<Vec<_>>>()?,
        )
        .ok()?,
        access: match s.access {
            ExecAccess::Workdir => WireExecAccess::Workdir,
        },
        approval: WireExecApproval {
            sign_allow: s.approval.sign_allow,
            detectors: match s.approval.detectors {
                Detectors::Off => ExecDetectors::Off,
                Detectors::Basic => ExecDetectors::Basic,
            },
            interaction_ttl_sec: s.approval.interaction_ttl_sec,
        },
        readiness: match s.readiness {
            Readiness::UserConfirm => ExecReadiness::UserConfirm,
            Readiness::FirstOutput => ExecReadiness::FirstOutput,
        },
        pty_default: ExecPty {
            rows: s.pty_default.rows,
            cols: s.pty_default.cols,
        },
        digest: sha_text(&p.digest())?,
    })
}

/// `execProfilesList`: from memory, sorted by ID, every state. A page ends early when the next
/// view would not fit [`EXEC_PAGE_BUDGET`]; a view that can't be sent at all is counted in
/// `omitted`, and so are (on the first page) the stored profiles that did not load.
pub(super) fn exec_profiles(bridge: &BridgeHandle, list: &ExecProfilesList) -> CommandResult {
    // SEC-PROF-11 on its own task: a CLI that only updated itself shows approved next time.
    if list.after.is_none() {
        bridge.exec_vendor_sweep();
    }
    let Some(g) = bridge.rooms().lock() else {
        return internal();
    };
    let after = list.after.as_ref().map(ExecProfileId::as_str);
    let book = g.exec();
    let mut all = book
        .registry()
        .iter()
        .filter(|p| after.is_none_or(|a| p.id() > a))
        .peekable();
    let mut items = Vec::new();
    let mut omitted = if after.is_none() {
        u32::try_from(book.omitted()).unwrap_or(u32::MAX)
    } else {
        0
    };
    let (mut used, mut last) = (0usize, None);
    while items.len() < list.limit.get() {
        let Some(p) = all.peek() else { break };
        match exec_view(p) {
            Some(view) => {
                let size = serde_json::to_vec(&view).map_or(usize::MAX, |v| v.len());
                if size > EXEC_PAGE_BUDGET {
                    omitted = omitted.saturating_add(1);
                } else if used + size > EXEC_PAGE_BUDGET {
                    break;
                } else {
                    used += size;
                    items.push(view);
                }
            }
            None => omitted = omitted.saturating_add(1),
        }
        last = Some(p.id().to_owned());
        all.next();
    }
    let next_after = match (all.peek().is_some(), last) {
        (true, Some(id)) => match ExecProfileId::new(id) {
            Ok(id) => Some(id),
            Err(_) => return internal(),
        },
        _ => None,
    };
    match Bounded::<_, EXEC_PROFILES_PAGE_MAX>::new(items) {
        Ok(items) => CommandResult::Ok(OkResult::ExecProfiles(ExecProfilesPage {
            items,
            omitted,
            next_after,
        })),
        Err(_) => internal(),
    }
}

fn exec_input(w: &WireExecSpec) -> ExecInput {
    let texts = |v: &[ExecArg]| v.iter().map(|a| a.as_str().to_owned()).collect::<Vec<_>>();
    ExecInput {
        name: w.name.as_str().to_owned(),
        path: w.path.as_str().to_owned(),
        shell: w.shell,
        entry_files: w
            .entry_files
            .as_slice()
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        args: texts(w.args.as_slice()),
        resume_args: w.resume_args.as_ref().map(|r| texts(r.as_slice())),
        cwd_choices: w
            .cwd_choices
            .as_slice()
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        env_set: w
            .env_set
            .as_slice()
            .iter()
            .map(|v| EnvVar {
                name: v.name.as_str().to_owned(),
                value: v.value.as_str().to_owned(),
            })
            .collect(),
        env_pass: w
            .env_pass
            .as_slice()
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect(),
        approval: ApprovalPolicy {
            sign_allow: w.approval.sign_allow,
            detectors: match w.approval.detectors {
                ExecDetectors::Off => Detectors::Off,
                ExecDetectors::Basic => Detectors::Basic,
            },
            interaction_ttl_sec: w.approval.interaction_ttl_sec,
        },
        readiness: match w.readiness {
            ExecReadiness::UserConfirm => Readiness::UserConfirm,
            ExecReadiness::FirstOutput => Readiness::FirstOutput,
        },
        pty_default: PtySize {
            rows: w.pty_default.rows,
            cols: w.pty_default.cols,
        },
    }
}

/// A wire `sha256:<hex>` as its 32 bytes.
pub(super) fn sha_bytes(s: &Sha256Hex) -> Result<[u8; 32], ChangeError> {
    let hex = s
        .as_str()
        .strip_prefix("sha256:")
        .ok_or(ChangeError::InvalidProfile)?;
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(
            hex.get(2 * i..2 * i + 2)
                .ok_or(ChangeError::InvalidProfile)?,
            16,
        )
        .map_err(|_| ChangeError::InvalidProfile)?;
    }
    Ok(out)
}

pub(super) fn exec_confirm(
    c: &Option<WireExecConfirm>,
) -> Result<Option<ExecConfirm>, ChangeError> {
    let Some(c) = c else { return Ok(None) };
    Ok(Some(ExecConfirm {
        word: c.word.as_str().to_owned(),
        review: sha_bytes(&c.review)?,
    }))
}

/// The daemon's request for an execution-profile command. `None`: another command.
pub(super) fn exec_request(
    cmd: &bridge_admin::proto::Command,
) -> Option<Result<ExecRequest, ChangeError>> {
    use bridge_admin::proto::Command;
    Some(match cmd {
        Command::ExecProfileCreate(c) => {
            exec_confirm(&c.confirm).map(|confirm| ExecRequest::Create {
                input: exec_input(&c.spec),
                confirm,
            })
        }
        Command::ExecProfileUpdate(u) => {
            exec_confirm(&u.confirm).map(|confirm| ExecRequest::Update {
                id: u.profile_id.as_str().to_owned(),
                input: exec_input(&u.spec),
                confirm,
            })
        }
        Command::ExecProfileReapprove(r) => {
            exec_confirm(&r.confirm).map(|confirm| ExecRequest::Reapprove {
                id: r.profile_id.as_str().to_owned(),
                confirm,
            })
        }
        Command::ExecProfileDisable(d) => Ok(ExecRequest::Disable {
            id: d.profile_id.as_str().to_owned(),
        }),
        Command::ExecProfileCwdLabelsSet(l) => {
            sha_bytes(&l.expected_digest).map(|expected_digest| ExecRequest::CwdLabels {
                id: l.profile_id.as_str().to_owned(),
                labels: l
                    .cwd_labels
                    .as_slice()
                    .iter()
                    .map(|x| x.as_str().to_owned())
                    .collect(),
                expected_digest,
            })
        }
        _ => return None,
    })
}

/// What of a review is left when the whole of it would not fit one answer (256 KiB, with room
/// to spare). The request limit is 4 KiB, so this does not happen with a profile that was
/// registered here; it only keeps the answer sendable.
const EXEC_REVIEW_BUDGET: usize = 200 * 1024;

/// The first `N` items converted; `truncated` is set if there were more. A value that can't be
/// sent at all is `None`.
fn capped<T, U, const N: usize>(
    items: &[T],
    truncated: &mut bool,
    convert: impl Fn(&T) -> Option<U>,
) -> Option<Bounded<U, N>> {
    if items.len() > N {
        *truncated = true;
    }
    let v = items
        .iter()
        .take(N)
        .map(convert)
        .collect::<Option<Vec<_>>>()?;
    Bounded::new(v).ok()
}

fn exec_review(r: &ExecReview) -> Option<ExecProfileReview> {
    let s = &r.spec;
    let mut truncated = false;
    let args = capped(&s.args, &mut truncated, |a| ExecArg::new(a.clone()).ok())?;
    let resume_args = match &s.resume_args {
        None => None,
        Some(r) => Some(capped(r, &mut truncated, |a| ExecArg::new(a.clone()).ok())?),
    };
    let env_set = capped(&s.env_set, &mut truncated, |v| {
        Some(ExecEnvVar {
            name: EnvName::new(v.name.clone()).ok()?,
            value: EnvValue::new(v.value.clone()).ok()?,
        })
    })?;
    let env_pass = capped(&s.env_pass, &mut truncated, |n| {
        EnvName::new(n.clone()).ok()
    })?;
    let mut review = ExecProfileReview {
        action: match r.action {
            ReviewAction::Create => ExecReviewAction::Create,
            ReviewAction::Update => ExecReviewAction::Update,
            ReviewAction::Reapprove => ExecReviewAction::Reapprove,
        },
        profile_id: match &r.profile_id {
            None => None,
            Some(id) => Some(ExecProfileId::new(id.clone()).ok()?),
        },
        name: DisplayName::new(s.name.clone()).ok()?,
        class: wire_class(s.class),
        partial_check: !s.entry_files.is_empty(),
        requested_path: ExecPath::new(s.requested_path.clone()).ok()?,
        canonical_path: ExecPath::new(s.canonical_path.clone()).ok()?,
        file_sha256: sha_text(&s.file_sha256)?,
        file_size: SafeU64::new(s.file_size).ok()?,
        old_canonical_path: match &r.old {
            None => None,
            Some((p, _)) => Some(ExecPath::new(p.clone()).ok()?),
        },
        old_file_sha256: match &r.old {
            None => None,
            Some((_, h)) => Some(sha_text(h)?),
        },
        cwd_choices: exec_paths(&s.cwd_choices)?,
        entry_files: entry_views(s)?,
        args,
        resume_args,
        env_set,
        env_pass,
        approval: wire_approval(&s.approval),
        readiness: wire_readiness(s.readiness),
        pty_default: wire_pty(s.pty_default),
        truncated,
        loosenings: Bounded::new(r.loosenings.iter().map(|l| loosening_code(*l)).collect()).ok()?,
        reapproval_reasons: Bounded::new(r.reasons.iter().map(|x| reason_code(*x)).collect())
            .ok()?,
        word: ConfirmText::new(r.word).ok()?,
        review: sha_text(&r.review)?,
    };
    // Too big for one answer: the lists go first, and the answer says so.
    if serde_json::to_vec(&review).map_or(usize::MAX, |v| v.len()) > EXEC_REVIEW_BUDGET {
        review.args = Bounded::new(vec![]).ok()?;
        if review.resume_args.is_some() {
            review.resume_args = Some(Bounded::new(vec![]).ok()?);
        }
        review.env_set = Bounded::new(vec![]).ok()?;
        review.env_pass = Bounded::new(vec![]).ok()?;
        review.truncated = true;
    }
    Some(review)
}

fn wire_approval(a: &ApprovalPolicy) -> WireExecApproval {
    WireExecApproval {
        sign_allow: a.sign_allow,
        detectors: match a.detectors {
            Detectors::Off => ExecDetectors::Off,
            Detectors::Basic => ExecDetectors::Basic,
        },
        interaction_ttl_sec: a.interaction_ttl_sec,
    }
}

fn wire_readiness(r: Readiness) -> ExecReadiness {
    match r {
        Readiness::UserConfirm => ExecReadiness::UserConfirm,
        Readiness::FirstOutput => ExecReadiness::FirstOutput,
    }
}

fn wire_pty(p: PtySize) -> ExecPty {
    ExecPty {
        rows: p.rows,
        cols: p.cols,
    }
}

/// An execution-profile change as its wire result: the review (nothing changed), or the change
/// that is on disk. `internal` if a value can't be sent.
pub(super) fn exec_done(done: &ExecDone) -> CommandResult {
    let (outcome, behind) = match done {
        ExecDone::Review(r) => {
            return match exec_review(r) {
                Some(review) => CommandResult::Ok(OkResult::ExecProfileReview(review)),
                None => internal(),
            };
        }
        ExecDone::Changed {
            outcome,
            protection_behind,
        } => (outcome, *protection_behind),
    };
    let (id, make): (&str, fn(ExecProfileRef) -> ConfigDone) = match outcome {
        ExecOutcome::Created(id) => (id, ConfigDone::ExecProfileCreated),
        ExecOutcome::Updated(id) => (id, ConfigDone::ExecProfileUpdated),
        ExecOutcome::Reapproved(id) => (id, ConfigDone::ExecProfileReapproved),
        ExecOutcome::Disabled(id) => (id, ConfigDone::ExecProfileDisabled),
        ExecOutcome::CwdLabelsSet(id) => (id, ConfigDone::ExecProfileCwdLabelsSaved),
        ExecOutcome::ContentSet(id) => (id, ConfigDone::ExecProfileModelSaved),
        ExecOutcome::AgentSet(id) => (id, ConfigDone::ExecProfileAgentSaved),
    };
    let Ok(profile_id) = ExecProfileId::new(id.to_owned()) else {
        return internal();
    };
    let save = if behind {
        ConfigSave::SavedRollbackProtectionBehind
    } else {
        ConfigSave::Saved
    };
    CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
        change: make(ExecProfileRef { profile_id }),
        save,
    }))
}

#[cfg(test)]
mod tests {
    use super::restart_needed;
    use crate::bridge::NetworkInfo;
    use crate::config::NetworkStatus;
    use bridge_storage::network::NetworkSettings;

    /// M2: every saved value counts against the ones the run started with, the name too.
    #[test]
    fn restart_needed_compares_every_saved_value_with_the_started_ones() {
        let started = NetworkSettings {
            server_name: Some("거실 PC".into()),
            lan_access: true,
            lan_address: Some("192.168.0.10".into()),
            service_port: 28443,
            pairing_port: 28444,
            external_access: false,
            external_host: None,
        };
        let ip = "192.168.0.10".parse().unwrap();
        // Internet access switched on or off counts too.
        let internet = NetworkSettings {
            external_access: true,
            external_host: Some("home.example.net".into()),
            ..started.clone()
        };
        assert!(restart_needed(&NetworkInfo {
            saved: internet.clone(),
            started: started.clone(),
            running: NetworkStatus::Lan(ip),
        }));
        assert!(!restart_needed(&NetworkInfo {
            saved: internet.clone(),
            started: internet.clone(),
            running: NetworkStatus::External,
        }));
        assert!(restart_needed(&NetworkInfo {
            saved: started.clone(),
            started: internet,
            running: NetworkStatus::External,
        }));
        let info = |saved: NetworkSettings, running| NetworkInfo {
            saved,
            started: started.clone(),
            running,
        };
        assert!(!restart_needed(&info(
            started.clone(),
            NetworkStatus::Lan(ip)
        )));
        let renamed = NetworkSettings {
            server_name: Some("서재".into()),
            ..started.clone()
        };
        assert!(restart_needed(&info(
            renamed.clone(),
            NetworkStatus::Lan(ip)
        )));
        let default_name = NetworkSettings {
            server_name: None,
            ..started.clone()
        };
        assert!(restart_needed(&info(default_name, NetworkStatus::Lan(ip))));
        let off = NetworkSettings {
            lan_access: false,
            ..started.clone()
        };
        assert!(restart_needed(&info(off.clone(), NetworkStatus::Lan(ip))));
        let moved = NetworkSettings {
            pairing_port: 28445,
            ..started.clone()
        };
        assert!(restart_needed(&info(moved, NetworkStatus::Lan(ip))));
        // The address is gone: a restart alone changes nothing.
        let missing = NetworkStatus::AddressMissing(ip);
        assert!(!restart_needed(&info(started.clone(), missing)));
        assert!(restart_needed(&info(off, missing)));
        // Running on the defaults: whatever is saved differs.
        for running in [NetworkStatus::Refused, NetworkStatus::BindFailed] {
            assert!(restart_needed(&info(started.clone(), running)));
        }
        // Addresses from the command line: the saved settings aren't used.
        assert!(!restart_needed(&info(renamed, NetworkStatus::NotUsed)));
    }
}
