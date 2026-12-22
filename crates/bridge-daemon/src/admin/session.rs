//! Control connections after Hello: one request at a time, each mapped to its daemon call
//! (design A30.4, the command table).
//!
//! # Order for each request (A15)
//! 1. The instance: another run's request gets `instanceChanged`, and nothing runs.
//! 2. The operation table: a repeat of a stored request gets its first answer again (and runs
//!    nothing); the same ID with anything else is `idConflict`. Then the committed forced
//!    shutdown, if there is one ([`ForceRecord::compare`]), and the committed abandoned one
//!    (`AbandonRecord::compare`).
//! 3. The rate limit, except for the commands that never have one.
//! 4. Acceptance: every change that is limited by the table is decided **under the table's
//!    mutex**: `can_insert`, the daemon's own check (which changes nothing when it refuses), and
//!    `insert`. A refusal there is one of the daemon's refusals **before** acceptance. Once the
//!    daemon has accepted, the answer is `accepted` (or `lockApplied`, `revokeApplied`), and how
//!    it ended is only ever an `operationDone` outcome.
//! 5. The reply, with the `seq` of the state it carries, or a new one.
//!
//! Handlers never wait for a save. Only an audit read waits, for at most 3 s.

// A refusal is a whole `CommandResult`, one value per request (like `bridge_admin::proto`).
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::Instant;

use bridge_admin::proto::{
    AUDIT_PAGE_MAX, AbandonRecord, AuditInput, AuditPage, Command, CommandResult, DeviceInput,
    DevicesList, DevicesPage, Empty, ErrorCode, ForceRecord, ForceRefusal, ForceRepeat, ForceState,
    LockApplied, LockEpoch as WireEpoch, LockNumber as WireNumber, Mode, NotStartedReason,
    NotStored, OkResult, OperationHandle, OperationId, OperationRef, Outcome, PageLimit,
    PairingInput, PairingQr, PairingRequestInput, Request, RequestId, RevokeApplied, RevokedInput,
    SafeU64, SessionId, SessionRef, SnapshotInput, StoreErrorKind,
};
use bridge_admin::transport::{ReplyError, ServerSession, SessionReadError};
use tokio::sync::OwnedSemaphorePermit;

use super::Shared;
use super::config;
use super::limit::Bucket;
use super::map::{self, error, internal, not_started};
use super::table::{self, EndGuard, First, Lookup};
use crate::bridge::{ApprovalShown, BridgeHandle, ReadError};
use crate::conns::LockEpoch;
use crate::saves::AdminView;

/// The longest an audit read is waited for. It goes on after that, and keeps its place.
const AUDIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);

/// One reply, not sent yet. A `seq` of `None` means that there is none left: the connection is
/// closed instead (nothing can be sent that the client would take as newer).
#[allow(clippy::large_enum_variant)] // one value per reply, like `CommandResult`
enum Answer {
    Reply(Option<SafeU64>, CommandResult),
    Done(Option<SafeU64>, OperationHandle, Outcome, StoreErrorKind),
}

/// What a request needs, beyond a synchronous answer.
#[allow(clippy::large_enum_variant)] // one value per request
enum Step {
    Answer(Answer),
    Audit(PageLimit<AUDIT_PAGE_MAX>),
    Force,
    /// An SSH/DB configuration change (S5-1), answered once it is on disk.
    Config,
    Abandon,
}

pub(super) async fn run(
    mut session: ServerSession,
    shared: Arc<Shared>,
    _slot: OwnedSemaphorePermit,
) {
    let mut bucket = Bucket::new();
    loop {
        match session.next_request().await {
            Ok(Some(request)) => {
                if handle(&mut session, &shared, &mut bucket, request)
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Ok(None) => return session.finish().await,
            Err(SessionReadError::Unreadable(_)) => {
                if let Some(seq) = shared.next_seq() {
                    let _ = session.refuse_unreadable(seq).await;
                }
                return;
            }
            Err(SessionReadError::Conn(_) | SessionReadError::ReplyPending) => return,
        }
    }
}

fn reply(shared: &Shared, result: CommandResult) -> Answer {
    Answer::Reply(shared.next_seq(), result)
}

fn ok(shared: &Shared, ok: OkResult) -> Answer {
    reply(shared, CommandResult::Ok(ok))
}

/// `Err`: the connection is closed.
async fn send(session: &mut ServerSession, shared: &Shared, answer: Answer) -> Result<(), ()> {
    let sent = match answer {
        Answer::Reply(Some(seq), result) => session.reply(seq, result).await,
        Answer::Done(Some(seq), operation, outcome, error) => {
            session.reply_done(seq, &operation, outcome, error).await
        }
        Answer::Reply(None, _) | Answer::Done(None, ..) => {
            tracing::error!("the admin protocol's seq is used up; closing the connection");
            return Err(());
        }
    };
    match sent {
        Ok(()) => Ok(()),
        // A bug in this server: the command may have run, so `internal` (A30.4).
        Err(ReplyError::WrongReply) => {
            tracing::error!("bug: an admin reply did not fit its request; sending `internal`");
            let seq = shared.next_seq().ok_or(())?;
            session.reply(seq, internal()).await.map_err(|_| ())
        }
        Err(_) => Err(()),
    }
}

/// The answer to a request whose ID the table knows already, or `None` to go on. A repeat of a
/// stored request gets its first answer again (exempt from the rate limit) and runs nothing.
fn repeat(shared: &Shared, lookup: Lookup) -> Option<Answer> {
    match lookup {
        Lookup::NotStored => None,
        Lookup::Same(first) => Some(ok(shared, first.result())),
        Lookup::Conflict => Some(reply(shared, error(ErrorCode::IdConflict))),
        Lookup::OtherInstance => Some(reply(shared, error(ErrorCode::InstanceChanged))),
    }
}

/// Which commands the rate limit applies to. No wildcard.
fn rate_limited(cmd: &Command) -> bool {
    match cmd {
        Command::Snapshot(_)
        | Command::DevicesList(_)
        | Command::AuditList(_)
        | Command::OperationGet(_)
        | Command::PairingStart(_)
        | Command::PairingQr(_)
        | Command::PairingCancel(_)
        | Command::PairingApprove(_)
        | Command::PairingReject(_)
        | Command::EmergencyUnlock(_)
        | Command::ProfilesList(_)
        | Command::ProfileCreate(_)
        | Command::ProfileUpdate(_)
        | Command::ProfileDisable(_)
        | Command::SshKeysList(_)
        | Command::SshKeyImport(_)
        | Command::SshKeyRemove(_)
        | Command::HostKeysList(_)
        | Command::HostKeyApprove(_)
        | Command::HostKeyForget(_)
        | Command::ApprovalKeysList(_)
        | Command::ApprovalKeyApprove(_)
        | Command::ApprovalKeyRevoke(_)
        | Command::RoomsList(_)
        | Command::RoomRemove(_)
        | Command::NetworkGet(_)
        | Command::NetworkSet(_)
        | Command::DevicePermissionSet(_)
        | Command::ExecProfilesList(_)
        | Command::ExecProfileCreate(_)
        | Command::ExecProfileUpdate(_)
        | Command::ExecProfileReapprove(_)
        | Command::ExecProfileDisable(_)
        | Command::ExecProfileCwdLabelsSet(_)
        | Command::SshKeyReplace(_)
        | Command::PcActivity(_)
        | Command::RetentionGet(_)
        | Command::RetentionSet(_)
        | Command::HistoryClear(_)
        | Command::CliSessionsEndAll(_)
        | Command::ServerKeysGet(_)
        | Command::ServerCertRenew(_)
        | Command::ServerKeyPrepare(_)
        | Command::ServerKeyCancel(_)
        | Command::ServerKeyActivate(_)
        | Command::DeviceCaReset(_)
        | Command::ProfileSensitiveSet(_)
        | Command::BackupCreate(_)
        | Command::BackupInspect(_)
        | Command::BackupRestore(_)
        | Command::AiSettingsGet(_)
        | Command::AiSettingsSet(_)
        | Command::ExecProfileAgentSet(_)
        | Command::ExecProfileModelSet(_)
        | Command::AiModelCatalogGet(_)
        | Command::AiAgentIconSet(_)
        | Command::AiAgentIconClear(_)
        | Command::AiParticipantsList(_)
        | Command::AiProjectsList(_)
        // P3g2: CLI MCP registration (PC only).
        | Command::McpStatus(_)
        | Command::McpFeatureSet(_)
        | Command::McpPortSet(_)
        | Command::CliVerifiedSet(_)
        | Command::CliVerifiedRemove(_)
        | Command::McpDetect(_)
        | Command::McpPreview(_)
        | Command::McpApply(_)
        | Command::McpRemove(_)
        | Command::McpRestore(_)
        | Command::McpStaticTokenIssue(_)
        | Command::McpStaticTokenRevoke(_)
        // P4e: AI talk group schedules (PC only).
        | Command::ScheduleList(_)
        | Command::SchedulePause(_)
        | Command::ScheduleResume(_)
        | Command::ScheduleDelete(_)
        // Step 5: the agent browser's saved logins (PC only).
        | Command::BrowserSiteList(_)
        | Command::BrowserSiteAdd(_)
        | Command::BrowserSiteEdit(_)
        | Command::BrowserSiteRemove(_)
        | Command::BrowserApprovalRevoke(_)
        // The desktop VM idle time (PC only).
        | Command::DesktopVmGet(_)
        | Command::DesktopVmSet(_) => true,
        Command::DeviceRevoke(_)
        | Command::EmergencyLock(_)
        | Command::Shutdown(_)
        | Command::ShutdownForce(_)
        | Command::ShutdownAbandon(_) => false,
    }
}

/// What a committed forced or abandoned shutdown answers to a request, before anything else
/// runs (see [`end_repeat`]).
pub(super) enum EndRepeat {
    /// A repeat of the committed `shutdownForce`: its result again.
    Forced(ForceRecord),
    /// A repeat of the committed `shutdownAbandon`: its result again.
    Abandoned(AbandonRecord),
    /// Its ID with another command (`idConflict`), another confirmation (`shutdownFinished`),
    /// or another run (`instanceChanged`). Nothing runs.
    Refused(ErrorCode),
}

/// The committed forced shutdown first, then the committed abandon (at most one of them
/// exists: each ends the shutdown). `None`: the request has nothing to do with either.
pub(super) fn end_repeat(shared: &Shared, request: &Request) -> Option<EndRepeat> {
    if let Some(record) = shared.bridge.force_record() {
        let refused = match record.compare(request) {
            ForceRepeat::Committed => return Some(EndRepeat::Forced(record)),
            ForceRepeat::Unrelated => None,
            ForceRepeat::Conflict => Some(ErrorCode::IdConflict),
            ForceRepeat::Finished => Some(ErrorCode::ShutdownFinished),
            ForceRepeat::OtherInstance => Some(ErrorCode::InstanceChanged),
        };
        if let Some(code) = refused {
            return Some(EndRepeat::Refused(code));
        }
    }
    // The same for a committed abandon.
    if let Some(record) = shared.bridge.abandon_record() {
        let refused = match record.compare(request) {
            ForceRepeat::Committed => return Some(EndRepeat::Abandoned(record)),
            ForceRepeat::Unrelated => None,
            ForceRepeat::Conflict => Some(ErrorCode::IdConflict),
            ForceRepeat::Finished => Some(ErrorCode::ShutdownFinished),
            ForceRepeat::OtherInstance => Some(ErrorCode::InstanceChanged),
        };
        if let Some(code) = refused {
            return Some(EndRepeat::Refused(code));
        }
    }
    None
}

async fn handle(
    session: &mut ServerSession,
    shared: &Arc<Shared>,
    bucket: &mut Bucket,
    request: Request,
) -> Result<(), ()> {
    if request.instance_id != shared.instance {
        return send(
            session,
            shared,
            reply(shared, error(ErrorCode::InstanceChanged)),
        )
        .await;
    }
    let now = Instant::now();
    let lookup = table::lock(&shared.table).lookup(&request, now);
    if let Some(answer) = repeat(shared, lookup) {
        return send(session, shared, answer).await;
    }
    match end_repeat(shared, &request) {
        Some(EndRepeat::Forced(record)) => return replay(session, shared, &record).await,
        Some(EndRepeat::Abandoned(record)) => {
            return replay_abandoned(session, shared, &record).await;
        }
        Some(EndRepeat::Refused(code)) => {
            return send(session, shared, reply(shared, error(code))).await;
        }
        None => {}
    }
    if rate_limited(&request.cmd) && !bucket.take() {
        return send(
            session,
            shared,
            reply(shared, error(ErrorCode::RateLimited)),
        )
        .await;
    }
    match dispatch(shared, &request, now) {
        Step::Answer(answer) => send(session, shared, answer).await,
        Step::Audit(limit) => {
            let answer = audit(shared, limit).await;
            send(session, shared, answer).await
        }
        Step::Force => force(session, shared, &request).await,
        Step::Abandon => abandon(session, shared, &request).await,
        Step::Config => {
            let answer = config_change(shared, &request).await;
            send(session, shared, answer).await
        } // `request` is only moved by the table, inside `dispatch`'s callees.
    }
}

/// Tests only: [`dispatch`] for a command that answers at once, as its result. `None` for a
/// command that needs more (an audit read, a forced shutdown) or an answer with no `seq`.
#[cfg(all(test, windows))]
pub(super) fn dispatch_now(shared: &Arc<Shared>, request: &Request) -> Option<CommandResult> {
    match dispatch(shared, request, Instant::now()) {
        Step::Answer(Answer::Reply(Some(_), result)) => Some(result),
        Step::Answer(_) | Step::Audit(_) | Step::Force | Step::Abandon | Step::Config => None,
    }
}

/// Every command, with no wildcard.
fn dispatch(shared: &Arc<Shared>, request: &Request, now: Instant) -> Step {
    let answer = match &request.cmd {
        Command::Snapshot(_) => snapshot(shared),
        Command::DevicesList(list) => devices(shared, list),
        Command::AuditList(list) => return Step::Audit(list.limit),
        Command::OperationGet(op) => operation(shared, op, now),
        Command::PairingStart(_) => pairing_start(shared, request.clone(), now),
        Command::PairingQr(s) => pairing_qr(shared, s),
        Command::PairingCancel(s) => pairing_cancel(shared, s),
        Command::PairingApprove(a) => {
            let s = &a.shown;
            let shown = ApprovalShown {
                session_id: s.session_id.as_uuid(),
                pairing_id: s.pairing_id.as_uuid().to_string(),
                sas: s.sas.clone(),
                device_spki_fingerprint: s.device_spki_fingerprint.as_str().to_owned(),
                device_name: s.device_name.as_str().to_owned(),
                platform: s.platform.as_str().to_owned(),
            };
            pairing_approve(shared, request.clone(), shown, now)
        }
        Command::PairingReject(r) => {
            let result = match shared.admitted() {
                None => internal(),
                Some(_admitted) => {
                    let pairing = r.pairing_id.as_uuid().to_string();
                    match shared.bridge.reject_shown(r.session_id.as_uuid(), &pairing) {
                        // The rejection is in effect. Its audit entry goes on without us.
                        Ok(audit) => {
                            drop(audit);
                            CommandResult::Ok(OkResult::PairingRejected(Empty {}))
                        }
                        Err(refusal) => map::reject_refusal(refusal),
                    }
                }
            };
            reply(shared, result)
        }
        Command::DeviceRevoke(d) => device_revoke(shared, request.clone(), d.device_id, now),
        Command::EmergencyLock(_) => emergency_lock(shared, request.clone(), now),
        Command::EmergencyUnlock(u) => {
            emergency_unlock(shared, request.clone(), u.expected_lock_epoch, now)
        }
        Command::Shutdown(_) => shutdown(shared),
        Command::ShutdownForce(_) => return Step::Force,
        Command::ShutdownAbandon(_) => return Step::Abandon,
        // S5-1: reads from memory.
        Command::ProfilesList(list) => config_read(shared, |b| config::profiles(b, list)),
        Command::SshKeysList(_) => config_read(shared, config::ssh_keys),
        Command::HostKeysList(_) => config_read(shared, config::host_keys),
        Command::ApprovalKeysList(_) => config_read(shared, config::approval_keys),
        Command::RoomsList(_) => config_read(shared, config::rooms),
        Command::NetworkGet(_) => config_read(shared, config::network),
        Command::ExecProfilesList(list) => config_read(shared, |b| config::exec_profiles(b, list)),
        Command::PcActivity(_) => config_read(shared, config::pc_activity),
        Command::RetentionGet(_) => config_read(shared, config::retention),
        Command::DesktopVmGet(_) => config_read(shared, config::desktop_vm),
        Command::ServerKeysGet(_) => config_read(shared, config::server_keys),
        // AI talk group (G5): the built-in model table.
        Command::AiModelCatalogGet(c) => config_read(shared, |_| super::ai::model_catalog(c)),
        // S5-1: changes, answered once they are on disk.
        Command::ProfileCreate(_)
        | Command::ProfileUpdate(_)
        | Command::ProfileDisable(_)
        | Command::SshKeyImport(_)
        | Command::SshKeyRemove(_)
        | Command::HostKeyApprove(_)
        | Command::HostKeyForget(_)
        | Command::ApprovalKeyApprove(_)
        | Command::ApprovalKeyRevoke(_)
        | Command::RoomRemove(_)
        | Command::NetworkSet(_)
        | Command::DevicePermissionSet(_)
        | Command::ExecProfileCreate(_)
        | Command::ExecProfileUpdate(_)
        | Command::ExecProfileReapprove(_)
        | Command::ExecProfileDisable(_)
        | Command::ExecProfileCwdLabelsSet(_)
        | Command::SshKeyReplace(_)
        | Command::CliSessionsEndAll(_)
        | Command::RetentionSet(_)
        | Command::HistoryClear(_)
        | Command::ServerCertRenew(_)
        | Command::ServerKeyPrepare(_)
        | Command::ServerKeyCancel(_)
        | Command::ServerKeyActivate(_)
        | Command::DeviceCaReset(_)
        | Command::ProfileSensitiveSet(_)
        | Command::BackupCreate(_)
        | Command::BackupInspect(_)
        | Command::BackupRestore(_)
        // AI talk group (G5). The three reads go to the store or the disk: answered there too.
        | Command::AiSettingsGet(_)
        | Command::AiProjectsList(_)
        | Command::AiParticipantsList(_)
        | Command::AiSettingsSet(_)
        | Command::ExecProfileAgentSet(_)
        | Command::ExecProfileModelSet(_)
        | Command::AiAgentIconSet(_)
        | Command::AiAgentIconClear(_)
        // CLI MCP registration (P3g2): the store and the CLIs' config files, so answered there
        // too (the three reads included).
        | Command::McpStatus(_)
        | Command::McpDetect(_)
        | Command::McpPreview(_)
        | Command::McpFeatureSet(_)
        | Command::McpPortSet(_)
        | Command::CliVerifiedSet(_)
        | Command::CliVerifiedRemove(_)
        | Command::McpApply(_)
        | Command::McpRemove(_)
        | Command::McpRestore(_)
        | Command::McpStaticTokenIssue(_)
        | Command::McpStaticTokenRevoke(_)
        // AI talk group schedules (P4e): the store, so answered there too (the read included).
        | Command::ScheduleList(_)
        | Command::SchedulePause(_)
        | Command::ScheduleResume(_)
        | Command::ScheduleDelete(_)
        // The saved logins (step 5): the store, answered there too.
        | Command::BrowserSiteList(_)
        | Command::BrowserSiteAdd(_)
        | Command::BrowserSiteEdit(_)
        | Command::BrowserSiteRemove(_)
        | Command::BrowserApprovalRevoke(_)
        // The desktop VM idle time: the store, then memory.
        | Command::DesktopVmSet(_) => return Step::Config,
    };
    Step::Answer(answer)
}

/// A configuration read, or `internal` once admission is closed.
fn config_read(shared: &Shared, read: impl FnOnce(&BridgeHandle) -> CommandResult) -> Answer {
    let result = match shared.admitted() {
        None => internal(),
        Some(_admitted) => read(&shared.bridge),
    };
    reply(shared, result)
}

/// A configuration change (S5-1). Admission is decided in one synchronous call; the change
/// then runs to its end, also if this stops waiting ([`config::CHANGE_LIMIT`]).
async fn config_change(shared: &Shared, request: &Request) -> Answer {
    // CLI MCP registration (P3g2): admitted here, then waited for like any other change.
    let mcp_read = matches!(
        request.cmd,
        Command::McpStatus(_) | Command::McpDetect(_) | Command::McpPreview(_)
    );
    let is_mcp = mcp_read
        || matches!(
            request.cmd,
            Command::McpFeatureSet(_)
                | Command::McpPortSet(_)
                | Command::CliVerifiedSet(_)
                | Command::CliVerifiedRemove(_)
                | Command::McpApply(_)
                | Command::McpRemove(_)
                | Command::McpRestore(_)
                | Command::McpStaticTokenIssue(_)
                | Command::McpStaticTokenRevoke(_)
        );
    if is_mcp {
        let task = match shared.admitted() {
            None => None,
            Some(_admitted) => super::mcp_reg::change(&shared.bridge, &request.cmd),
        };
        let Some(task) = task else {
            return reply(shared, internal());
        };
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(result) => result,
            Err(_) if mcp_read => internal(),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // The agent browser's saved logins (step 5): admitted here, then waited for.
    let browser_read = matches!(request.cmd, Command::BrowserSiteList(_));
    let is_browser = browser_read
        || matches!(
            request.cmd,
            Command::BrowserSiteAdd(_)
                | Command::BrowserSiteEdit(_)
                | Command::BrowserSiteRemove(_)
                | Command::BrowserApprovalRevoke(_)
        );
    if is_browser {
        let task = match shared.admitted() {
            None => None,
            Some(_admitted) => super::browser_sites::change(&shared.bridge, &request.cmd),
        };
        let Some(task) = task else {
            return reply(shared, internal());
        };
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(result) => result,
            Err(_) if browser_read => internal(),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // AI talk group schedules (P4e): admitted here, then waited for like any other change.
    let schedule_read = matches!(request.cmd, Command::ScheduleList(_));
    let is_schedule = schedule_read
        || matches!(
            request.cmd,
            Command::SchedulePause(_) | Command::ScheduleResume(_) | Command::ScheduleDelete(_)
        );
    if is_schedule {
        let task = match shared.admitted() {
            None => None,
            Some(_admitted) => super::schedule::change(&shared.bridge, &request.cmd),
        };
        let Some(task) = task else {
            return reply(shared, internal());
        };
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(result) => result,
            Err(_) if schedule_read => internal(),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // The AI talk group (G5): admitted inside, then waited for like any other change.
    let is_ai = matches!(
        request.cmd,
        Command::AiSettingsGet(_)
            | Command::AiProjectsList(_)
            | Command::AiParticipantsList(_)
            | Command::AiSettingsSet(_)
            | Command::ExecProfileAgentSet(_)
            | Command::ExecProfileModelSet(_)
            | Command::AiAgentIconSet(_)
            | Command::AiAgentIconClear(_)
    );
    if is_ai {
        let task = match shared.admitted() {
            // Admission closed: like the other changes before admission (`internal`).
            None => None,
            Some(_admitted) => super::ai::change(&shared.bridge, &request.cmd),
        };
        let Some(task) = task else {
            return reply(shared, internal());
        };
        let read = matches!(
            request.cmd,
            Command::AiSettingsGet(_) | Command::AiProjectsList(_) | Command::AiParticipantsList(_)
        );
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(result) => result,
            // A read changed nothing: it is only `internal` (no save code fits it).
            Err(_) if read => internal(),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // Execution profiles (S5a): the files are measured first, before admission and outside the
    // change limit (`MEASURE_LIMIT`); then admitted and waited for like any other change.
    if let Some(exec) = config::exec_request(&request.cmd) {
        let exec = match exec {
            Ok(exec) => exec,
            Err(e) => return reply(shared, config::change_error(&e)),
        };
        let measuring = match shared.admitted() {
            None => return reply(shared, internal()),
            Some(_admitted) => shared.bridge.exec_measure(exec),
        };
        let change = match measuring.await {
            Ok(change) => change,
            Err(e) => return reply(shared, config::change_error(&e)),
        };
        let task = match shared.admitted() {
            None => return reply(shared, internal()),
            Some(_admitted) => shared.bridge.exec_change(change),
        };
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(Ok(done)) => config::exec_done(&done),
            Ok(Err(e)) => config::change_error(&e),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // Network settings and device permissions: admitted in the synchronous call, then waited
    // for like any other change.
    let settings = match shared.admitted() {
        None => return reply(shared, internal()),
        Some(_admitted) => config::settings_change(&shared.bridge, &request.cmd),
    };
    if let Some(task) = settings {
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(result) => result,
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    // The encrypted backup (L5): admitted here, then run to its end like any change.
    if matches!(
        request.cmd,
        bridge_admin::proto::Command::BackupCreate(_)
            | bridge_admin::proto::Command::BackupInspect(_)
            | bridge_admin::proto::Command::BackupRestore(_)
    ) {
        if shared.admitted().is_none() {
            return reply(shared, internal());
        }
        let task = config::backup_change(&shared.bridge, &request.cmd);
        let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
            Ok(Some(result)) => result,
            Ok(None) => internal(),
            Err(_) => error(ErrorCode::ConfigSaveUnknown),
        };
        return reply(shared, result);
    }
    let change = match config::change_request(&request.cmd) {
        Some(Ok(change)) => change,
        Some(Err(e)) => return reply(shared, config::change_error(&e)),
        // Only configuration changes get here.
        None => return reply(shared, internal()),
    };
    let task = match shared.admitted() {
        None => return reply(shared, internal()),
        Some(_admitted) => shared.bridge.config_change(change),
    };
    let result = match tokio::time::timeout(config::CHANGE_LIMIT, task).await {
        Ok(Ok(done)) => config::change_done(&done, &request.cmd),
        Ok(Err(e)) => config::change_error(&e),
        Err(_) => error(ErrorCode::ConfigSaveUnknown),
    };
    reply(shared, result)
}

// ------------------------------------------------------------------ state replies

/// The `seq` of a state reply, or the `internal` answer: a poisoned state, an exhausted `seq`
/// or an exhausted `devices_revision` is never sent as a state (A30.3 (b)).
fn checked(shared: &Shared, av: &AdminView) -> Result<SafeU64, Answer> {
    let seq = av.seq.and_then(|s| SafeU64::new(s).ok());
    if av.poisoned || av.view.poisoned {
        shared.poisoned();
    }
    match seq {
        Some(seq) if map::usable(av) => Ok(seq),
        // The `seq` taken with the state, if there is one, still orders this reply.
        Some(seq) => Err(Answer::Reply(Some(seq), internal())),
        None => Err(reply(shared, internal())),
    }
}

fn snapshot(shared: &Shared) -> Answer {
    if shared.admitted().is_none() {
        return reply(shared, internal());
    }
    let bridge = &shared.bridge;
    // Read apart from the state: `seq` doesn't order these (A30.3 (b)).
    let pairing = bridge.pairing_view();
    let device_count = bridge.devices().len();
    let connected = bridge.connected_device_count();
    let fingerprint = bridge.server_fingerprint();
    let av = bridge.admin_view();
    let seq = match checked(shared, &av) {
        Ok(seq) => seq,
        Err(answer) => return answer,
    };
    let pairing = pairing.as_ref().map(|p| PairingInput {
        session_id: SessionId::from_uuid(p.session_id),
        phase: map::pairing_phase(p.phase),
        remaining_ms: p.remaining_ms,
        request: p.request.as_ref().map(|r| PairingRequestInput {
            pairing_id: &r.pairing_id,
            device_name: &r.device_name,
            platform: &r.platform,
            device_spki_fingerprint: &r.device_spki_fingerprint,
            sas: r.sas.as_deref().map(String::as_str),
        }),
    });
    let input = SnapshotInput {
        lifecycle: map::lifecycle(av.view.phase),
        mode: Mode::Normal,
        server_name: bridge.server_name(),
        service_addr: Some(bridge.service_addr()),
        server_key_fingerprint: &fingerprint,
        server_cert: Some(config::server_cert_status(&bridge.keys_info())),
        first_run: bridge.is_first_run(),
        pairing,
        device_count,
        connected_device_count: connected,
        devices_revision: av.devices_revision.unwrap_or(0),
        unsaved: map::unsaved_input(&av, tokio::time::Instant::now()),
    };
    let state = OkResult::snapshot_with_channel(&input, shared.admin_channel());
    Answer::Reply(Some(seq), CommandResult::Ok(state))
}

fn devices(shared: &Shared, list: &DevicesList) -> Answer {
    if shared.admitted().is_none() {
        return reply(shared, internal());
    }
    let bridge = &shared.bridge;
    // The revision first: if the list below is already newer, the next snapshot shows a new
    // revision, and the client starts paging again.
    let av = bridge.admin_view();
    let seq = match checked(shared, &av) {
        Ok(seq) => seq,
        Err(answer) => return answer,
    };
    let records = bridge.devices();
    let connections = bridge.connections_by_device();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let inputs = records.iter().map(|r| DeviceInput {
        device_id: &r.device_id,
        name: &r.name,
        platform: &r.platform,
        serial: &r.cert_serial_hex,
        // Stored at registration since schema 2 (A33). A device registered before has none:
        // `null`, shown as "알 수 없음", never a made-up value.
        device_spki_fingerprint: r.device_spki_fingerprint.as_deref(),
        registered_at: r.registered_at.unix_timestamp(),
        expires_at: r.not_after.unix_timestamp(),
        revoked: r.revoked_at.map(|at| RevokedInput {
            at: at.unix_timestamp(),
            save: map::revocation_save(&av, &r.device_id),
        }),
        permissions: r.permissions.iter().map(String::as_str).collect(),
        connection_count: connections.get(&r.device_id).copied().unwrap_or(0),
        // A device connected now is seen now; otherwise the last time the ticker noted it.
        last_seen: if connections.get(&r.device_id).is_some_and(|n| *n > 0) {
            Some(now)
        } else {
            bridge.last_seen(&r.device_id)
        },
    });
    let revision = av.devices_revision.unwrap_or(0);
    let page = DevicesPage::build(revision, inputs, list.after, list.limit);
    Answer::Reply(Some(seq), CommandResult::Ok(OkResult::Devices(page)))
}

fn shutdown(shared: &Shared) -> Answer {
    let av = {
        let Some(_admitted) = shared.admitted() else {
            return reply(shared, internal());
        };
        // Starts the graceful shutdown, or retries failed saves. It doesn't end the process here:
        // `run_to_end` in `main.rs` does that once the shutdown is over (A30.5, slice 5).
        let _ = shared.bridge.begin_shutdown();
        shared.bridge.admin_view()
    };
    let seq = match checked(shared, &av) {
        Ok(seq) => seq,
        Err(answer) => return answer,
    };
    let input = map::unsaved_input(&av, tokio::time::Instant::now());
    let state = OkResult::shutdown_with_channel(
        map::lifecycle(av.view.phase),
        &input,
        shared.admin_channel(),
    );
    Answer::Reply(Some(seq), CommandResult::Ok(state))
}

fn operation(shared: &Shared, op: &OperationRef, now: Instant) -> Answer {
    let id = RequestId::from_uuid(op.operation_id.as_uuid());
    let found = table::lock(&shared.table).operation(id, now);
    match found {
        // Not "didn't run": it may have been evicted.
        None => ok(shared, OkResult::OperationUnknown(op.clone())),
        Some((_, None)) => ok(shared, OkResult::OperationRunning(op.clone())),
        Some((handle, Some((outcome, error)))) => {
            Answer::Done(shared.next_seq(), handle, outcome, error)
        }
    }
}

// ------------------------------------------------------------------ pairing

fn pairing_qr(shared: &Shared, s: &SessionRef) -> Answer {
    let result = match shared.admitted() {
        None => internal(),
        Some(_admitted) => match shared.bridge.pairing_qr(s.session_id.as_uuid()) {
            Ok(payload) => CommandResult::Ok(OkResult::PairingQr(PairingQr {
                session_id: s.session_id,
                payload,
            })),
            Err(refusal) => map::qr_refusal(refusal),
        },
    };
    reply(shared, result)
}

fn pairing_cancel(shared: &Shared, s: &SessionRef) -> Answer {
    let result = match shared.admitted() {
        None => internal(),
        Some(_admitted) => match shared.bridge.cancel_pairing(s.session_id.as_uuid()) {
            // The saves of withdrawn devices go on by themselves.
            Ok(withdrawn) => {
                drop(withdrawn);
                CommandResult::Ok(OkResult::PairingCancelled(s.clone()))
            }
            Err(e) => map::cancel_error(&e),
        },
    };
    reply(shared, result)
}

/// The acceptance of `pairingStart`, `pairingApprove` and `emergencyUnlock`, all under the
/// table's mutex (see the module docs). `begin` is the daemon's own acceptance: it changes
/// nothing when it refuses. The returned future is the operation, which is spawned only after
/// the table's mutex has been released, and records its end with its [`EndGuard`].
fn accept_limited<F>(
    shared: &Shared,
    request: Request,
    now: Instant,
    begin: impl FnOnce(&BridgeHandle) -> Result<F, CommandResult>,
    run: impl FnOnce(F, EndGuard) -> Task,
) -> Answer {
    let id = request.id;
    let operation_id = OperationId::from_uuid(id.as_uuid());
    let accepted = {
        let mut t = table::lock(&shared.table);
        match t.stored.can_insert(&request, now) {
            Ok(()) => {}
            Err(NotStored::Full) => {
                drop(t);
                return reply(shared, not_started(NotStartedReason::TooManyOperations));
            }
            Err(NotStored::SameId | NotStored::ForcedShutdown | NotStored::NoOperation) => {
                drop(t);
                return reply(shared, internal());
            }
        }
        let begun = match shared.admitted() {
            None => Err(internal()),
            Some(_admitted) => begin(&shared.bridge),
        };
        match begun {
            Ok(ticket) => {
                // `can_insert` said yes under this same lock.
                t.insert(request, First::Accepted(operation_id), now);
                Ok(ticket)
            }
            Err(refusal) => Err(refusal),
        }
    };
    match accepted {
        Ok(ticket) => {
            let guard = EndGuard::new(shared.table.clone(), id);
            tokio::spawn(run(ticket, guard));
            ok(
                shared,
                OkResult::Accepted(bridge_admin::proto::Accepted { operation_id }),
            )
        }
        Err(refusal) => reply(shared, refusal),
    }
}

/// The task of one accepted operation.
type Task = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

fn pairing_start(shared: &Shared, request: Request, now: Instant) -> Answer {
    accept_limited(
        shared,
        request,
        now,
        |bridge| {
            bridge
                .begin_pairing_start()
                .map_err(|r| map::start_refusal(&r))
        },
        // A `StartTicket` only runs while it is polled (A31): this task polls it to its end.
        |ticket, guard| {
            Box::pin(async move {
                let started = ticket.outcome().await.map(|session| {
                    // The QR is kept by the daemon for `pairingQr`. This copy is wiped now.
                    let id = session.session_id;
                    drop(bridge_admin::proto::QrPayloadSecret::new(session.qr));
                    id
                });
                guard.finish(map::start_outcome(&started));
            })
        },
    )
}

fn pairing_approve(
    shared: &Shared,
    request: Request,
    shown: ApprovalShown,
    now: Instant,
) -> Answer {
    accept_limited(
        shared,
        request,
        now,
        |bridge| {
            bridge
                .begin_approve(&shown)
                .map_err(|r| map::approve_refusal(&r))
        },
        |ticket, guard| {
            Box::pin(async move {
                let approved = ticket.outcome().await.map(|record| record.device_id);
                guard.finish(map::approve_outcome(&approved));
            })
        },
    )
}

fn emergency_unlock(
    shared: &Shared,
    request: Request,
    expected: WireEpoch,
    now: Instant,
) -> Answer {
    accept_limited(
        shared,
        request,
        now,
        |bridge| match LockEpoch::from_wire(expected.to_daemon()) {
            None => Err(error(ErrorCode::LockEpochMismatch)),
            Some(epoch) => bridge.begin_unlock(epoch).map_err(map::unlock_refusal),
        },
        |ticket, guard| {
            Box::pin(async move {
                let outcome = ticket.outcome().await;
                guard.finish(map::unlock_outcome(&outcome));
            })
        },
    )
}

// ------------------------------------------------------------------ lock and revoke

/// **Never refused**, also not with a full table (A27): it isn't limited by the table, and the
/// lock is applied whatever happens to the bookkeeping. Only a closed admission (the end of the
/// process, slice 5) answers `internal` without applying it.
///
/// The table is looked up again **in the same hold** as the insert (A32): two sessions that send
/// the same request ID at the same time apply the lock once, and the other one gets the first
/// answer again.
fn emergency_lock(shared: &Shared, request: Request, now: Instant) -> Answer {
    let id = request.id;
    let (applied, first) = {
        #[cfg(test)]
        shared.run_test_hook(&shared.before_table);
        let mut t = table::lock(&shared.table);
        let lookup = t.lookup(&request, now);
        if !matches!(lookup, Lookup::NotStored) {
            drop(t);
            return repeat(shared, lookup).unwrap_or_else(|| reply(shared, internal()));
        }
        let applied = {
            let Some(_admitted) = shared.admitted() else {
                drop(t);
                return reply(shared, internal());
            };
            shared.bridge.lock_now()
        };
        let first = LockApplied {
            lock_epoch: WireEpoch::from_daemon(applied.epoch.to_wire()),
            lock_number: WireNumber::from_daemon(applied.number.for_display()),
            connections_cut: map::count_u32(applied.connections_cut),
            persistence: applied.persistence,
        };
        t.insert(request, First::Lock(first.clone()), now);
        (applied, first)
    };
    let seq = applied.seq.and_then(|s| SafeU64::new(s).ok());
    let guard = EndGuard::new(shared.table.clone(), id);
    let (epoch, number) = (first.lock_epoch, first.lock_number);
    tokio::spawn(async move {
        let saved = applied.saved().await;
        guard.finish(map::lock_outcome(epoch, number, saved));
    });
    match seq {
        Some(seq) => Answer::Reply(Some(seq), CommandResult::Ok(OkResult::LockApplied(first))),
        // Locked all the same.
        None => reply(shared, internal()),
    }
}

/// Never refused because of the table either. `deviceNotFound` stores nothing. Looked up and
/// stored in one hold of the table, like [`emergency_lock`].
fn device_revoke(
    shared: &Shared,
    request: Request,
    device_id: bridge_admin::proto::DeviceId,
    now: Instant,
) -> Answer {
    let id = request.id;
    let operation_id = OperationId::from_uuid(id.as_uuid());
    let applied = {
        #[cfg(test)]
        shared.run_test_hook(&shared.before_table);
        let mut t = table::lock(&shared.table);
        let lookup = t.lookup(&request, now);
        if !matches!(lookup, Lookup::NotStored) {
            drop(t);
            return repeat(shared, lookup).unwrap_or_else(|| reply(shared, internal()));
        }
        let applied = {
            let Some(_admitted) = shared.admitted() else {
                drop(t);
                return reply(shared, internal());
            };
            shared.bridge.begin_revoke(&device_id.as_uuid().to_string())
        };
        let Some(applied) = applied else {
            drop(t);
            return reply(shared, error(ErrorCode::DeviceNotFound));
        };
        let first = RevokeApplied {
            device_id,
            operation_id,
        };
        t.insert(request, First::Revoke(first), now);
        applied
    };
    let newly_cut = applied.newly_cut();
    let guard = EndGuard::new(shared.table.clone(), id);
    tokio::spawn(async move {
        let saved = applied.saved().await;
        guard.finish(map::revoke_outcome(device_id, newly_cut, saved));
    });
    ok(
        shared,
        OkResult::RevokeApplied(RevokeApplied {
            device_id,
            operation_id,
        }),
    )
}

// ------------------------------------------------------------------ audit

async fn audit(shared: &Shared, limit: PageLimit<AUDIT_PAGE_MAX>) -> Answer {
    let busy = || reply(shared, error(ErrorCode::StorageBusy));
    let Ok(slot) = shared.audit.clone().try_acquire_owned() else {
        return busy();
    };
    let read = {
        let Some(_admitted) = shared.admitted() else {
            return reply(shared, internal());
        };
        shared.bridge.audit_log(limit.get())
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    // The place is held until the read really ends, whoever waits for it.
    tokio::spawn(async move {
        let _slot = slot;
        let _ = tx.send(read.await);
    });
    match tokio::time::timeout(AUDIT_LIMIT, rx).await {
        Ok(Ok(Ok(entries))) => {
            let inputs = entries.iter().map(|e| AuditInput {
                seq: e.seq,
                at: e.at.unix_timestamp(),
                event: map::audit_event(e.event),
                device_id: e.device_id.as_deref(),
            });
            ok(shared, OkResult::Audit(AuditPage::build(inputs, limit)))
        }
        Ok(Ok(Err(ReadError::Busy))) | Err(_) => busy(),
        Ok(Ok(Err(ReadError::ShuttingDown))) => reply(shared, error(ErrorCode::ShuttingDown)),
        Ok(Ok(Err(ReadError::Store(_)))) | Ok(Err(_)) => reply(shared, internal()),
    }
}

// ------------------------------------------------------------------ forced shutdown

async fn replay(
    session: &mut ServerSession,
    shared: &Shared,
    record: &ForceRecord,
) -> Result<(), ()> {
    let seq = shared.next_seq().ok_or(())?;
    session.replay_forced(seq, record).await.map_err(|_| ())
}

/// `force_record()` was compared before. Then: one state read (with its `seq`), the prepared
/// reply, the commit **through the daemon's gate** (which compares everything again in one
/// critical section and commits there), and only then, with no mutex held, the reply.
async fn force(session: &mut ServerSession, shared: &Shared, request: &Request) -> Result<(), ()> {
    let av = {
        let Some(_admitted) = shared.admitted() else {
            return send(session, shared, reply(shared, internal())).await;
        };
        shared.bridge.admin_view()
    };
    let seq = match checked(shared, &av) {
        Ok(seq) => seq,
        Err(answer) => return send(session, shared, answer).await,
    };
    let state = ForceState {
        seq,
        phase: map::force_phase(&av.view),
        unsaved: map::unsaved_input(&av, tokio::time::Instant::now()),
    };
    let refusal = match session.prepare_force(&state) {
        // A bug: the last request isn't this `shutdownForce`.
        None => ForceRefusal::StateUnclear,
        Some(Err(refusal)) => refusal,
        Some(Ok(prepared)) => {
            let committed = match shared.admitted() {
                None => {
                    drop(prepared);
                    Err(ForceRefusal::StateUnclear)
                }
                Some(_admitted) => {
                    #[cfg(test)]
                    shared.run_test_hook(&shared.before_commit);
                    prepared.commit(&shared.bridge.force_gate())
                }
            };
            match committed {
                Ok(committed) => {
                    tracing::warn!(
                        "a forced shutdown was committed over the admin channel. Unsaved locks and \
                         revocations may be lost. The exit thread ends the process (code 3)"
                    );
                    // Whatever happens to the reply, the commit stays.
                    return committed.send().await.map_err(|_| ());
                }
                Err(refusal) => refusal,
            }
        }
    };
    // Another connection may have committed meanwhile. A repeat of it gets its result again.
    if refusal == ForceRefusal::ShutdownFinished
        && let Some(record) = shared.bridge.force_record()
        && record.compare(request) == ForceRepeat::Committed
    {
        return replay(session, shared, &record).await;
    }
    send(session, shared, reply(shared, refusal.into_result())).await
}

// ------------------------------------------------------------------ abandoned shutdown

async fn replay_abandoned(
    session: &mut ServerSession,
    shared: &Shared,
    record: &AbandonRecord,
) -> Result<(), ()> {
    let seq = shared.next_seq().ok_or(())?;
    session.replay_abandoned(seq, record).await.map_err(|_| ())
}

/// `shutdownAbandon` (A30-가): both records were compared before. Then a `seq`, the prepared
/// reply, the commit **through the daemon's gate**, which decides everything in one critical
/// section (also with a poisoned state, see `SavesGate`), and only then, with no mutex held,
/// the reply. No state read comes first: under a poisoned state, a state read would only be
/// `internal`, and the gate reads the state itself.
async fn abandon(
    session: &mut ServerSession,
    shared: &Shared,
    request: &Request,
) -> Result<(), ()> {
    let Some(seq) = shared.next_seq() else {
        return send(session, shared, reply(shared, internal())).await;
    };
    let refusal = match session.prepare_abandon(seq) {
        // A bug: the last request isn't this `shutdownAbandon`.
        None => ForceRefusal::StateUnclear,
        Some(Err(refusal)) => refusal,
        Some(Ok(prepared)) => {
            let committed = match shared.admitted() {
                None => {
                    drop(prepared);
                    Err(ForceRefusal::StateUnclear)
                }
                Some(_admitted) => {
                    #[cfg(test)]
                    shared.run_test_hook(&shared.before_commit);
                    prepared.commit(&shared.bridge.abandon_gate())
                }
            };
            match committed {
                Ok(committed) => {
                    tracing::warn!(
                        "a stuck shutdown was abandoned over the admin channel, with nothing \
                         unsaved. Whether everything was saved is not known. The exit thread \
                         ends the process (code 5)"
                    );
                    return committed.send().await.map_err(|_| ());
                }
                Err(refusal) => refusal,
            }
        }
    };
    if refusal == ForceRefusal::ShutdownFinished
        && let Some(record) = shared.bridge.abandon_record()
        && record.compare(request) == ForceRepeat::Committed
    {
        return replay_abandoned(session, shared, &record).await;
    }
    send(session, shared, reply(shared, refusal.into_result())).await
}
