//! Async front end. One dedicated thread owns the store (SQLite connection, keys, directory
//! lock), so no disk or DPAPI call ever runs on the Tokio event loop. The job queue is bounded:
//! when it is full, callers wait without blocking a thread.

use bridge_security::registry::DeviceRecord;
use bridge_security::update::UpdateState;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};

use crate::db::AuditEntry;
use crate::store::{Loaded, OpenError, RevokeResult, Store, StoreCause, StoreError, StoreOptions};

const QUEUE: usize = 32;

type Job = Box<dyn FnOnce(&mut Store) + Send>;

enum Msg {
    Run(Job),
    Close,
}

/// How the storage worker ended. Known only once its thread has really ended, see [`spawn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerEnd {
    /// It dropped the store, which closes the database and then releases the directory. Or it
    /// never had one, because the store did not open.
    Finished,
    /// It panicked. So it is not known whether the database was closed, and nothing can be saved
    /// any more.
    Died,
}

/// Run `worker` on a thread of its own. A second thread only joins it. So the end is reported
/// once **no code of the worker can run any more**, even after a panic: `JoinHandle::join` waits
/// for the thread itself (on Windows with `WaitForSingleObject`). An answer from the worker, or
/// its closed queue, would not prove that. If the worker never ends, this reports nothing.
/// Nothing is polled, and no store call is needed.
fn spawn(worker: impl FnOnce() + Send + 'static) -> io::Result<watch::Receiver<Option<WorkerEnd>>> {
    let (tx, ended) = watch::channel(None);
    std::thread::Builder::new()
        .name("agettalk-store-end".into())
        .spawn(move || {
            let thread = std::thread::Builder::new().name("agettalk-store".into());
            let end = match thread.spawn(worker).map(|worker| worker.join()) {
                Ok(Ok(())) => WorkerEnd::Finished,
                Ok(Err(_panic)) => WorkerEnd::Died,
                // It never started, so it never used anything. Its answer is missing.
                Err(_) => WorkerEnd::Finished,
            };
            tx.send_replace(Some(end));
        })?;
    Ok(ended)
}

/// Waits until the worker's thread has ended. Never returns if that cannot be proven.
async fn wait_for_end(mut ended: watch::Receiver<Option<WorkerEnd>>) -> WorkerEnd {
    if let Ok(end) = ended.wait_for(Option::is_some).await
        && let Some(end) = *end
    {
        return end;
    }
    std::future::pending().await
}

/// Handle to the storage worker. When every clone is gone, the worker finishes the queued jobs
/// and releases the data directory; [`StoreHandle::close`] does the same and waits for it.
///
/// Dropping a call's future does not cancel a job that is already queued.
#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<Msg>,
    /// Set before the worker is asked to stop. If it is gone without this, it died.
    closing: Arc<AtomicBool>,
    /// `None` until the worker's thread has ended.
    ended: watch::Receiver<Option<WorkerEnd>>,
}

impl StoreHandle {
    /// Open the store, or create it if the data directory is empty. See [`OpenError`]. When this
    /// returns an error, the worker's thread has ended.
    pub async fn open(opts: StoreOptions) -> Result<(Self, Loaded), OpenError> {
        let (tx, mut rx) = mpsc::channel::<Msg>(QUEUE);
        let (opened_tx, opened_rx) = oneshot::channel();
        let ended = spawn(move || {
            let mut store = match Store::open(opts) {
                Ok((store, loaded)) => {
                    if opened_tx.send(Ok(loaded)).is_err() {
                        return;
                    }
                    store
                }
                Err(e) => {
                    let _ = opened_tx.send(Err(e));
                    return;
                }
            };
            while let Some(msg) = rx.blocking_recv() {
                match msg {
                    Msg::Run(job) => job(&mut store),
                    // Refuse new jobs, and finish the ones already accepted. Then this loop ends,
                    // and the store is dropped.
                    Msg::Close => rx.close(),
                }
            }
        })
        .map_err(|_| OpenError::Worker)?;
        match opened_rx.await.unwrap_or(Err(OpenError::Worker)) {
            Ok(loaded) => {
                let closing = Arc::default();
                Ok((Self { tx, closing, ended }, loaded))
            }
            Err(e) => {
                wait_for_end(ended).await;
                Err(e)
            }
        }
    }

    /// A worker that died never comes back, so that is permanent. Only a requested close is a
    /// normal `Closed`.
    fn died_cause() -> StoreCause {
        StoreCause::permanent("the storage worker stopped")
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |store| {
            let _ = tx.send(f(store));
        });
        if self.tx.send(Msg::Run(job)).await.is_err() {
            // The job was never accepted, so nothing was written in either case.
            return Err(if self.closing.load(Ordering::SeqCst) {
                StoreError::Closed
            } else {
                StoreError::NotSaved(Self::died_cause())
            });
        }
        // Accepted but never answered: the worker died, possibly mid-write.
        rx.await
            .map_err(|_| StoreError::Unknown(Self::died_cause()))?
    }

    /// Returns `Ok` only once the registration is on disk. Never deliver a certificate before.
    pub async fn register_device(&self, rec: DeviceRecord) -> Result<(), StoreError> {
        self.run(move |s| s.register_device(rec)).await
    }

    /// Idempotent. On any error the device may be active again after a restart: retry.
    pub async fn revoke_device(
        &self,
        device_id: &str,
        at: OffsetDateTime,
    ) -> Result<RevokeResult, StoreError> {
        let id = device_id.to_string();
        self.run(move |s| s.revoke_device(&id, at)).await
    }

    /// Change the room records in one commit. `Ok` only once it is on disk.
    pub async fn save_rooms(&self, ops: Vec<crate::rooms::RoomsOp>) -> Result<(), StoreError> {
        self.run(move |s| s.save_rooms(ops)).await
    }

    /// [`Self::save_rooms`] with one audit entry in the same commit.
    pub async fn save_rooms_audited(
        &self,
        ops: Vec<crate::rooms::RoomsOp>,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_rooms_audited(ops, note)).await
    }

    /// A new execution profile with one audit entry, in one commit. `Ok` only once it is on disk.
    pub async fn create_exec_profile(
        &self,
        record: crate::exec_profiles::ExecProfileRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.create_exec_profile(record, note)).await
    }

    /// Replace an execution profile whose digest is still `expected_digest`, with one audit
    /// entry, in one commit.
    pub async fn update_exec_profile(
        &self,
        expected_digest: [u8; 32],
        record: crate::exec_profiles::ExecProfileRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.update_exec_profile(expected_digest, record, note))
            .await
    }

    /// The state of an execution profile whose digest is still `expected_digest`, with one audit
    /// entry, in one commit.
    pub async fn set_exec_profile_state(
        &self,
        id: &str,
        expected_digest: [u8; 32],
        state: crate::exec_profiles::ExecStateRecord,
        reasons: Vec<String>,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = id.to_string();
        self.run(move |s| s.set_exec_profile_state(&id, expected_digest, state, reasons, note))
            .await
    }

    /// Every execution profile, as last committed.
    pub async fn exec_profiles(&self) -> Result<crate::exec_profiles::ExecProfiles, StoreError> {
        self.run(|s| Ok(s.exec_profiles())).await
    }

    /// The agent metadata (handle, adapter kind, icon) of a profile whose digest is still
    /// `expected_digest`, with one audit entry, in one commit. The digest does not change.
    pub async fn set_exec_profile_agent(
        &self,
        id: &str,
        expected_digest: [u8; 32],
        agent: crate::exec_profiles::ExecAgentRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = id.to_string();
        self.run(move |s| s.set_exec_profile_agent(&id, expected_digest, agent, note))
            .await
    }

    /// Invite or change an AI group participant, with one audit entry, in one commit.
    pub async fn put_ai_participant(
        &self,
        record: crate::ai_group::ParticipantRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.put_ai_participant(record, note)).await
    }

    /// Remove an AI group participant (row id `<groupId>:<profileId>`), with one audit entry.
    pub async fn remove_ai_participant(
        &self,
        id: &str,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = id.to_string();
        self.run(move |s| s.remove_ai_participant(&id, note)).await
    }

    /// Every AI group participant, as last committed.
    pub async fn ai_participants(&self) -> Result<crate::ai_group::Participants, StoreError> {
        self.run(|s| Ok(s.ai_participants())).await
    }

    /// The AI group's root folder, as last committed.
    pub async fn ai_settings(&self) -> Result<Option<crate::ai_group::AiSettings>, StoreError> {
        self.run(|s| Ok(s.ai_settings())).await
    }

    /// Remember (or forget) a lane's CLI conversation. See `Store::set_ai_lane_session`.
    pub async fn set_ai_lane_session(
        &self,
        room_id: &str,
        record: Option<crate::ai_group::LaneSessionRecord>,
    ) -> Result<(), StoreError> {
        let room_id = room_id.to_string();
        self.run(move |s| s.set_ai_lane_session(&room_id, record))
            .await
    }

    /// Every lane's remembered CLI conversation, as last committed.
    pub async fn ai_lane_sessions(&self) -> Result<crate::ai_group::LaneSessions, StoreError> {
        self.run(|s| Ok(s.ai_lane_sessions())).await
    }

    /// Compare-and-set the AI group's root folder, with one audit entry, in one commit. See
    /// `Store::set_ai_settings`: `root_changed` means every running lane must end.
    pub async fn set_ai_settings(
        &self,
        expected_revision: u64,
        root_canonical: String,
        root_file_id: crate::exec_profiles::FileIdRecord,
        note: crate::db::AuditNote,
    ) -> Result<crate::ai_group::AiSettingsChange, StoreError> {
        self.run(move |s| s.set_ai_settings(expected_revision, root_canonical, root_file_id, note))
            .await
    }

    // ------------------------------------------------------------ orchestration (schema 5)

    /// Add a schedule (draft or active); returns the expired drafts removed in the same commit.
    /// See `Store::create_schedule`.
    pub async fn create_schedule(
        &self,
        record: crate::orchestration::ScheduleRecord,
        now_ms: i64,
        note: Option<crate::db::AuditNote>,
    ) -> Result<Vec<String>, StoreError> {
        self.run(move |s| s.create_schedule(record, now_ms, note))
            .await
    }

    /// Compare-and-set a schedule's state. See `Store::apply_schedule`.
    pub async fn apply_schedule(
        &self,
        id: &str,
        expected: crate::orchestration::ScheduleState,
        op: crate::orchestration::ScheduleOp,
        now_ms: i64,
        note: Option<crate::db::AuditNote>,
    ) -> Result<crate::orchestration::ScheduleRecord, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.apply_schedule(&id, expected, op, now_ms, note))
            .await
    }

    /// Remove a draft or ended schedule. See `Store::remove_schedule`.
    pub async fn remove_schedule(
        &self,
        id: &str,
        note: Option<crate::db::AuditNote>,
    ) -> Result<(), StoreError> {
        let id = id.to_string();
        self.run(move |s| s.remove_schedule(&id, note)).await
    }

    /// Remove the drafts that expired at `now_ms`; returns their ids.
    pub async fn purge_schedule_drafts(&self, now_ms: i64) -> Result<Vec<String>, StoreError> {
        self.run(move |s| s.purge_schedule_drafts(now_ms)).await
    }

    /// The fire fence, step 1: compare-and-set the schedule's cursor. `Conflict` means do not
    /// fire. See `Store::advance_schedule_cursor`.
    pub async fn advance_schedule_cursor(
        &self,
        id: &str,
        expected_last_key: Option<&str>,
        new_key: &str,
        fired_at_ms: i64,
        next_due_utc_ms: Option<i64>,
    ) -> Result<crate::orchestration::CursorAdvance, StoreError> {
        let (id, new_key) = (id.to_string(), new_key.to_string());
        let expected = expected_last_key.map(str::to_string);
        self.run(move |s| {
            s.advance_schedule_cursor(
                &id,
                expected.as_deref(),
                &new_key,
                fired_at_ms,
                next_due_utc_ms,
            )
        })
        .await
    }

    /// Put or drop one followed fire (retry state) of a schedule. See
    /// `Store::set_schedule_retry`.
    pub async fn set_schedule_retry(
        &self,
        id: &str,
        occurrence_key: &str,
        record: Option<crate::orchestration::ScheduleRetryRecord>,
    ) -> Result<(), StoreError> {
        let (id, key) = (id.to_string(), occurrence_key.to_string());
        self.run(move |s| s.set_schedule_retry(&id, &key, record))
            .await
    }

    /// Every schedule, as last committed.
    pub async fn schedules(&self) -> Result<crate::orchestration::Schedules, StoreError> {
        self.run(|s| Ok(s.schedules())).await
    }

    /// Add a standing approval. See `Store::create_standing_approval`.
    pub async fn create_standing_approval(
        &self,
        record: crate::orchestration::StandingApprovalRecord,
        now_ms: i64,
        note: Option<crate::db::AuditNote>,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.create_standing_approval(record, now_ms, note))
            .await
    }

    /// Use one use of a standing approval (compare and set). See
    /// `Store::consume_standing_approval`.
    pub async fn consume_standing_approval(
        &self,
        id: &str,
        use_: crate::orchestration::StandingUse,
        now_ms: i64,
    ) -> Result<crate::orchestration::StandingConsume, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.consume_standing_approval(&id, &use_, now_ms))
            .await
    }

    /// Use one use of whichever standing approval covers `use_` (compare and set); its id, or
    /// `None` when none does. See `Store::consume_matching_standing_approval`.
    pub async fn consume_matching_standing_approval(
        &self,
        use_: crate::orchestration::StandingUse,
        now_ms: i64,
    ) -> Result<Option<String>, StoreError> {
        self.run(move |s| s.consume_matching_standing_approval(&use_, now_ms))
            .await
    }

    /// Give back one use of a standing approval whose task was not stored; `false` if nothing
    /// changed. See `Store::restore_standing_approval`.
    pub async fn restore_standing_approval(&self, id: &str) -> Result<bool, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.restore_standing_approval(&id)).await
    }

    /// Revoke a standing approval; `false` if there was none.
    pub async fn revoke_standing_approval(
        &self,
        id: &str,
        note: Option<crate::db::AuditNote>,
    ) -> Result<bool, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.revoke_standing_approval(&id, note))
            .await
    }

    /// Remove the expired and used-up standing approvals; returns how many.
    pub async fn purge_standing_approvals(&self, now_ms: i64) -> Result<usize, StoreError> {
        self.run(move |s| s.purge_standing_approvals(now_ms)).await
    }

    /// Every standing approval, as last committed.
    pub async fn standing_approvals(
        &self,
    ) -> Result<crate::orchestration::StandingApprovals, StoreError> {
        self.run(|s| Ok(s.standing_approvals())).await
    }

    /// Put an MCP registration, with one audit entry.
    pub async fn put_mcp_registration(
        &self,
        record: crate::orchestration::McpRegistrationRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.put_mcp_registration(record, note))
            .await
    }

    /// Remove an MCP registration, with one audit entry; `false` if there was none.
    pub async fn remove_mcp_registration(
        &self,
        profile_id: &str,
        note: crate::db::AuditNote,
    ) -> Result<bool, StoreError> {
        let id = profile_id.to_string();
        self.run(move |s| s.remove_mcp_registration(&id, note))
            .await
    }

    pub async fn mcp_registrations(
        &self,
    ) -> Result<crate::orchestration::McpRegistrations, StoreError> {
        self.run(|s| Ok(s.mcp_registrations())).await
    }

    /// Add or replace a saved browser login, with one audit entry (schema 6).
    pub async fn put_browser_site(
        &self,
        record: crate::browser::BrowserSiteRecord,
        expected_revision: Option<u64>,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.put_browser_site(record, expected_revision, note))
            .await
    }

    /// Remove a saved browser login and its approvals; `false` if there was none.
    pub async fn remove_browser_site(
        &self,
        id: &str,
        note: crate::db::AuditNote,
    ) -> Result<bool, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.remove_browser_site(&id, note)).await
    }

    /// Remember a phone approval of a browser login fill.
    pub async fn put_browser_approval(
        &self,
        record: crate::browser::BrowserApprovalRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.put_browser_approval(record, note))
            .await
    }

    /// Revoke a remembered approval; `false` if there was none.
    pub async fn remove_browser_approval(
        &self,
        id: &str,
        note: crate::db::AuditNote,
    ) -> Result<bool, StoreError> {
        let id = id.to_string();
        self.run(move |s| s.remove_browser_approval(&id, note))
            .await
    }

    pub async fn browser_sites(&self) -> Result<crate::browser::BrowserSites, StoreError> {
        self.run(|s| Ok(s.browser_sites())).await
    }

    pub async fn browser_approvals(
        &self,
    ) -> Result<crate::browser::BrowserApprovals, StoreError> {
        self.run(|s| Ok(s.browser_approvals())).await
    }

    /// Mark a CLI version verified, with one audit entry.
    pub async fn set_cli_verified_version(
        &self,
        record: crate::orchestration::CliVerifiedVersionRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.set_cli_verified_version(record, note))
            .await
    }

    /// Take a verified mark away, with one audit entry; `false` if there was none.
    pub async fn remove_cli_verified_version(
        &self,
        adapter: &str,
        version: &str,
        note: crate::db::AuditNote,
    ) -> Result<bool, StoreError> {
        let (adapter, version) = (adapter.to_string(), version.to_string());
        self.run(move |s| s.remove_cli_verified_version(&adapter, &version, note))
            .await
    }

    pub async fn cli_verified_versions(
        &self,
    ) -> Result<crate::orchestration::VerifiedVersions, StoreError> {
        self.run(|s| Ok(s.cli_verified_versions())).await
    }

    /// Compare-and-set the owner's feature switches, with one audit entry.
    pub async fn set_ai_features(
        &self,
        expected_revision: u64,
        toggles: std::collections::BTreeMap<String, bool>,
        note: crate::db::AuditNote,
    ) -> Result<crate::orchestration::AiFeatures, StoreError> {
        self.run(move |s| s.set_ai_features(expected_revision, &toggles, note))
            .await
    }

    pub async fn ai_features(
        &self,
    ) -> Result<Option<crate::orchestration::AiFeatures>, StoreError> {
        self.run(|s| Ok(s.ai_features())).await
    }

    /// Compare-and-set the MCP port, with one audit entry.
    pub async fn set_mcp_settings(
        &self,
        expected_revision: u64,
        port: u16,
        note: crate::db::AuditNote,
    ) -> Result<crate::orchestration::McpSettings, StoreError> {
        self.run(move |s| s.set_mcp_settings(expected_revision, port, note))
            .await
    }

    pub async fn mcp_settings(
        &self,
    ) -> Result<Option<crate::orchestration::McpSettings>, StoreError> {
        self.run(|s| Ok(s.mcp_settings())).await
    }

    /// Store a checked custom agent icon; returns its id (SHA-256 hex).
    pub async fn put_agent_icon(&self, png: Vec<u8>) -> Result<String, StoreError> {
        self.run(move |s| s.put_agent_icon(png)).await
    }

    /// The bytes of a stored custom agent icon.
    pub async fn agent_icon(&self, id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let id = id.to_string();
        self.run(move |s| Ok(s.agent_icon(&id))).await
    }

    /// Remove the custom icons that no profile uses. Returns how many went.
    pub async fn gc_agent_icons(&self) -> Result<usize, StoreError> {
        self.run(|s| s.gc_agent_icons()).await
    }

    /// Save the `history.db` checkpoint. `Ok` only once it is on disk. See
    /// [`crate::history::History::checkpoint`] for when to call this. A `Refused` that says the
    /// checkpoint "must not go backwards" means the store already holds a newer value: treat it as
    /// saved.
    pub async fn save_history_checkpoint(
        &self,
        checkpoint: crate::history::HistoryCheckpoint,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_history_checkpoint(checkpoint))
            .await
    }

    /// One audit entry. `Ok` only once it is on disk.
    pub async fn record_audit(&self, note: crate::db::AuditNote) -> Result<(), StoreError> {
        self.run(move |s| s.record_audit(note)).await
    }

    /// The network settings with one audit entry, in one commit. `Ok` only once it is on disk.
    pub async fn save_network(
        &self,
        settings: crate::network::NetworkSettings,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_network(settings, note)).await
    }

    /// When devices were last seen connected (J1), in one commit without an audit entry.
    pub async fn save_last_seen(&self, seen: crate::retention::LastSeen) -> Result<(), StoreError> {
        self.run(move |s| s.save_last_seen(seen)).await
    }

    /// The retention periods with one audit entry, in one commit (H4).
    pub async fn save_retention(
        &self,
        retention: crate::retention::Retention,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_retention(retention, note)).await
    }

    /// The owner's desktop VM setting with one audit entry, in one commit.
    pub async fn save_desktop_vm(
        &self,
        settings: crate::desktop_vm::DesktopVmSettings,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_desktop_vm(settings, note)).await
    }

    /// Prune audit entries older than `cutoff`, at most `max` of the oldest (H4). How many went.
    pub async fn prune_audit_before(
        &self,
        cutoff: OffsetDateTime,
        max: usize,
    ) -> Result<usize, StoreError> {
        self.run(move |s| s.prune_audit_before(cutoff, max)).await
    }

    /// One permission of an active device, with one audit entry, in one commit.
    pub async fn set_device_permission(
        &self,
        device_id: &str,
        permission: &'static str,
        on: bool,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = device_id.to_string();
        self.run(move |s| s.set_device_permission(&id, permission, on, note))
            .await
    }

    /// A device certificate renewal with its audit entry, in one commit. `Ok` only once it is on
    /// disk.
    pub async fn renew_device_cert(
        &self,
        device_id: &str,
        presented_serial: &str,
        new_serial_hex: &str,
        new_not_after: OffsetDateTime,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let (id, presented, new) = (
            device_id.to_string(),
            presented_serial.to_string(),
            new_serial_hex.to_string(),
        );
        self.run(move |s| s.renew_device_cert(&id, &presented, &new, new_not_after, at))
            .await
    }

    /// Drops the grace certificate of a device that used its current certificate `serial_hex`.
    pub async fn confirm_device_cert(
        &self,
        device_id: &str,
        serial_hex: &str,
    ) -> Result<bool, StoreError> {
        let (id, serial) = (device_id.to_string(), serial_hex.to_string());
        self.run(move |s| s.confirm_device_cert(&id, &serial)).await
    }

    /// Announce `key` as the next server key (SEC-KEY-04). `Ok` only once it is on disk.
    pub async fn prepare_server_key(
        &self,
        key: Arc<bridge_security::identity::NextServerKey>,
        at: OffsetDateTime,
        until: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.prepare_server_key(&key, at, until))
            .await
    }

    /// Drop the announced next server key. `Ok(false)`: none was announced.
    pub async fn cancel_server_key(&self, at: OffsetDateTime) -> Result<bool, StoreError> {
        self.run(move |s| s.cancel_server_key(at)).await
    }

    /// A device keeps the next pin. `Ok(false)`: nothing to note.
    pub async fn ack_server_key(
        &self,
        device_id: &str,
        fingerprint: &str,
    ) -> Result<bool, StoreError> {
        let (id, fp) = (device_id.to_string(), fingerprint.to_string());
        self.run(move |s| s.ack_server_key(&id, &fp)).await
    }

    /// Switch to the announced key (SEC-KEY-05). `Ok` only once the switch is on disk.
    pub async fn activate_server_key(
        &self,
        fingerprint: &str,
        at: OffsetDateTime,
    ) -> Result<crate::store::KeyChanged, StoreError> {
        let fp = fingerprint.to_string();
        self.run(move |s| s.activate_server_key(&fp, at)).await
    }

    /// The CA-lost procedure (SEC-KEY-07). `Ok` only once it is on disk.
    pub async fn replace_device_ca(
        &self,
        parts: Arc<bridge_security::identity::IdentityParts>,
        at: OffsetDateTime,
    ) -> Result<crate::store::KeyChanged, StoreError> {
        self.run(move |s| s.replace_device_ca(&parts, at)).await
    }

    pub async fn set_emergency(&self, locked: bool, at: OffsetDateTime) -> Result<(), StoreError> {
        self.run(move |s| s.set_emergency(locked, at)).await
    }

    pub async fn record_pairing_rejected(&self, at: OffsetDateTime) -> Result<(), StoreError> {
        self.run(move |s| s.record_pairing_rejected(at)).await
    }

    /// Input for `bridge_security::update::verify_manifest`.
    pub async fn update_state(&self) -> Result<UpdateState, StoreError> {
        self.run(|s| Ok(s.update_state())).await
    }

    pub async fn record_update_state(&self, new: UpdateState) -> Result<(), StoreError> {
        self.run(move |s| s.record_update_state(new)).await
    }

    /// The newest `limit` entries, oldest first.
    pub async fn audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        self.run(move |s| s.audit_log(limit)).await
    }

    /// Waits until the worker has ended. Returns why nothing can be saved any more if it died, and
    /// `None` if it ended normally. This also notices a worker that dies while nobody calls the
    /// store, and makes no store call itself. But it only notices one that has **ended**: a stuck
    /// worker, even one that is stuck while it panics, looks like a working one. This future
    /// holds no handle, so it does not keep the store open.
    pub fn died(&self) -> impl Future<Output = Option<StoreCause>> + Send + use<> {
        let ended = self.ended.clone();
        async move {
            match wait_for_end(ended).await {
                WorkerEnd::Finished => None,
                WorkerEnd::Died => Some(Self::died_cause()),
            }
        }
    }

    /// Finish accepted jobs, close the database and release the data directory. Later calls on
    /// any clone return [`StoreError::Closed`].
    ///
    /// **Returns only once the worker's thread has ended**, even if another call has already
    /// asked for it. From then on, nothing uses SQLCipher any more. It never returns while the
    /// worker is stuck. The error means that the worker died, so it is not known whether it
    /// closed the database.
    pub async fn close(&self) -> Result<(), StoreCause> {
        // Before the message, so no call can see the closed queue without seeing this.
        self.closing.store(true, Ordering::SeqCst);
        // Fails only if the worker is already closing or gone. Both are waited for below.
        let _ = self.tx.send(Msg::Close).await;
        self.died().await.map_or(Ok(()), Err)
    }
}
