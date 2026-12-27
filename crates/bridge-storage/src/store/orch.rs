//! The orchestration records in the store (`ai-talk-orchestration.md` §2.1, schema 5): the
//! write paths of [`crate::orchestration`]. Every write starts with `ready`, works on a copy of
//! the current state, checks the rules across records ([`crate::orchestration::check`]) and
//! commits once; a refusal writes nothing.
//!
//! Audit: the owner's configuration changes (MCP registrations, verified versions, feature
//! switches, the MCP port) take a required [`AuditNote`] written in the same commit; schedule and
//! standing approval changes an optional one (the caller picks an existing event, as no
//! dedicated event exists yet). The hot paths, [`Store::advance_schedule_cursor`] and
//! [`Store::consume_standing_approval`], write no audit entry: the caller records the fire or
//! the use in `history.db` (and may add a note with `record_audit`).

use std::collections::BTreeMap;

use super::{Store, StoreError};
use crate::db::{AuditNote, State};
use crate::orchestration::{
    self as orch, AiFeatures, CliVerifiedVersionRecord, CursorAdvance, McpRegistrationRecord,
    McpRegistrations, McpSettings, ScheduleOp, ScheduleRecord, ScheduleRetryRecord, ScheduleState,
    Schedules, StandingApprovalRecord, StandingApprovals, StandingConsume, StandingUse,
    VerifiedVersions,
};

impl Store {
    fn orch_supported(&self) -> Result<(), StoreError> {
        if (self.schema.len() as u32) < crate::db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("orchestration records need schema 5"));
        }
        Ok(())
    }

    /// Check the rules across records and commit `next`, with `note` if there is one.
    fn commit_orch(&mut self, next: State, note: Option<AuditNote>) -> Result<(), StoreError> {
        orch::check(&next).map_err(StoreError::Refused)?;
        match note {
            Some(note) => self.commit_note(next, note),
            None => self.commit(next, &[]),
        }
    }

    // ---------------------------------------------------------------- schedules

    /// Add a schedule: a `draft` (an agent's `schedule_task`, a form; it expires after
    /// [`orch::DRAFT_TTL_MS`]) or an `active` one (made and approved on the PC in one step).
    /// Expired drafts are removed in the same commit and returned. `Refused` (nothing written)
    /// for a malformed record, an id in use, an expired draft, a fourth open draft of its
    /// `draftOwner`, a 33rd active schedule, or an unknown execution profile.
    pub fn create_schedule(
        &mut self,
        record: ScheduleRecord,
        now_ms: i64,
        note: Option<AuditNote>,
    ) -> Result<Vec<String>, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        let gone = orch::create_schedule(&mut next.orch.schedules, record, now_ms)
            .map_err(StoreError::Refused)?;
        self.commit_orch(next, note)?;
        Ok(gone)
    }

    /// Change the state of schedule `id` if it is still `expected` (compare and set, see
    /// [`ScheduleOp`]). Returns the new record. `Refused("the schedule has changed")` when it is
    /// not in `expected` any more; other refusals name the rule. Nothing is written on a refusal.
    pub fn apply_schedule(
        &mut self,
        id: &str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
        note: Option<AuditNote>,
    ) -> Result<ScheduleRecord, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        // SEC-PROF-11: a schedule follows its agent profile only across vendor
        // auto-approvals, checked here against the profile in the same commit.
        // A profile that moved on since the caller looked, or is not approved right now (a mark
        // before its re-approval), is a passing state: the caller tries again later.
        if let ScheduleOp::FollowVendor { profile_digest, .. } = &op {
            let s = next.orch.schedules.get(id).ok_or(StoreError::Refused("no such schedule"))?;
            let p = next
                .exec_profiles
                .get(&s.agent_profile_id)
                .ok_or(StoreError::Refused("the schedule needs a new approval"))?;
            if p.digest != *profile_digest {
                return Err(StoreError::Refused(orch::FOLLOW_PROFILE_MOVED));
            }
            if p.state != crate::exec_profiles::ExecStateRecord::Approved {
                return Err(StoreError::Refused(orch::FOLLOW_PROFILE_NOT_APPROVED));
            }
            if !p.vendor_followable(&s.profile_digest) {
                return Err(StoreError::Refused("the schedule needs a new approval"));
            }
        }
        let record = orch::apply_schedule(&mut next.orch.schedules, id, expected, op, now_ms)
            .map_err(StoreError::Refused)?;
        self.commit_orch(next, note)?;
        Ok(record)
    }

    /// Remove a schedule that is a draft or ended. `Refused` for an approved one (end it first)
    /// or an unknown id.
    pub fn remove_schedule(&mut self, id: &str, note: Option<AuditNote>) -> Result<(), StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        orch::remove_schedule(&mut next.orch.schedules, id).map_err(StoreError::Refused)?;
        self.commit_orch(next, note)
    }

    /// Remove every draft that expired at `now_ms` (the scheduler's sweep). Returns their ids;
    /// nothing is written when there are none.
    pub fn purge_schedule_drafts(&mut self, now_ms: i64) -> Result<Vec<String>, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        let gone = orch::purge_drafts(&mut next.orch.schedules, now_ms);
        if !gone.is_empty() {
            self.commit_orch(next, None)?;
        }
        Ok(gone)
    }

    /// **The fire fence, step 1** (design §11.3): move the cursor of the active schedule `id` from
    /// `expected_last_key` to `new_key` and set its next fire time (or end it), in one commit.
    /// `Ok(Conflict)` writes nothing and means **do not fire**: someone fired that occurrence
    /// already. Only after `Ok(Advanced)` may the caller claim the occurrence in `history.db`
    /// ([`crate::history::History::claim_occurrence`]) and enqueue the task. Because the cursor
    /// is in the store (rollback-protected), putting back an older `history.db` can't repeat a
    /// fire. `Refused` for a schedule that is not active, a malformed key or a time that went
    /// backwards; an unknown outcome (`Unknown`) must be settled by reading [`Self::schedules`]
    /// after the next successful request, never by firing.
    pub fn advance_schedule_cursor(
        &mut self,
        id: &str,
        expected_last_key: Option<&str>,
        new_key: &str,
        fired_at_ms: i64,
        next_due_utc_ms: Option<i64>,
    ) -> Result<CursorAdvance, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        let result = orch::advance_cursor(
            &mut next.orch.schedules,
            id,
            expected_last_key,
            new_key,
            fired_at_ms,
            next_due_utc_ms,
        )
        .map_err(StoreError::Refused)?;
        if let CursorAdvance::Advanced { .. } = result {
            self.commit_orch(next, None)?;
        }
        Ok(result)
    }

    /// Put (`Some`) or drop (`None`) the followed fire `occurrence_key` of schedule `id` (the
    /// scheduler's retry state, design §11.4: kept here so a restart neither resets a retry count
    /// nor loses a waiting retry). One commit when something changed, none otherwise; no audit
    /// entry (a hot path like the cursor: the fire itself is in `history.db`). `Refused` (nothing
    /// written) for an unknown schedule, a draft, a malformed record, a retry count that went
    /// down, or too many followed fires (see [`orch::set_retry`]).
    pub fn set_schedule_retry(
        &mut self,
        id: &str,
        occurrence_key: &str,
        record: Option<ScheduleRetryRecord>,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if orch::set_retry(&mut next.orch.schedules, id, occurrence_key, record)
            .map_err(StoreError::Refused)?
        {
            self.commit_orch(next, None)?;
        }
        Ok(())
    }

    /// Every schedule, as last committed.
    pub fn schedules(&self) -> Schedules {
        self.current.state.orch.schedules.clone()
    }

    // ---------------------------------------------------------------- standing approvals

    /// Add a standing approval signed by the active device `record.signedBy` at `now_ms`
    /// (unused, expiring within 30 days of now). `Refused` (nothing written) during an emergency
    /// lock, for a device that is unknown or revoked, an unknown target profile, a malformed
    /// record, an id in use, or past [`orch::MAX_STANDING_APPROVALS`].
    pub fn create_standing_approval(
        &mut self,
        record: StandingApprovalRecord,
        now_ms: i64,
        note: Option<AuditNote>,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let state = &self.current.state;
        if state.emergency_locked {
            return Err(StoreError::Refused("the Bridge is locked"));
        }
        if !state
            .devices
            .get(&record.signed_by)
            .is_some_and(|d| d.revoked_at.is_none())
        {
            return Err(StoreError::Refused("the signing device is not active"));
        }
        let mut next = state.clone();
        orch::create_standing(&mut next.orch.standing, record, now_ms)
            .map_err(StoreError::Refused)?;
        self.commit_orch(next, note)
    }

    /// Use one use of standing approval `id` for `use_` at `now_ms` (compare and set on its use
    /// count: of two racing uses of the last one, only the first gets `Consumed`). Only
    /// `Consumed` writes (one commit); every other answer writes nothing and means **ask the
    /// owner instead**. An unknown outcome (`Unknown`) is not a use: ask the owner.
    pub fn consume_standing_approval(
        &mut self,
        id: &str,
        use_: &StandingUse,
        now_ms: i64,
    ) -> Result<StandingConsume, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if next.emergency_locked {
            return Ok(StandingConsume::NotFound);
        }
        let result = orch::consume_standing(&mut next.orch.standing, id, use_, now_ms);
        if let StandingConsume::Consumed { .. } = result {
            self.commit_orch(next, None)?;
        }
        Ok(result)
    }

    /// Use one use of whichever standing approval covers `use_` at `now_ms` (the one expiring
    /// first, see [`orch::consume_matching_standing`]): its id, in one commit. `Ok(None)`, nothing
    /// written, when none covers it or during an emergency lock: **ask the owner instead**. An
    /// unknown outcome (`Unknown`) is not a use: ask the owner.
    pub fn consume_matching_standing_approval(
        &mut self,
        use_: &StandingUse,
        now_ms: i64,
    ) -> Result<Option<String>, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if next.emergency_locked {
            return Ok(None);
        }
        let Some((id, _)) = orch::consume_matching_standing(&mut next.orch.standing, use_, now_ms)
        else {
            return Ok(None);
        };
        self.commit_orch(next, None)?;
        Ok(Some(id))
    }

    /// Give back one use of standing approval `id` that the orchestrator took for a task it then
    /// could not store (see [`orch::restore_standing`]), in one commit. `Ok(false)`, nothing
    /// written, if there is none (revoked, purged), none of its uses is taken, or during an
    /// emergency lock (which revokes them all anyway).
    pub fn restore_standing_approval(&mut self, id: &str) -> Result<bool, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if next.emergency_locked || !orch::restore_standing(&mut next.orch.standing, id) {
            return Ok(false);
        }
        self.commit_orch(next, None)?;
        Ok(true)
    }

    /// Revoke (remove) standing approval `id`. `Ok(false)`, nothing written, if there is none.
    pub fn revoke_standing_approval(
        &mut self,
        id: &str,
        note: Option<AuditNote>,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if next.orch.standing.remove(id).is_none() {
            return Ok(false);
        }
        self.commit_orch(next, note)?;
        Ok(true)
    }

    /// Remove every standing approval that is expired or used up at `now_ms`. Returns how many;
    /// nothing is written when there are none.
    pub fn purge_standing_approvals(&mut self, now_ms: i64) -> Result<usize, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        let n = orch::purge_standing(&mut next.orch.standing, now_ms);
        if n > 0 {
            self.commit_orch(next, None)?;
        }
        Ok(n)
    }

    /// Every standing approval, as last committed.
    pub fn standing_approvals(&self) -> StandingApprovals {
        self.current.state.orch.standing.clone()
    }

    // ---------------------------------------------------------------- MCP registrations

    /// Put (add or replace) the MCP registration of `record.agentProfileId`, with one audit
    /// entry. `Refused` (nothing written) for a malformed record (a full path, a token hash
    /// outside `static_ro`, ...) or an unknown execution profile.
    pub fn put_mcp_registration(
        &mut self,
        record: McpRegistrationRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.orch_supported()?;
        if !record.well_formed_strict() {
            return Err(StoreError::Refused(
                "an MCP registration record is malformed",
            ));
        }
        let mut next = self.current.state.clone();
        next.orch.registrations.insert(record.row_id(), record);
        self.commit_orch(next, Some(note))
    }

    /// Remove the MCP registration of `profile_id`, with one audit entry. `Ok(false)`, nothing
    /// written, if there is none.
    pub fn remove_mcp_registration(
        &mut self,
        profile_id: &str,
        note: AuditNote,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        if next.orch.registrations.remove(profile_id).is_none() {
            return Ok(false);
        }
        self.commit_orch(next, Some(note))?;
        Ok(true)
    }

    pub fn mcp_registrations(&self) -> McpRegistrations {
        self.current.state.orch.registrations.clone()
    }

    // ---------------------------------------------------------------- verified CLI versions

    /// Mark a CLI version verified (the owner, on the PC, after the checklist), with one audit
    /// entry. The same adapter and version again replaces the record.
    pub fn set_cli_verified_version(
        &mut self,
        record: CliVerifiedVersionRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.orch_supported()?;
        if !record.well_formed() {
            return Err(StoreError::Refused(
                "a verified CLI version record is malformed",
            ));
        }
        let mut next = self.current.state.clone();
        next.orch.verified.insert(record.row_id(), record);
        self.commit_orch(next, Some(note))
    }

    /// Take the mark away. `Ok(false)`, nothing written, if there is none.
    pub fn remove_cli_verified_version(
        &mut self,
        adapter: &str,
        version: &str,
        note: AuditNote,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let mut next = self.current.state.clone();
        let id = CliVerifiedVersionRecord::row_id_of(adapter, version);
        if next.orch.verified.remove(&id).is_none() {
            return Ok(false);
        }
        self.commit_orch(next, Some(note))?;
        Ok(true)
    }

    pub fn cli_verified_versions(&self) -> VerifiedVersions {
        self.current.state.orch.verified.clone()
    }

    // ---------------------------------------------------------------- state rows

    /// Set the owner's feature switches (design §13, PC only) if their revision is still
    /// `expected_revision` (0 when never set): compare and set, one audit entry. `toggles` is the
    /// whole new set; only the names that are `true` are kept. `Refused` (nothing written) for
    /// another revision (`"the feature switches have changed"`) or an unknown feature name
    /// (never dropped). Returns the stored record (its revision one higher).
    pub fn set_ai_features(
        &mut self,
        expected_revision: u64,
        toggles: &BTreeMap<String, bool>,
        note: AuditNote,
    ) -> Result<AiFeatures, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let revision = self
            .current
            .state
            .orch
            .features
            .as_ref()
            .map_or(0, |f| f.revision);
        if revision != expected_revision {
            return Err(StoreError::Refused("the feature switches have changed"));
        }
        let owner_toggles =
            orch::normalize_toggles(toggles).ok_or(StoreError::Refused("unknown feature name"))?;
        let features = AiFeatures {
            owner_toggles,
            revision: revision.checked_add(1).ok_or(StoreError::Refused(
                "the feature switch revision is exhausted",
            ))?,
        };
        let mut next = self.current.state.clone();
        next.orch.features = Some(features.clone());
        self.commit_orch(next, Some(note))?;
        Ok(features)
    }

    /// The owner's feature switches, as last committed. `None`: never set, every feature off.
    pub fn ai_features(&self) -> Option<AiFeatures> {
        self.current.state.orch.features.clone()
    }

    /// Set the fixed loopback port of the MCP endpoint (PC only) if the revision is still
    /// `expected_revision` (0 when never set): compare and set, one audit entry. `Refused` for
    /// another revision (`"the MCP settings have changed"`) or port 0.
    pub fn set_mcp_settings(
        &mut self,
        expected_revision: u64,
        port: u16,
        note: AuditNote,
    ) -> Result<McpSettings, StoreError> {
        self.ready()?;
        self.orch_supported()?;
        let revision = self
            .current
            .state
            .orch
            .mcp
            .as_ref()
            .map_or(0, |m| m.revision);
        if revision != expected_revision {
            return Err(StoreError::Refused("the MCP settings have changed"));
        }
        let settings = McpSettings {
            port,
            revision: revision.checked_add(1).ok_or(StoreError::Refused(
                "the MCP settings revision is exhausted",
            ))?,
        };
        if !settings.well_formed() {
            return Err(StoreError::Refused("malformed MCP settings"));
        }
        let mut next = self.current.state.clone();
        next.orch.mcp = Some(settings);
        self.commit_orch(next, Some(note))?;
        Ok(settings)
    }

    /// The MCP settings, as last committed. `None`: never set, no MCP endpoint.
    pub fn mcp_settings(&self) -> Option<McpSettings> {
        self.current.state.orch.mcp
    }
}
