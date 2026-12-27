//! The owner's schedule commands (P4c, PROTOCOL §13.6): `schedule.approve` (approve-v1, kind
//! `schedule.approve`), `schedule.reject`, `schedule.pause`, `schedule.resume`,
//! `schedule.delete`, `schedule.list`.
//!
//! **Who may call:** the group's command router, after its own checks — the sender is an active
//! paired device with `room.write` and the group's `manage` ACL (`exec` for approve, which
//! `ChallengeBook::verify_and_consume` checks again). The `device_id` passed here is the TLS
//! principal and is recorded as `approvedBy` / `by`; nothing here takes an identity from a
//! payload. An agent has no device, so it can never produce a [`ScheduleApprovalProof`]
//! (SEC-SCHED-13), and no text of an agent reaches this module (SEC-SCHED-15).
//!
//! **Approve round trip:** `schedule.approve{roomId, draftId}` → [`Scheduler::approval_request`]
//! (the router passes it to `ChallengeBook::issue`; refused while the kind's build gate is off,
//! map with `orch::issue_error`) → `approval.challenge` → the phone signs → `approval.sign` →
//! `ChallengeBook::verify_and_consume` with the binding rebuilt by the same call →
//! [`ScheduleApprovalProof::from_challenge`] → [`Scheduler::approve`].
//!
//! **Widening vs narrowing:** approve and resume need the `scheduler` feature and no emergency
//! lock. Reject, pause, delete and list only narrow or read and are allowed with the feature off.
//!
//! **Re-approval:** a `needs_reapproval` schedule is approved again over the **live** profile
//! digest and project file id. When the tzdb marker changed, the stored definition can't change
//! (the store keeps definitions immutable), so the approval creates a replacement record
//! (`<id>-t<marker>`, active, cursor empty, first run strictly after now) and ends the old one.

use bridge_rooms::challenge::{ApprovedChallenge, ChallengeKind, sha256};
use bridge_rooms::talk::ProjectName;
use bridge_rooms::tasks::{self, ApprovalAgent, ApprovalRequest, ApprovalScope};
use bridge_storage::AuditNote;
use bridge_storage::orchestration::{ScheduleOp, ScheduleRecord, ScheduleState};
use serde_json::{Value, json};

use super::engine::Follow;
use super::model::{self, CardCtx};
use super::ports::PortError;
use super::{KIND_CARD, KIND_CARD_UPDATE, KIND_STATE, SchedError, Scheduler};
use crate::orch::{AgentInfo, ProjectInfo};

/// Records listed at most by `schedule.list` (the store holds at most 256).
pub const MAX_LIST: usize = 256;

/// A verified, consumed `schedule.approve` signature. Made only from an [`ApprovedChallenge`]
/// (only `ChallengeBook::verify_and_consume` creates one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleApprovalProof {
    kind: ChallengeKind,
    request_id: String,
    device_id: String,
    room_id: String,
    text_digest: [u8; 32],
}

impl ScheduleApprovalProof {
    pub fn from_challenge(a: &ApprovedChallenge) -> Self {
        Self {
            kind: a.kind(),
            request_id: a.request_id().to_owned(),
            device_id: a.device_id().to_owned(),
            room_id: a.room_id().to_owned(),
            text_digest: a.text_digest(),
        }
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        kind: ChallengeKind,
        request_id: &str,
        device_id: &str,
        room_id: &str,
        text_digest: [u8; 32],
    ) -> Self {
        Self {
            kind,
            request_id: request_id.to_owned(),
            device_id: device_id.to_owned(),
            room_id: room_id.to_owned(),
            text_digest,
        }
    }
}

fn store_err(e: PortError) -> SchedError {
    match e {
        PortError::Refused(r) => SchedError::of_refusal(r),
        PortError::NotSaved | PortError::Unknown => SchedError::StoreUnavailable,
    }
}

/// The id of the record that replaces `rec` after a tzdb change.
pub fn replacement_id(rec: &ScheduleRecord) -> String {
    let mut m = model::tzdb_marker();
    m.truncate(8);
    let base = rec.id.split("-t").next().unwrap_or(&rec.id);
    format!("{base}-t{m}")
}

impl Scheduler {
    async fn find(&self, id: &str) -> Result<ScheduleRecord, SchedError> {
        self.store
            .schedules()
            .await
            .map_err(store_err)?
            .get(id)
            .cloned()
            .ok_or(SchedError::Unknown)
    }

    fn widen_ok(&self) -> Result<(), SchedError> {
        if !self.enabled() {
            return Err(SchedError::FeatureDisabled);
        }
        if self.env.emergency_locked() {
            return Err(SchedError::EmergencyLocked);
        }
        Ok(())
    }

    /// The record an approval of `rec` covers, with the live agent and project: a draft as
    /// stored (live must equal stored, else `approval.stale`); a `needs_reapproval` schedule
    /// with the live profile digest and file id (and a new id and tzdb marker when the marker
    /// changed).
    fn approval_target(
        &self,
        rec: &ScheduleRecord,
    ) -> Result<(AgentInfo, ProjectInfo, ScheduleRecord), SchedError> {
        let agent = self
            .env
            .agent(&rec.agent_profile_id)
            .filter(|a| a.active)
            .ok_or(SchedError::ApprovalStale)?;
        let project = self
            .env
            .project(&rec.project_name)
            .ok_or(SchedError::ApprovalStale)?;
        match rec.state {
            ScheduleState::Draft => {
                if agent.profile_digest != rec.profile_digest
                    || project.file_id != rec.project_file_id
                {
                    return Err(SchedError::ApprovalStale);
                }
                Ok((agent, project, rec.clone()))
            }
            ScheduleState::NeedsReapproval => {
                let mut t = rec.clone();
                t.profile_digest = agent.profile_digest;
                t.project_file_id = project.file_id.clone();
                let stale_tz = rec.intent().is_some_and(|i| model::tz_dependent(&i))
                    && rec.tzdb_version != model::tzdb_marker();
                if stale_tz {
                    t.id = replacement_id(rec);
                    t.tzdb_version = model::tzdb_marker();
                }
                Ok((agent, project, t))
            }
            _ => Err(SchedError::Conflict),
        }
    }

    fn signed_request(
        &self,
        rec: &ScheduleRecord,
        target: &ScheduleRecord,
        agent: &AgentInfo,
        bridge_id: &str,
        device_id: &str,
    ) -> Result<ApprovalRequest, SchedError> {
        let group = self
            .env
            .room_of_project(&target.project_name)
            .ok_or(SchedError::FeatureDisabled)?;
        let pname = ProjectName::new(&target.project_name).ok_or(SchedError::Invalid)?;
        let digest = model::stored_digest(target);
        let spec = model::schedule_spec(target, &agent.handle, &digest);
        tasks::schedule_approval(
            &ApprovalScope {
                bridge_id,
                device_id,
                room_id: &group,
                // A schedule has no lane session: its id stands for it, generation 0.
                session_id: &rec.id,
                generation: 0,
            },
            &rec.id,
            &ApprovalAgent {
                name: &agent.name,
                profile_id: &agent.profile_id,
                profile_digest: agent.profile_digest,
                project: &pname,
            },
            &spec,
        )
        .map_err(|_| SchedError::Invalid)
    }

    fn expired(rec: &ScheduleRecord, now: i64) -> bool {
        rec.state == ScheduleState::Draft && rec.draft_expires_at_ms.is_none_or(|e| e <= now)
    }

    /// Every draft still waiting for its owner's signature, as its `schedule.card` now, with
    /// its chat room (`""` when the room is gone), oldest first: sent again after a sync
    /// (2026-12-14), like the other things that wait for the owner. Read only. The owner's
    /// original sentence is not kept, so `originalText` is `null`.
    pub async fn pending_cards(&self) -> Vec<(String, Value)> {
        let Ok(all) = self.store.schedules().await else {
            return Vec::new();
        };
        let now = self.now_ms();
        let mut drafts: Vec<&ScheduleRecord> = all
            .values()
            .filter(|r| r.state == ScheduleState::Draft && !Self::expired(r, now))
            .collect();
        drafts.sort_by(|a, b| (a.created_at_ms, &a.id).cmp(&(b.created_at_ms, &b.id)));
        drafts
            .into_iter()
            .filter_map(|r| {
                let room = self.room_of(&r.project_name);
                let handle = self.handle_of(&r.agent_profile_id).unwrap_or_default();
                let card = model::card_payload(
                    r,
                    &CardCtx {
                        room_id: &room,
                        handle: &handle,
                        original_text: None,
                        state: "draft",
                        now_ms: now,
                        digest: model::stored_digest(r),
                    },
                )
                .ok()?;
                Some((room, card))
            })
            .collect()
    }

    /// The approve-v1 fields of `schedule.approve` for `device_id`: pass them to
    /// `ChallengeBook::issue` (and build them again as `current` for `verify_and_consume`).
    /// `feature.disabled` while the scheduler or the kind's build gate is off.
    pub async fn approval_request(
        &self,
        schedule_id: &str,
        bridge_id: &str,
        device_id: &str,
    ) -> Result<ApprovalRequest, SchedError> {
        let _one = self.op.lock().await;
        self.widen_ok()?;
        if !self.issuable() {
            return Err(SchedError::FeatureDisabled);
        }
        let rec = self.find(schedule_id).await?;
        let now = self.now_ms();
        if Self::expired(&rec, now) {
            return Err(SchedError::DraftExpired);
        }
        let (agent, _, target) = self.approval_target(&rec)?;
        let req = self.signed_request(&rec, &target, &agent, bridge_id, device_id)?;
        if rec.state == ScheduleState::NeedsReapproval {
            // The card the owner signs against: the live definition.
            let room = self.room_of(&target.project_name);
            if let Ok(card) = model::card_payload(
                &target,
                &CardCtx {
                    room_id: &room,
                    handle: &agent.handle,
                    original_text: None,
                    state: "needs_reapproval",
                    now_ms: now,
                    digest: model::stored_digest(&target),
                },
            ) {
                let mut card = card;
                card["draftId"] = json!(rec.id);
                self.emit(&room, KIND_CARD, card).await;
            }
        }
        Ok(req)
    }

    /// `approval.sign` of a `schedule.approve`, verified and consumed by the challenge book:
    /// the draft (or `needs_reapproval` schedule) becomes `active`, if the live definition still
    /// has the signed digest. Expired draft: `schedule.draft_expired`; anything changed:
    /// `approval.stale`; not a `schedule.approve` of this group: `schedule.unsigned`.
    pub async fn approve(
        &self,
        proof: &ScheduleApprovalProof,
    ) -> Result<ScheduleRecord, SchedError> {
        let _one = self.op.lock().await;
        self.widen_ok()?;
        if proof.kind != ChallengeKind::ScheduleApprove
            || proof.device_id.is_empty()
            || proof.device_id.starts_with('@')
        {
            return Err(SchedError::Unsigned);
        }
        let rec = self.find(&proof.request_id).await?;
        // Signed for the room the schedule's project is (another room's proof is stale).
        if self.env.room_of_project(&rec.project_name).as_deref() != Some(proof.room_id.as_str()) {
            return Err(SchedError::ApprovalStale);
        }
        let now = self.now_ms();
        if Self::expired(&rec, now) {
            return Err(SchedError::DraftExpired);
        }
        let (agent, project, target) = self.approval_target(&rec)?;
        // Any bridge id: it is not part of the text (the challenge book checked the binding).
        let req = self.signed_request(&rec, &target, &agent, "-", &proof.device_id)?;
        if sha256(req.text.as_bytes()) != proof.text_digest {
            return Err(SchedError::ApprovalStale);
        }
        let rule = model::recurrence_of(&target).map_err(|_| SchedError::Invalid)?;
        let next = model::next_after(&target, &rule, now)
            .map_err(|_| SchedError::Invalid)?
            .ok_or(SchedError::Invalid)?;
        let digest = model::stored_digest(&target);
        let new = if target.id == rec.id {
            self.store
                .apply_schedule(
                    &rec.id,
                    rec.state,
                    ScheduleOp::Approve {
                        approved_digest: digest,
                        approved_by: proof.device_id.clone(),
                        approved_at_ms: now,
                        profile_digest: agent.profile_digest,
                        project_file_id: project.file_id.clone(),
                        next_due_utc_ms: next.due_utc_ms,
                    },
                    now,
                )
                .await
                .map_err(store_err)?
        } else {
            let mut t = target;
            t.state = ScheduleState::Active;
            t.approved_digest = Some(digest);
            t.approved_by = Some(proof.device_id.clone());
            t.approved_at_ms = Some(now);
            t.next_due_utc_ms = Some(next.due_utc_ms);
            t.cursor_last_occurrence_key = None;
            t.cursor_fired_at_ms = None;
            t.fired_count = 0;
            // The old record keeps following its own fires; the new one starts with none.
            t.retries = Vec::new();
            t.draft_owner = None;
            t.draft_expires_at_ms = None;
            t.created_by = proof.device_id.clone();
            t.created_at_ms = now;
            self.store
                .create_schedule(t.clone(), now)
                .await
                .map_err(store_err)?;
            // The old one is not active (`needs_reapproval`): it never fires even if this fails.
            let _ = self
                .store
                .apply_schedule(&rec.id, rec.state, ScheduleOp::End, now)
                .await;
            t
        };
        let room = self.room_of(&new.project_name);
        self.emit(
            &room,
            KIND_CARD_UPDATE,
            json!({
                "v": 1, "roomId": room, "draftId": rec.id, "state": "approved",
                "scheduleId": new.id, "by": proof.device_id,
            }),
        )
        .await;
        self.emit(
            &room,
            KIND_STATE,
            model::state_payload(&room, &new, Some(&agent.handle), now, Some("approved")),
        )
        .await;
        self.wake();
        Ok(new)
    }

    /// `schedule.reject`: the owner declines a draft; it is removed.
    pub async fn reject(&self, draft_id: &str, device_id: &str) -> Result<(), SchedError> {
        let _one = self.op.lock().await;
        let rec = self.find(draft_id).await?;
        if rec.state != ScheduleState::Draft {
            return Err(SchedError::Conflict);
        }
        self.store
            .remove_schedule(draft_id)
            .await
            .map_err(store_err)?;
        let room = self.room_of(&rec.project_name);
        self.emit(
            &room,
            KIND_CARD_UPDATE,
            json!({
                "v": 1, "roomId": room, "draftId": draft_id, "state": "rejected",
                "scheduleId": null, "by": device_id,
            }),
        )
        .await;
        Ok(())
    }

    /// `schedule.pause`: `active` → `paused` (no next run).
    pub async fn pause(
        &self,
        schedule_id: &str,
        device_id: &str,
    ) -> Result<ScheduleRecord, SchedError> {
        self.pause_noted(schedule_id, device_id, None).await
    }

    /// [`Self::pause`] with an audit entry in the same commit (the PC's `schedulePause`; `by`
    /// is `pc`).
    pub async fn pause_noted(
        &self,
        schedule_id: &str,
        by: &str,
        note: Option<AuditNote>,
    ) -> Result<ScheduleRecord, SchedError> {
        let _one = self.op.lock().await;
        let rec = self.find(schedule_id).await?;
        if rec.state != ScheduleState::Active {
            return Err(SchedError::Conflict);
        }
        let now = self.now_ms();
        let new = self
            .store
            .apply_schedule_noted(
                schedule_id,
                ScheduleState::Active,
                ScheduleOp::Pause,
                now,
                note,
            )
            .await
            .map_err(store_err)?;
        self.state_changed(&new, "paused", by, now).await;
        Ok(new)
    }

    /// `schedule.resume`: `paused` → `active` without a signature, only under the approved
    /// digest (SEC-SCHED-08). A changed profile, project folder or tzdb marker makes it
    /// `needs_reapproval` instead (`schedule.needs_reapproval`). The first run is strictly after
    /// now: nothing missed while paused is run.
    pub async fn resume(
        &self,
        schedule_id: &str,
        device_id: &str,
    ) -> Result<ScheduleRecord, SchedError> {
        self.resume_noted(schedule_id, device_id, None).await
    }

    /// [`Self::resume`] with an audit entry in the same commit as the resume (the PC's
    /// `scheduleResume`). A move to `needs_reapproval` is not audited as a resume.
    pub async fn resume_noted(
        &self,
        schedule_id: &str,
        device_id: &str,
        note: Option<AuditNote>,
    ) -> Result<ScheduleRecord, SchedError> {
        let _one = self.op.lock().await;
        self.widen_ok()?;
        let rec = self.find(schedule_id).await?;
        if rec.state != ScheduleState::Paused {
            return Err(SchedError::Conflict);
        }
        let now = self.now_ms();
        // A profile changed only by vendor auto-approvals is followed first (SEC-PROF-11).
        let agent = self.env.agent(&rec.agent_profile_id);
        let rec = match &agent {
            Some(a) if a.profile_digest != rec.profile_digest => {
                match self.follow_vendor(&rec, a, now).await {
                    Follow::Followed(r) => *r,
                    Follow::Later => return Err(SchedError::StoreUnavailable),
                    Follow::Refused => rec,
                }
            }
            _ => rec,
        };
        let live_ok = agent
            .is_some_and(|a| a.profile_digest == rec.profile_digest)
            && self
                .env
                .project(&rec.project_name)
                .is_some_and(|p| p.file_id == rec.project_file_id)
            && !(rec.intent().is_some_and(|i| model::tz_dependent(&i))
                && rec.tzdb_version != model::tzdb_marker());
        if !live_ok {
            if let Ok(r) = self
                .store
                .apply_schedule(
                    schedule_id,
                    ScheduleState::Paused,
                    ScheduleOp::RequireReapproval,
                    now,
                )
                .await
            {
                self.state_changed(&r, "needs_reapproval", device_id, now)
                    .await;
            }
            return Err(SchedError::NeedsReapproval);
        }
        let rule = model::recurrence_of(&rec).map_err(|_| SchedError::Invalid)?;
        let next = model::next_after(&rec, &rule, now)
            .map_err(|_| SchedError::Invalid)?
            .ok_or(SchedError::Invalid)?;
        let new = self
            .store
            .apply_schedule_noted(
                schedule_id,
                ScheduleState::Paused,
                ScheduleOp::Resume {
                    approved_digest: model::stored_digest(&rec),
                    next_due_utc_ms: next.due_utc_ms,
                },
                now,
                note,
            )
            .await
            .map_err(store_err)?;
        self.state_changed(&new, "resumed", device_id, now).await;
        self.wake();
        Ok(new)
    }

    /// `schedule.delete`: a draft or an ended schedule is removed; any other is ended first,
    /// then removed. A fire already queued is refused by the dispatcher's re-check (the schedule
    /// is no longer approved) before anything is written; a run already running is not stopped
    /// here (`task.cancel`).
    pub async fn delete(&self, schedule_id: &str, device_id: &str) -> Result<(), SchedError> {
        self.delete_noted(schedule_id, device_id, None).await
    }

    /// [`Self::delete`] with an audit entry (the PC's `scheduleDelete`): in the commit of the
    /// first write that changes something (the end, or the removal of a draft or an ended
    /// schedule). An end that committed with a removal that then failed is ended (never fires
    /// again) and still stored; the answer is `store.unavailable`.
    pub async fn delete_noted(
        &self,
        schedule_id: &str,
        device_id: &str,
        note: Option<AuditNote>,
    ) -> Result<(), SchedError> {
        let _one = self.op.lock().await;
        let rec = self.find(schedule_id).await?;
        let now = self.now_ms();
        let mut note = note;
        if !matches!(rec.state, ScheduleState::Draft | ScheduleState::Ended) {
            self.store
                .apply_schedule_noted(schedule_id, rec.state, ScheduleOp::End, now, note.take())
                .await
                .map_err(store_err)?;
        }
        self.store
            .remove_schedule_noted(schedule_id, note)
            .await
            .map_err(store_err)?;
        let mut gone = rec;
        gone.state = ScheduleState::Ended;
        gone.next_due_utc_ms = None;
        self.state_changed(&gone, "deleted", device_id, now).await;
        Ok(())
    }

    /// `schedule.list.result` for the asking device only (not persisted): every record, drafts
    /// included, as `schedule.state` payloads.
    pub async fn list(&self, room: &str) -> Result<Value, SchedError> {
        let all = self.store.schedules().await.map_err(store_err)?;
        let now = self.now_ms();
        let items: Vec<Value> = all
            .values()
            .filter(|r| self.room_of(&r.project_name) == room)
            .take(MAX_LIST)
            .map(|r| {
                let handle = self.handle_of(&r.agent_profile_id);
                model::state_payload(room, r, handle.as_deref(), now, None)
            })
            .collect();
        Ok(json!({
            "v": 1,
            "roomId": room,
            "schedules": items,
            "schedulerOn": self.enabled(),
        }))
    }

    async fn state_changed(&self, rec: &ScheduleRecord, reason: &str, device_id: &str, now: i64) {
        let room = self.room_of(&rec.project_name);
        let handle = self.handle_of(&rec.agent_profile_id);
        let mut p = model::state_payload(&room, rec, handle.as_deref(), now, Some(reason));
        p["by"] = json!(device_id);
        self.emit(&room, KIND_STATE, p).await;
    }
}
