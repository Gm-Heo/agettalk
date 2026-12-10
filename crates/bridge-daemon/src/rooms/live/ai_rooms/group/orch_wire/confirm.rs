//! An agent's confirm cards: MCP `request_approval` → a card in the group → the owner's
//! `confirm.answer` → an approve-v1 `agent.confirm` challenge → `approval.sign` → the card is
//! answered and its run reads the answer with `get_approval_result` (design
//! `ai-talk-orchestration.md` §8, PROTOCOL §13.7, SEC-CONFIRM-01..05).
//!
//! * **Grants nothing.** The answer is data for the asking run; no task, lane, prompt or
//!   permission changes because of it. The Bridge does not control what the agent does next.
//! * **Non-blocking.** `request_approval` stores the card (`confirm.card`, persistent, committed
//!   before the tool answers) and answers its id at once; `get_approval_result` reads it.
//! * **Only the asking run reads it.** A card belongs to the token's binding (agent, lane,
//!   session, generation); every other caller gets `confirm.unknown`, as for no card at all.
//! * **The signed answer is bound to the card.** The challenge's `requestId` is the card id,
//!   `sessionId`/`generation` the asking run's, `target` the asking agent, and its text
//!   (`bridge_rooms::tasks::confirm_text`) the question (title, line break, detail), the
//!   allowed answers and the one the owner picked. At `approval.sign` the binding is rebuilt
//!   from the live card and profile, so a card that ended or a profile that changed is
//!   `approval.stale`.
//! * **Ends.** A card can be answered for [`CARD_TTL`] (30 min); after that it is `expired`.
//!   A pending card is `cancelled` once its run can no longer read it (its token is gone: the
//!   session ended, MCP went off, the agent or the profile was revoked) or the emergency lock is
//!   on. Every change is a `confirm.card.update` (persistent), published promptly: the cards
//!   are swept every [`SWEEP_EVERY`] while one is pending, right after the emergency lock and
//!   after the owner's MCP switches change, besides every touch.
//! * **Bounded.** At most [`CARDS_MAX`] cards, [`PENDING_PER_RUN_MAX`] pending per run (plus the
//!   tool's 3 per minute); finished cards are forgotten first. The cards live in memory: after a
//!   Bridge restart a stored pending card can no longer be answered (`confirm.unknown`), and the
//!   run that asked is gone with its token anyway.

use std::time::{Duration, Instant};

use bridge_protocol::messages::{CONFIRM_CARD_EVENT, CONFIRM_CARD_UPDATE_EVENT, ConfirmAnswer};
use bridge_rooms::challenge::{ChallengeKind, MAX_COMMAND_TEXT_BYTES};
use bridge_rooms::clock::Clock;
use bridge_rooms::talk::{AgentHandle, ProjectName};
use bridge_rooms::tasks::{
    ApprovalAgent, ApprovalRequest, ApprovalScope, CONFIRM_QUESTION_BYTES, confirm_approval,
    confirm_text,
};

use super::*;
use crate::mcp::backend::{ConfirmAck, ConfirmStatus};
use crate::mcp::tools::RequestApprovalArgs;

/// How long a card can be answered.
pub(crate) const CARD_TTL: Duration = Duration::from_secs(30 * 60);
/// Cards remembered at most (pending and finished).
pub(crate) const CARDS_MAX: usize = 64;
/// Pending cards of one run at most.
pub(crate) const PENDING_PER_RUN_MAX: usize = 4;
/// How long a finished card stays readable by its run.
const FINISHED_KEEP: Duration = CARD_TTL;
/// Outstanding `agent.confirm` challenges.
const CONFIRM_SIGNS_MAX: usize = 64;
/// How often the cards are swept while one is pending (expiry and a run that is gone are
/// published without anyone touching the cards).
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(30);

/// Whether the question of `args` (title, line break, detail) is signed whole: the signed text
/// keeps only the first [`CONFIRM_QUESTION_BYTES`] of it, so a longer one is refused (the card
/// would show more than the owner signs).
pub(crate) fn question_fits(args: &RequestApprovalArgs) -> bool {
    args.question().len() <= CONFIRM_QUESTION_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CardState {
    Pending,
    Answered(String),
    Expired,
    Cancelled,
}

impl CardState {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            CardState::Pending => "pending",
            CardState::Answered(_) => "answered",
            CardState::Expired => "expired",
            CardState::Cancelled => "cancelled",
        }
    }
}

/// One card. Its identity is the asking run's token binding.
#[derive(Debug, Clone)]
pub(crate) struct Card {
    pub(crate) card_id: String,
    /// The group.
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    pub(crate) lane_room_id: String,
    pub(crate) session_id: String,
    pub(crate) generation: u64,
    pub(crate) project: String,
    /// The asking agent's handle (`[@handle asks]` of the signed text).
    pub(crate) handle: String,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) options: Vec<String>,
    pub(crate) deadline: Instant,
    pub(crate) expires_at_ms: u64,
    pub(crate) state: CardState,
    finished: Option<Instant>,
}

impl Card {
    /// The signed question: title, line break, detail (`RequestApprovalArgs::question`).
    pub(crate) fn question(&self) -> String {
        format!("{}\n{}", self.title, self.detail)
    }

    /// Whether `b` is the token of the run that asked.
    pub(crate) fn owned_by(&self, b: &Binding) -> bool {
        self.agent_id == b.agent_id
            && self.lane_room_id == b.lane_room_id
            && self.session_id == b.session_id
            && self.generation == b.generation
    }

    fn pending(&self) -> bool {
        self.state == CardState::Pending
    }

    fn change(&self, at_ms: u64) -> CardChange {
        CardChange {
            room_id: self.room_id.clone(),
            card_id: self.card_id.clone(),
            state: self.state.clone(),
            at_ms,
        }
    }

    fn status(&self) -> ConfirmStatus {
        ConfirmStatus {
            state: self.state.as_str(),
            answer: match &self.state {
                CardState::Answered(a) => Some(a.clone()),
                _ => None,
            },
            expires_at_ms: self.expires_at_ms,
        }
    }

    /// `confirm.card` (persistent).
    fn payload(&self, created_ms: u64, task_id: Option<&str>) -> Value {
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": self.room_id,
            "cardId": self.card_id,
            "agentId": self.agent_id,
            "handle": self.handle,
            "laneId": self.lane_room_id,
            "project": self.project,
            "title": self.title,
            "detail": self.detail,
            "options": self.options,
            "state": "pending",
            "createdAtMs": created_ms,
            "expiresAtMs": self.expires_at_ms,
        });
        if let Some(t) = task_id {
            p["taskId"] = json!(t);
        }
        p
    }
}

/// A card's change, published as `confirm.card.update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardChange {
    pub(crate) room_id: String,
    pub(crate) card_id: String,
    pub(crate) state: CardState,
    pub(crate) at_ms: u64,
}

impl CardChange {
    fn payload(&self) -> Value {
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": self.room_id,
            "cardId": self.card_id,
            "state": self.state.as_str(),
            "atMs": self.at_ms,
        });
        if let CardState::Answered(a) = &self.state {
            p["answer"] = json!(a);
        }
        p
    }
}

/// The cards (one leaf mutex in [`OrchWire`]; never held with the rooms lock).
#[derive(Debug, Default)]
pub(crate) struct ConfirmCards {
    cards: HashMap<String, Card>,
    /// A sweep ticker runs ([`Self::arm_ticker`], [`Self::tick`]).
    ticking: bool,
}

impl ConfirmCards {
    /// Pending cards past their deadline become `expired`, pending ones whose run is gone
    /// (`live` false) `cancelled`; finished cards kept for [`FINISHED_KEEP`] are forgotten. The
    /// changes to publish.
    pub(crate) fn sweep(
        &mut self,
        now: Instant,
        now_ms: u64,
        live: impl Fn(&Card) -> bool,
    ) -> Vec<CardChange> {
        self.cards.retain(|_, c| {
            c.finished
                .is_none_or(|f| now.saturating_duration_since(f) < FINISHED_KEEP)
        });
        let mut out = Vec::new();
        for c in self.cards.values_mut().filter(|c| c.pending()) {
            let next = if now >= c.deadline {
                CardState::Expired
            } else if !live(c) {
                CardState::Cancelled
            } else {
                continue;
            };
            c.state = next;
            c.finished = Some(now);
            out.push(c.change(now_ms));
        }
        out
    }

    /// A new pending card. `confirm.limit` when its run has [`PENDING_PER_RUN_MAX`] pending
    /// cards, or every one of the [`CARDS_MAX`] is pending (a finished one is forgotten first,
    /// the one that finished earliest; a pending card is never dropped).
    pub(crate) fn insert(&mut self, card: Card) -> Result<(), &'static str> {
        let same_run = self
            .cards
            .values()
            .filter(|c| {
                c.pending()
                    && c.lane_room_id == card.lane_room_id
                    && c.session_id == card.session_id
            })
            .count();
        if same_run >= PENDING_PER_RUN_MAX {
            return Err("confirm.limit");
        }
        while self.cards.len() >= CARDS_MAX {
            let Some(oldest) = self
                .cards
                .values()
                .filter_map(|c| c.finished.map(|f| (f, c.card_id.clone())))
                .min()
                .map(|(_, id)| id)
            else {
                return Err("confirm.limit");
            };
            self.cards.remove(&oldest);
        }
        self.cards.insert(card.card_id.clone(), card);
        Ok(())
    }

    /// Whether a sweep ticker must be started now: true once, until [`Self::tick`] finds no
    /// pending card and ends it.
    pub(crate) fn arm_ticker(&mut self) -> bool {
        !std::mem::replace(&mut self.ticking, true)
    }

    /// One round of the sweep ticker: [`Self::sweep`] (its changes are to be published), and
    /// whether the ticker goes on (some card is still pending). A ticker that stops is disarmed
    /// in the same hold, so a card inserted later arms a new one.
    pub(crate) fn tick(
        &mut self,
        now: Instant,
        now_ms: u64,
        live: impl Fn(&Card) -> bool,
    ) -> (Vec<CardChange>, bool) {
        let changes = self.sweep(now, now_ms, live);
        let keep = self.cards.values().any(Card::pending);
        if !keep {
            self.ticking = false;
        }
        (changes, keep)
    }

    /// A pending card that was (or may have been) stored and shown but must not stand: it
    /// becomes `cancelled`. Its change, or `None` when it is unknown or no longer pending.
    pub(crate) fn cancel(
        &mut self,
        card_id: &str,
        now: Instant,
        now_ms: u64,
    ) -> Option<CardChange> {
        let c = self.cards.get_mut(card_id).filter(|c| c.pending())?;
        c.state = CardState::Cancelled;
        c.finished = Some(now);
        Some(c.change(now_ms))
    }

    pub(crate) fn get(&self, card_id: &str) -> Option<&Card> {
        self.cards.get(card_id)
    }

    pub(crate) fn remove(&mut self, card_id: &str) {
        self.cards.remove(card_id);
    }

    /// The owner's signed answer: only a pending card before its deadline, only one of its
    /// options. `approval.expired` past the deadline (the card becomes `expired`, also in the
    /// returned change list), `approval.stale` when it is no longer pending.
    pub(crate) fn answer(
        &mut self,
        card_id: &str,
        answer: &str,
        now: Instant,
        now_ms: u64,
    ) -> Result<CardChange, (&'static str, Option<CardChange>)> {
        let Some(c) = self.cards.get_mut(card_id) else {
            return Err(("approval.stale", None));
        };
        if !c.pending() {
            return Err(("approval.stale", None));
        }
        if now >= c.deadline {
            c.state = CardState::Expired;
            c.finished = Some(now);
            return Err(("approval.expired", Some(c.change(now_ms))));
        }
        if !c.options.iter().any(|o| o == answer) {
            return Err(("approval.stale", None));
        }
        c.state = CardState::Answered(answer.to_owned());
        c.finished = Some(now);
        Ok(c.change(now_ms))
    }

    /// The lane's session ended: its pending cards are `cancelled`.
    pub(crate) fn cancel_lane(
        &mut self,
        lane_room_id: &str,
        now: Instant,
        now_ms: u64,
    ) -> Vec<CardChange> {
        let mut out = Vec::new();
        for c in self
            .cards
            .values_mut()
            .filter(|c| c.pending() && c.lane_room_id == lane_room_id)
        {
            c.state = CardState::Cancelled;
            c.finished = Some(now);
            out.push(c.change(now_ms));
        }
        out
    }
}

/// An `agent.confirm` challenge: the card, the answer it was issued for, the device, the
/// binding it was issued for (its room id is used), and when it is forgotten here. The binding
/// passed as `current` to `verify_and_consume` is **rebuilt from the live card and profile** at
/// `approval.sign`.
pub(crate) struct ConfirmSign {
    card_id: String,
    answer: String,
    device: String,
    binding: ChallengeBinding,
    expires: Instant,
}

fn now_ms() -> u64 {
    SystemClock.unix_ms()
}

/// The `agent.confirm` request of `card` with the owner's `answer`, for `device`. `name` and
/// `digest` are the asking agent's display name and execution profile digest as they are now.
fn confirm_request(
    card: &Card,
    bridge_id: &str,
    device: &str,
    answer: &str,
    name: &str,
    digest: [u8; 32],
) -> Result<ApprovalRequest, &'static str> {
    let invalid = RoomError::Invalid.code();
    let asker = AgentHandle::new(&card.handle).ok_or(invalid)?;
    let project = ProjectName::new(&card.project).ok_or(invalid)?;
    let options: Vec<&str> = card.options.iter().map(String::as_str).collect();
    confirm_approval(
        &ApprovalScope {
            bridge_id,
            device_id: device,
            room_id: &card.room_id,
            session_id: &card.session_id,
            generation: card.generation,
        },
        &card.card_id,
        &ApprovalAgent {
            name,
            profile_id: &card.agent_id,
            profile_digest: digest,
            project: &project,
        },
        &asker,
        &card.question(),
        &options,
        answer,
    )
    .map_err(|_| invalid)
}

impl OrchWire {
    fn cards(&self) -> std::sync::MutexGuard<'_, ConfirmCards> {
        self.cards.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn confirm_signs(&self) -> std::sync::MutexGuard<'_, HashMap<String, ConfirmSign>> {
        self.confirm_signs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the run that asked can still read its card: its token is live and the emergency
    /// lock is off.
    fn card_live(&self, c: &Card, locked: bool) -> bool {
        !locked && self.registry.has_session(&c.lane_room_id, &c.session_id)
    }

    /// [`ConfirmCards::sweep`] now.
    fn sweep_cards(&self, locked: bool) -> Vec<CardChange> {
        self.cards()
            .sweep(Instant::now(), now_ms(), |c| self.card_live(c, locked))
    }
}

impl AiLive {
    /// `confirm.card.update`s into the group's sequencer, without waiting (a spawned send: this
    /// may run on any path, the sequencer's own included). A group whose history is blocked
    /// gets none (its card stays as stored; answering it is refused anyway).
    fn send_card_changes(&self, changes: Vec<CardChange>) {
        self.queue_card_changes(changes, false);
    }

    /// [`Self::send_card_changes`]; `even_blocked`: also into a group whose history is blocked
    /// (a card that may already be stored and shown must not stay pending there; the sequencer
    /// records the change once the history works again, or drops it).
    fn queue_card_changes(&self, changes: Vec<CardChange>, even_blocked: bool) {
        let items: Vec<_> = changes
            .into_iter()
            .filter(|ch| even_blocked || !self.seq_state_blocked(&ch.room_id))
            .map(|ch| {
                let persist =
                    persistent(CONFIRM_CARD_UPDATE_EVENT) && self.stored().contains(&ch.room_id);
                seq::group_item(
                    &ch.room_id,
                    &ch.room_id,
                    CONFIRM_CARD_UPDATE_EVENT,
                    ch.payload(),
                    persist,
                    None,
                )
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let tx = self.seq_tx.clone();
        self.runtime.spawn(async move {
            let _ = tx.send(SeqIn::Items(items)).await;
        });
    }

    /// Sweep the cards now and publish what changed (`expired`, `cancelled`): right after the
    /// emergency lock (`bridge.rs`, which revokes every run token) and after the owner's MCP
    /// switches changed (MCP off revokes every run token). Nothing without the wiring.
    pub(crate) fn confirm_sweep(&self) {
        let Some(w) = self.group.orch.get() else {
            return;
        };
        let changes = w.sweep_cards(self.rooms.emergency());
        self.send_card_changes(changes);
    }

    /// A lane's session ended (from `orch_observe`): its pending cards are cancelled.
    pub(super) fn confirm_observe(&self, ev: &AiEvent) {
        let AiEvent::SessionEnded { room_id, .. } = ev else {
            return;
        };
        let Some(w) = self.group.orch.get() else {
            return;
        };
        let changes = w.cards().cancel_lane(room_id, Instant::now(), now_ms());
        if !changes.is_empty() {
            self.send_card_changes(changes);
        }
    }

    /// `confirm.answer` (the caller checked `room.write`, that the payload names this group and
    /// the group's `exec`): the device must manage the group and hold `room.approve` (as for a
    /// delegation), the feature must be in effect, the card pending and live, and the answer
    /// one of its options. The answer is an approve-v1 `agent.confirm` challenge for that answer;
    /// the card is answered only when it is signed (`approval.sign`).
    pub(in crate::rooms::live) async fn confirm_command(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        payload: Value,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(w) = self.group.orch.get().cloned() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        let Ok(x) = serde_json::from_value::<ConfirmAnswer>(payload) else {
            return error(RoomError::Invalid.code(), c);
        };
        // The chat room the answer names (a card of another room is unknown in this one).
        let gid = x.room_id.clone();
        if !self.is_group_room(live, &gid) {
            return error(RoomError::PermDenied.code(), c);
        }
        if bridge_protocol::validate::check_id(&x.card_id).is_err() || x.answer.is_empty() {
            return error(RoomError::Invalid.code(), c);
        }
        if !w.gate.effective(Feature::McpApprovalRequest) {
            return error("feature.disabled", c);
        }
        if !self.manages(live, &gid, device) || !live.backend.device_has(device, perm::ROOM_APPROVE) {
            return error(RoomError::PermDenied.code(), c);
        }
        let locked = self.rooms.emergency();
        let changes = w.sweep_cards(locked);
        let card = w.cards().get(&x.card_id).cloned();
        self.send_card_changes(changes);
        if locked {
            return error("emergency.locked", c);
        }
        // Only a card of this room (a card of another or a deleted one is unknown).
        let Some(card) = card.filter(|k| k.room_id == gid) else {
            return error("confirm.unknown", c);
        };
        match card.state {
            CardState::Pending => {}
            CardState::Expired => return error("approval.expired", c),
            CardState::Answered(_) | CardState::Cancelled => return error("approval.stale", c),
        }
        if !card.options.contains(&x.answer) {
            return error(RoomError::Invalid.code(), c);
        }
        let active = live.backend.device_active(device);
        let issued = {
            let Some(mut g) = live.rooms.lock() else {
                return error(RoomError::Internal.code(), c);
            };
            if !active || g.approval_key(device).is_none() {
                return error(RoomError::ApprovalKeyNotEnrolled.code(), c);
            }
            let st = &mut *g;
            let bridge_id = st.bridge_id.clone();
            let Some((name, digest)) = st.exec.registry().get(&card.agent_id).and_then(|v| {
                let name = AgentMeta::of(&v).name;
                Some((name, st.exec.registry().current_digest(&card.agent_id)?))
            }) else {
                return error("approval.stale", c);
            };
            let req = match confirm_request(&card, &bridge_id, device, &x.answer, &name, digest) {
                Ok(r) => r,
                Err(code) => return error(code, c),
            };
            match st
                .challenges
                .issue(req.binding.clone(), &req.text, st.exec.registry())
            {
                Ok(i) => (req, i),
                Err(RoomError::NotImplemented) => return error("feature.disabled", c),
                Err(e) => return error(e.code(), c),
            }
        };
        let (req, issued) = issued;
        remember(
            &mut *w.confirm_signs(),
            CONFIRM_SIGNS_MAX,
            |s: &ConfirmSign| s.expires,
            issued.challenge_id.clone(),
            ConfirmSign {
                card_id: card.card_id.clone(),
                answer: x.answer.clone(),
                device: device.to_owned(),
                binding: req.binding.clone(),
                expires: Instant::now() + SIGN_TTL,
            },
        );
        let room = req.binding.room_id.clone();
        event(
            &ApprovalChallenge::new(&req.binding, &issued, &req.text),
            Some(&room),
            c,
        )
        .unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    /// Whether `challenge_id` is an `agent.confirm` challenge of this group.
    pub(in crate::rooms::live) fn owns_confirm_challenge(&self, challenge_id: &str) -> bool {
        self.group
            .orch
            .get()
            .is_some_and(|w| w.confirm_signs().contains_key(challenge_id))
    }

    /// `approval.sign` of an `agent.confirm` challenge: its own device only; the binding is
    /// rebuilt from the live card (still pending, before its deadline, its run still live) and
    /// the asking agent's live profile, then verified and consumed once by the challenge book;
    /// then the card is answered. The immediate answer is `approval.resolved{requestId=cardId,
    /// consumed}`; every device of the group sees `confirm.card.update{answered}`.
    pub(in crate::rooms::live) fn confirm_sign(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let Some(w) = self.group.orch.get() else {
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        let entry = {
            let mut signs = w.confirm_signs();
            match signs.get(&a.challenge_id) {
                Some(e) if e.device == device => signs.remove(&a.challenge_id),
                _ => None,
            }
        };
        let refuse = |code: &str| {
            live.denied(device, "approval.sign", code);
            error(code, c)
        };
        let Some(entry) = entry else {
            return refuse(RoomError::ApprovalNotFound.code());
        };
        if !rec.has(perm::ROOM_APPROVE) || !rec.has(perm::ROOM_WRITE) || !self.manages(live, &entry.binding.room_id, device)
        {
            return refuse(RoomError::PermDenied.code());
        }
        if !w.gate.effective(Feature::McpApprovalRequest) {
            return refuse("feature.disabled");
        }
        let locked = self.rooms.emergency();
        let changes = w.sweep_cards(locked);
        let card = w.cards().get(&entry.card_id).cloned();
        self.send_card_changes(changes);
        if locked {
            return refuse("emergency.locked");
        }
        let card = match card {
            Some(k) if k.pending() => k,
            Some(k) if k.state == CardState::Expired => return refuse("approval.expired"),
            _ => return refuse("approval.stale"),
        };
        let active = live.backend.device_active(device);
        let verified = {
            let Some(mut g) = live.rooms.lock() else {
                return refuse(RoomError::Internal.code());
            };
            let st = &mut *g;
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            let Some(acl) = st.ai_acl(&entry.binding.room_id).cloned() else {
                return refuse(RoomError::PermDenied.code());
            };
            // `current`: rebuilt now from the live card and the asking agent's live profile.
            let bridge_id = st.bridge_id.clone();
            let Some((name, digest)) = st.exec.registry().get(&card.agent_id).and_then(|v| {
                let name = AgentMeta::of(&v).name;
                Some((name, st.exec.registry().current_digest(&card.agent_id)?))
            }) else {
                return refuse("approval.stale");
            };
            let current =
                match confirm_request(&card, &bridge_id, device, &entry.answer, &name, digest) {
                    Ok(r) => r.binding,
                    Err(_) => return refuse("approval.stale"),
                };
            st.challenges.verify_and_consume(
                &a.challenge_id,
                device,
                &a.signature_der,
                key.as_ref(),
                &current,
                &acl,
                st.exec.registry(),
            )
        };
        let approved = match verified {
            Ok(x) => x,
            Err(e) => return refuse(e.code()),
        };
        if approved.kind() != ChallengeKind::AgentConfirm || approved.request_id() != card.card_id {
            return refuse(RoomError::Invalid.code());
        }
        // Consumed: the card is answered unless it ended in the meantime.
        let answered = w
            .cards()
            .answer(&card.card_id, &entry.answer, Instant::now(), now_ms());
        match answered {
            Ok(ch) => self.send_card_changes(vec![ch]),
            Err((code, ch)) => {
                self.send_card_changes(ch.into_iter().collect());
                return refuse(code);
            }
        }
        let p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": card.room_id,
            "requestId": card.card_id,
            "state": "consumed",
        });
        ai_event("approval.resolved", &card.room_id, c, p)
    }
}

// ---- GroupMcpPort: request_approval / get_approval_result ------------------------------------

impl GroupMcpPort {
    /// See [`GroupPort::confirm_card`].
    pub(super) async fn make_card(
        &self,
        caller: &Binding,
        args: &RequestApprovalArgs,
    ) -> Result<ConfirmAck, &'static str> {
        let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
        let w = l.orch_wire().ok_or("feature.disabled")?;
        // The caller's room: the one whose folder is its project.
        let gid = room_of_project(&l, &caller.project_id).ok_or("delegation.denied")?;
        // The caller's lane must be this room's lane of the caller's agent (as `post`).
        let handle = l.rooms.lock().and_then(|g| {
            let e = g.ai_rooms.get(&caller.lane_room_id)?;
            if e.record.group_id.as_deref() != Some(gid.as_str())
                || e.record.profile_id != caller.agent_id
            {
                return None;
            }
            let v = g.exec.registry().get(&caller.agent_id)?;
            AgentMeta::of(&v).handle
        });
        let Some(handle) = handle else {
            return Err("delegation.denied");
        };
        if !ai.member(&gid, &caller.agent_id).is_some_and(|p| p.enabled) {
            return Err("delegation.denied");
        }
        let locked = ai.rooms.emergency();
        if locked {
            return Err("emergency.locked");
        }
        if ai.seq_state_blocked(&gid) {
            return Err("history.unavailable");
        }
        // Signable as it will be signed: a valid handle and project, the options as answers.
        let asker = AgentHandle::new(&handle).ok_or("proto.invalid")?;
        ProjectName::new(&caller.project_id).ok_or("proto.invalid")?;
        // The whole question is signed, or there is no card (the tool's validation checks it
        // first; this keeps any other caller to it).
        if !question_fits(args) {
            return Err("proto.invalid");
        }
        let options = args.answers();
        let refs: Vec<&str> = options.iter().map(String::as_str).collect();
        let first = refs.first().copied().ok_or("proto.invalid")?;
        let fits = confirm_text(&asker, &args.question(), &refs, first)
            .is_some_and(|t| t.len() <= MAX_COMMAND_TEXT_BYTES);
        if !fits {
            return Err("proto.invalid");
        }
        let card_id = crate::rooms::live::new_id("cfm-").ok_or("proto.invalid")?;
        let (now, created_ms) = (Instant::now(), now_ms());
        let card = Card {
            card_id: card_id.clone(),
            room_id: gid.clone(),
            agent_id: caller.agent_id.clone(),
            lane_room_id: caller.lane_room_id.clone(),
            session_id: caller.session_id.clone(),
            generation: caller.generation,
            project: caller.project_id.clone(),
            handle,
            title: args.title.clone(),
            detail: args.detail.clone(),
            options,
            deadline: now + CARD_TTL,
            expires_at_ms: created_ms
                .saturating_add(u64::try_from(CARD_TTL.as_millis()).unwrap_or(u64::MAX)),
            state: CardState::Pending,
            finished: None,
        };
        let payload = card.payload(created_ms, caller.current_task_id.as_deref());
        let expires_at_ms = card.expires_at_ms;
        let (changes, made, arm) = {
            let mut cards = w.cards();
            let ch = cards.sweep(now, created_ms, |c| w.card_live(c, locked));
            let made = cards.insert(card);
            let arm = made.is_ok() && cards.arm_ticker();
            (ch, made, arm)
        };
        ai.send_card_changes(changes);
        made?;
        if arm {
            spawn_card_ticker(self.live.clone(), &ai);
        }
        // Stored (committed) before the run gets the id: a card it can read is a card the owner
        // sees. Not stored: no card (the run gets the refusal). Once the item went to the
        // sequencer it may be stored and shown even when this fails afterwards (the flush, or
        // the history blocked right after it): then the card is `cancelled` and that is
        // published, never dropped silently (a phone would keep a card no one can answer).
        let mut sent = false;
        let stored = async {
            let persist = persistent(CONFIRM_CARD_EVENT) && ai.stored().contains(&gid);
            let payload = if persist {
                fit_for_history(CONFIRM_CARD_EVENT, payload).ok_or("proto.too_large")?
            } else {
                payload
            };
            let item = seq::group_item(&gid, &gid, CONFIRM_CARD_EVENT, payload, persist, None);
            ai.seq_tx
                .send(SeqIn::Items(vec![item]))
                .await
                .map_err(|_| "history.unavailable")?;
            sent = true;
            if persist {
                let (tx, rx) = tokio::sync::oneshot::channel();
                ai.seq_tx
                    .send(SeqIn::Flush(tx))
                    .await
                    .map_err(|_| "history.unavailable")?;
                rx.await.map_err(|_| "history.unavailable")?;
                if ai.seq_state_blocked(&gid) {
                    return Err("history.unavailable");
                }
            }
            Ok::<(), &'static str>(())
        }
        .await;
        if let Err(code) = stored {
            if sent {
                let cancelled = w.cards().cancel(&card_id, Instant::now(), now_ms());
                if let Some(ch) = cancelled {
                    ai.queue_card_changes(vec![ch], true);
                }
            } else {
                w.cards().remove(&card_id);
            }
            return Err(code);
        }
        Ok(ConfirmAck {
            card_id,
            expires_at_ms,
        })
    }

    /// See [`GroupPort::confirm_result`].
    pub(super) fn card_result(
        &self,
        caller: &Binding,
        card_id: &str,
    ) -> Result<ConfirmStatus, &'static str> {
        let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
        let w = l.orch_wire().ok_or("feature.disabled")?;
        let changes = w.sweep_cards(ai.rooms.emergency());
        ai.send_card_changes(changes);
        w.cards()
            .get(card_id)
            .filter(|c| c.owned_by(caller))
            .map(Card::status)
            .ok_or("confirm.unknown")
    }
}

/// Sweeps the cards every [`SWEEP_EVERY`] while one is pending and publishes the changes, so a
/// card expires (or is cancelled when its run is gone) without being touched. Ends when no card
/// is pending (the next card starts another one) or the Bridge is gone; holds it weakly.
fn spawn_card_ticker(live: Weak<Live>, ai: &AiLive) {
    ai.runtime.spawn(async move {
        loop {
            tokio::time::sleep(SWEEP_EVERY).await;
            let Some((l, ai)) = ctx(&live) else {
                return;
            };
            let Some(w) = l.orch_wire() else {
                return;
            };
            let locked = ai.rooms.emergency();
            let (changes, keep) = w
                .cards()
                .tick(Instant::now(), now_ms(), |c| w.card_live(c, locked));
            ai.send_card_changes(changes);
            if !keep {
                return;
            }
        }
    });
}

#[cfg(test)]
impl Live {
    /// **Tests only**: MCP `request_approval` through [`GroupMcpPort`].
    pub(crate) async fn confirm_card_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        args: &RequestApprovalArgs,
    ) -> Result<ConfirmAck, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .make_card(caller, args)
        .await
    }

    /// **Tests only**: MCP `get_approval_result` through [`GroupMcpPort`].
    pub(crate) fn confirm_result_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        card_id: &str,
    ) -> Result<ConfirmStatus, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .card_result(caller, card_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_rooms::challenge::sha256;

    fn card(id: &str, lane: &str, session: &str, now: Instant) -> Card {
        Card {
            card_id: id.into(),
            room_id: "group-1".into(),
            agent_id: "ag-a".into(),
            lane_room_id: lane.into(),
            session_id: session.into(),
            generation: 1,
            project: "app".into(),
            handle: "alpha".into(),
            title: "Deploy?".into(),
            detail: "v2 to staging".into(),
            options: vec!["예".into(), "아니요".into()],
            deadline: now + CARD_TTL,
            expires_at_ms: 9,
            state: CardState::Pending,
            finished: None,
        }
    }

    fn binding(lane: &str, session: &str, generation: u64, agent: &str) -> Binding {
        Binding {
            lane_room_id: lane.into(),
            session_id: session.into(),
            generation,
            agent_id: agent.into(),
            project_id: "app".into(),
            allowed_tools: Default::default(),
            current_task_id: None,
            root_task_id: None,
            depth: 0,
            expires_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// SEC-CONFIRM-02: only the asking run (agent, lane, session, generation) reads a card.
    #[test]
    fn only_the_asking_run_owns_its_card() {
        let now = Instant::now();
        let k = card("c1", "lane-1", "ses-1", now);
        assert!(k.owned_by(&binding("lane-1", "ses-1", 1, "ag-a")));
        assert!(!k.owned_by(&binding("lane-1", "ses-1", 1, "ag-b")));
        assert!(!k.owned_by(&binding("lane-2", "ses-1", 1, "ag-a")));
        assert!(!k.owned_by(&binding("lane-1", "ses-2", 1, "ag-a")));
        assert!(!k.owned_by(&binding("lane-1", "ses-1", 2, "ag-a")));
        // The static token's lane never owns one.
        assert!(!k.owned_by(&binding("static", "static:ag-a", 0, "ag-a")));
    }

    /// SEC-CONFIRM-04: the answer is one of the options of a pending card before its
    /// deadline, once; past the deadline the card is `expired` and can't be answered.
    #[test]
    fn answers_once_only_an_option_only_before_the_deadline() {
        let now = Instant::now();
        let mut cs = ConfirmCards::default();
        cs.insert(card("c1", "l", "s", now)).unwrap();
        cs.insert(card("c2", "l", "s", now)).unwrap();
        assert_eq!(
            cs.answer("c1", "maybe", now, 1).unwrap_err().0,
            "approval.stale"
        );
        let ch = cs.answer("c1", "예", now, 1).unwrap();
        assert_eq!(ch.state, CardState::Answered("예".into()));
        assert_eq!(ch.payload()["answer"], "예");
        assert_eq!(ch.payload()["state"], "answered");
        assert_eq!(cs.get("c1").unwrap().status().answer.as_deref(), Some("예"));
        // A second answer (another challenge of the same card): stale, the first stands.
        assert_eq!(
            cs.answer("c1", "아니요", now, 1).unwrap_err().0,
            "approval.stale"
        );
        assert_eq!(
            cs.get("c1").unwrap().state,
            CardState::Answered("예".into())
        );
        // Past the deadline: expired, with its change.
        let late = now + CARD_TTL;
        let (code, ch) = cs.answer("c2", "예", late, 2).unwrap_err();
        assert_eq!(code, "approval.expired");
        assert_eq!(ch.unwrap().state, CardState::Expired);
        assert_eq!(cs.get("c2").unwrap().status().state, "expired");
        assert_eq!(
            cs.answer("nope", "예", now, 1).unwrap_err().0,
            "approval.stale"
        );
    }

    /// SEC-CONFIRM-05: a pending card ends `expired` at its deadline and `cancelled` when its
    /// run is gone (token revoked, emergency lock) or its lane's session ended; finished cards
    /// are forgotten after a while.
    #[test]
    fn sweep_expires_cancels_and_forgets() {
        let now = Instant::now();
        let mut cs = ConfirmCards::default();
        cs.insert(card("live", "l1", "s1", now)).unwrap();
        cs.insert(card("gone", "l2", "s2", now)).unwrap();
        let mut old = card("old", "l1", "s1", now);
        old.deadline = now;
        cs.insert(old).unwrap();
        let ch = cs.sweep(now, 5, |c| c.lane_room_id == "l1");
        let mut got: Vec<_> = ch
            .iter()
            .map(|c| (c.card_id.as_str(), c.state.as_str()))
            .collect();
        got.sort();
        assert_eq!(got, [("gone", "cancelled"), ("old", "expired")]);
        assert_eq!(cs.get("live").unwrap().state, CardState::Pending);
        // Nothing changes twice.
        assert!(cs.sweep(now, 6, |c| c.lane_room_id == "l1").is_empty());
        // The lane's session ended.
        let ch = cs.cancel_lane("l1", now, 7);
        assert_eq!(ch.len(), 1);
        assert_eq!(ch[0].card_id, "live");
        assert_eq!(cs.get("live").unwrap().status().state, "cancelled");
        // Finished cards are forgotten after `FINISHED_KEEP`.
        assert!(cs.sweep(now + FINISHED_KEEP, 8, |_| true).is_empty());
        assert!(cs.get("live").is_none() && cs.get("old").is_none());
    }

    /// Bounded: [`PENDING_PER_RUN_MAX`] pending per run; at [`CARDS_MAX`] a finished card goes
    /// first and a pending one never does (`confirm.limit`).
    #[test]
    fn bounded_per_run_and_overall() {
        let now = Instant::now();
        let mut cs = ConfirmCards::default();
        for i in 0..PENDING_PER_RUN_MAX {
            cs.insert(card(&format!("r{i}"), "l", "s", now)).unwrap();
        }
        assert_eq!(cs.insert(card("r-x", "l", "s", now)), Err("confirm.limit"));
        // Another run of the same lane (a new session) has its own count.
        cs.insert(card("n0", "l", "s-new", now)).unwrap();
        // Fill up with other runs.
        let mut i = 0;
        while cs.cards.len() < CARDS_MAX {
            cs.insert(card(&format!("f{i}"), &format!("lane-{i}"), "s", now))
                .unwrap();
            i += 1;
        }
        assert_eq!(
            cs.insert(card("over", "lane-over", "s", now)),
            Err("confirm.limit")
        );
        // One finished: it makes room, the pending ones stay.
        cs.answer("r0", "예", now, 1).unwrap();
        cs.insert(card("over", "lane-over", "s", now)).unwrap();
        assert!(cs.get("r0").is_none());
        assert_eq!(cs.cards.len(), CARDS_MAX);
        assert!(cs.cards.values().all(|c| c.pending()));
    }

    /// Expiry and a run that is gone are published without anyone touching the cards: the
    /// ticker's round (on the test clock) turns a card past its deadline `expired` and returns
    /// that change to publish; it stops (disarmed) once no card is pending, and the next card
    /// arms a new one.
    #[test]
    fn the_ticker_expires_untouched_cards_and_stops() {
        let clock = bridge_rooms::clock::ManualClock::new(1_000);
        let mut cs = ConfirmCards::default();
        cs.insert(card("c1", "l1", "s1", clock.now())).unwrap();
        cs.insert(card("c2", "l2", "s2", clock.now())).unwrap();
        assert!(cs.arm_ticker());
        assert!(!cs.arm_ticker(), "one ticker at a time");
        // Nothing due yet: no change, the ticker goes on.
        let (ch, keep) = cs.tick(clock.now(), clock.unix_ms(), |_| true);
        assert!(ch.is_empty() && keep);
        // c2's run is gone: cancelled on the next round, c1 still pending.
        clock.advance(SWEEP_EVERY);
        let (ch, keep) = cs.tick(clock.now(), clock.unix_ms(), |c| c.lane_room_id == "l1");
        assert_eq!(ch.len(), 1);
        assert_eq!(
            (ch[0].card_id.as_str(), &ch[0].state),
            ("c2", &CardState::Cancelled)
        );
        assert!(keep);
        // The deadline passes: c1 is expired with nobody touching it; its update is published.
        clock.advance(CARD_TTL);
        let (ch, keep) = cs.tick(clock.now(), clock.unix_ms(), |_| true);
        assert_eq!(ch.len(), 1);
        assert_eq!(ch[0].card_id, "c1");
        assert_eq!(ch[0].state, CardState::Expired);
        assert_eq!(ch[0].at_ms, clock.unix_ms());
        let p = ch[0].payload();
        assert_eq!(p["state"], "expired");
        assert_eq!(p["cardId"], "c1");
        assert!(!keep, "no pending card: the ticker stops");
        assert_eq!(cs.get("c1").unwrap().status().state, "expired");
        // Disarmed: a new card starts another ticker.
        cs.insert(card("c3", "l1", "s1", clock.now())).unwrap();
        assert!(cs.arm_ticker());
    }

    /// A card sent to the sequencer and then rolled back (flush failed, history blocked) is
    /// `cancelled` with a change to publish, not dropped; only a pending card is.
    #[test]
    fn a_rolled_back_card_is_cancelled_with_an_update() {
        let now = Instant::now();
        let mut cs = ConfirmCards::default();
        cs.insert(card("c1", "l", "s", now)).unwrap();
        let ch = cs.cancel("c1", now, 3).unwrap();
        assert_eq!(ch.state, CardState::Cancelled);
        assert_eq!(ch.payload()["state"], "cancelled");
        assert_eq!(ch.at_ms, 3);
        assert_eq!(cs.get("c1").unwrap().status().state, "cancelled");
        // Once only; an unknown card has none.
        assert!(cs.cancel("c1", now, 4).is_none());
        assert!(cs.cancel("nope", now, 4).is_none());
        // An answered card is not cancelled.
        cs.insert(card("c2", "l", "s", now)).unwrap();
        cs.answer("c2", "예", now, 5).unwrap();
        assert!(cs.cancel("c2", now, 6).is_none());
    }

    /// The whole question (title, line break, detail) must fit the signed text's
    /// [`CONFIRM_QUESTION_BYTES`]; a longer one is refused instead of being signed in part.
    #[test]
    fn a_question_longer_than_the_signed_part_is_refused() {
        let ask = |title: usize, detail: usize| RequestApprovalArgs {
            title: "t".repeat(title),
            detail: "d".repeat(detail),
            options: None,
        };
        // Title 200 + 1 + detail 4096: each within its own limit, too long together.
        assert!(!question_fits(&ask(200, 4096)));
        assert!(!question_fits(&ask(200, CONFIRM_QUESTION_BYTES - 200)));
        // Exactly the limit: signed whole.
        let ok = ask(200, CONFIRM_QUESTION_BYTES - 201);
        assert_eq!(ok.question().len(), CONFIRM_QUESTION_BYTES);
        assert!(question_fits(&ok));
        let asker = AgentHandle::new("alpha").unwrap();
        let text = confirm_text(&asker, &ok.question(), &["예", "아니요"], "예").unwrap();
        assert!(text.contains(&ok.question()));
    }

    /// SEC-CONFIRM-03: the signed text of a card is the shared `agent.confirm` format (the
    /// same bytes as `docs/security/approve-v1-vectors.json`): `[@handle asks]`, title, line
    /// break, detail, the options and the chosen answer; the binding names the card, the run's
    /// session and generation, the asking agent and `project:<name>`.
    #[test]
    fn the_signed_request_is_bound_to_the_card_and_the_answer() {
        let now = Instant::now();
        let k = card("cfm-1", "lane-1", "ses-1", now);
        let r = confirm_request(&k, "bridge-1", "dev-1", "아니요", "Alpha", [7; 32]).unwrap();
        assert_eq!(
            r.text,
            "[@alpha asks]\nDeploy?\nv2 to staging\n[answers: 예 | 아니요]\n[answer: 아니요]"
        );
        let b = &r.binding;
        assert_eq!(b.kind, ChallengeKind::AgentConfirm);
        assert_eq!(b.request_id, "cfm-1");
        assert_eq!(b.room_id, "group-1");
        assert_eq!((b.session_id.as_str(), b.generation), ("ses-1", 1));
        assert_eq!(
            (b.target.as_str(), b.profile_id.as_str()),
            ("Alpha", "ag-a")
        );
        assert_eq!(b.cwd, "project:app");
        assert_eq!(b.text_digest, sha256(r.text.as_bytes()));
        // Another answer is another text (and digest): a signature for one is not the other.
        let y = confirm_request(&k, "bridge-1", "dev-1", "예", "Alpha", [7; 32]).unwrap();
        assert_ne!(y.binding.text_digest, b.text_digest);
        // Not an option: no request.
        assert!(confirm_request(&k, "bridge-1", "dev-1", "maybe", "Alpha", [7; 32]).is_err());
    }
}
