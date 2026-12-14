//! 에이전트끼리 대화 (agent-to-agent talk, design `ai-talk-group.md` §6.2, SEC-TALK-17): the
//! glue of MCP `say_to` over the relay's folder queue. The pure parts are
//! `rooms::talk::exchange` (count, open asks, hint) and `rooms::talk::relay` (the frames).
//!
//! * `say_to` from a lane of the room **in its own turn** of the owner's **current** message (the
//!   relay step it answers now, or a single `@` message's turn while it holds its folder), not
//!   limited by the owner: the ask is posted as the caller's `message.agent{to, groupMessageId}`
//!   (data: never routed), kept in the transcript as part of that message's chain, and a step
//!   for the asked agent is put right behind the turn under way in the **asked lane's** folder
//!   (`FolderOrder::offer_front`, `by` = the asker, one deeper).
//! * The asked agent's turn ends (done, or let go: `next`, `no_reply`, `stalled`, `timeout`):
//!   its replies after the ask's **write** go back to the asker as a step of their own, again
//!   right behind, in the asker's folder (`by` = the answerer). A turn that ended (`ended`), was
//!   never written (`failed`) or was cut short by another step written to its lane sends
//!   nothing back; the ask just closes. The answer back never counts.
//! * One open ask per asker (from its `say_to` until the answer is written to it), at most
//!   [`MAX_EXCHANGES`] per owner message; the first refusal past it (or the talk ending at it)
//!   posts `talk.exchange{capped}` once. A new owner message, `talk.stop_exchange`, the
//!   emergency lock, a history lock or clear end it (`group_user_committed`, `group_scrub`,
//!   `relay_forget`); a running one is told `ended` (`stopped` for the owner's stop). Its steps
//!   made ready but not written (they hold their folder) fail and let the folder go; one that
//!   reaches its write anyway is refused there (`superseded`).
//! * `talk.exchange{state: running|ended|capped|stopped}` (stored, ids and counts only).
//! * Every `message.delivery` of a step an agent caused carries `by` (the phone never takes it
//!   for the owner's step of that agent).
//!
//! Every step it makes is checked at its write like the owner's own (`delivery_refused`: the
//! owner's device, its rights, the agent still a participant, the history, the lock), and goes
//! through the same lane input path: the CLI's own approvals apply as ever (it grants nothing).

use super::*;
use crate::mcp::Binding;
use crate::mcp::backend::SayAck;
use crate::rooms::talk::exchange::{self, MAX_DEPTH, MAX_EXCHANGES, Pending, SayRefusal};

/// `talk.exchange` (PROTOCOL §12.3).
const EXCHANGE_EVENT: &str = "talk.exchange";

fn exchange_note(group: &str, x: &Exchange, state: &str) -> (String, Value) {
    (
        group.to_owned(),
        json!({
            "v": wire::EVENT_VERSION,
            "roomId": group,
            "groupMessageId": x.gmid,
            "state": state,
            "used": x.used,
            "max": MAX_EXCHANGES,
        }),
    )
}

impl GroupSt {
    /// A relay step's turn ended ([`GroupSt::finish_turn`]): an asked agent's answer goes back
    /// to its asker right behind it, unless the turn ended without one (`ended`, `failed`), the
    /// owner stopped the talk, or the ask is gone (a new message, the asker's lane ended).
    /// `answer_back: false`: nothing goes back whatever the reason (its turn was cut short by
    /// another step written to its lane).
    pub(super) fn talk_turn_ended(
        &mut self,
        t: &OnTurn,
        reason: Option<&'static str>,
        answer_back: bool,
    ) {
        let back = {
            let Some(x) = self
                .exchanges
                .get_mut(&t.group_id)
                .filter(|x| x.gmid == t.gmid)
            else {
                return;
            };
            match &t.asked_by {
                Some((asker, ask_n, after))
                    if x.pending
                        .get(asker)
                        .is_some_and(|p| p.target == t.agent_id && p.ask_n == *ask_n) =>
                {
                    if x.stopped || !answer_back || matches!(reason, Some("ended" | "failed")) {
                        x.pending.remove(asker);
                        None
                    } else {
                        let p = x.pending.get(asker).cloned();
                        x.of += 1;
                        let depth = t.depth.saturating_add(1).min(MAX_DEPTH);
                        p.map(|p| {
                            let d = Delivery {
                                device: x.device.clone(),
                                group_id: t.group_id.clone(),
                                agent_id: asker.clone(),
                                text: x.owner_text.clone(),
                                secret: false,
                                mode: Mode::Relay {
                                    step: x.of,
                                    of: x.of,
                                    depth,
                                },
                                by: Some(t.agent_id.clone()),
                                attachments: Arc::default(),
                                ask: Some(AskStep {
                                    from: t.agent_id.clone(),
                                    question: None,
                                    ask_n: *ask_n,
                                    after: *after,
                                }),
                            };
                            (p.cwd, Waiting::new(p.asker_lane, t.gmid.clone(), d, false))
                        })
                    }
                }
                _ => None,
            }
        };
        if let Some((cwd, w)) = back
            && let Offer::Go(w) = self.order.offer_front(&cwd, w, mono())
        {
            self.ready.push(w);
        }
        self.talk_check_ended(&t.group_id);
    }

    /// A step an agent caused will not be written (superseded, stopped, failed, its lane gone):
    /// its ask closes (nothing more comes of it).
    pub(super) fn talk_step_dropped(&mut self, w: &Waiting<Delivery>) {
        let Some(a) = &w.item.ask else {
            return;
        };
        // The asker and the agent it asked.
        let (asker, target) = match (&a.question, &w.item.by) {
            (Some(_), Some(by)) => (by.clone(), w.item.agent_id.clone()),
            (None, _) => (w.item.agent_id.clone(), a.from.clone()),
            (Some(_), None) => return,
        };
        if let Some(x) = self
            .exchanges
            .get_mut(&w.item.group_id)
            .filter(|x| x.gmid == w.group_message_id)
            && x.pending
                .get(&asker)
                .is_some_and(|p| p.target == target && p.ask_n == a.ask_n)
        {
            x.pending.remove(&asker);
        }
        self.talk_check_ended(&w.item.group_id);
    }

    /// The answer back was written to `asker`: its ask closes (it may ask again in that turn).
    pub(super) fn talk_answered(&mut self, group: &str, gmid: &str, asker: &str) {
        if let Some(x) = self.exchanges.get_mut(group).filter(|x| x.gmid == gmid) {
            x.pending.remove(asker);
        }
    }

    /// Whether the talk of `gmid` in `group` still runs (not replaced, dropped or stopped): a
    /// step it caused may be written only then.
    pub(super) fn talk_open(&self, group: &str, gmid: &str) -> bool {
        self.exchanges
            .get(group)
            .is_some_and(|x| x.gmid == gmid && !x.stopped)
    }

    /// The talk of `group` is dropped (a new owner message, a lock, a clear): its open asks
    /// close and, if it was running, `talk.exchange{ended}` is noted (never dropped silently).
    pub(super) fn talk_drop(&mut self, group: &str) {
        if let Some(x) = self.exchanges.remove(group)
            && x.running
        {
            self.notes.push(exchange_note(group, &x, "ended"));
        }
    }

    /// The steps made ready ([`GroupSt::ready`]) that `pred` takes: each holds its folder and was
    /// not written; the caller fails them and lets the folders go ([`AiLive::talk_drop_ready`]).
    pub(super) fn take_ready(
        &mut self,
        pred: impl Fn(&Waiting<Delivery>) -> bool,
    ) -> Vec<Waiting<Delivery>> {
        let (gone, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.ready)
            .into_iter()
            .partition(|w| pred(w));
        self.ready = keep;
        gone
    }

    /// A lane ended: its open asks and those asked of it close (no answer comes of them).
    pub(super) fn talk_lane_ended(&mut self, lane: &str) {
        let mut groups = Vec::new();
        for (g, x) in &mut self.exchanges {
            let before = x.pending.len();
            x.pending
                .retain(|_, p| p.asker_lane != lane && p.target_lane != lane);
            if x.pending.len() != before {
                groups.push(g.clone());
            }
        }
        for g in groups {
            self.talk_check_ended(&g);
        }
    }

    /// The talk of `group`'s current message has nothing open and no agent step under way:
    /// `talk.exchange{ended}` (and `capped` once, when it ended at the cap).
    fn talk_check_ended(&mut self, group: &str) {
        let Some(x) = self.exchanges.get(group) else {
            return;
        };
        let busy = self
            .on_turn
            .values()
            .any(|o| o.group_id == group && o.gmid == x.gmid && o.by.is_some());
        if !x.running || !x.idle() || busy {
            return;
        }
        let Some(x) = self.exchanges.get_mut(group) else {
            return;
        };
        x.running = false;
        let mut notes = vec![exchange_note(group, x, "ended")];
        if x.used >= MAX_EXCHANGES && !x.capped {
            x.capped = true;
            notes.push(exchange_note(group, x, "capped"));
        }
        self.notes.extend(notes);
    }
}

impl AiLive {
    /// What the talk made ready under the group's mutex, now that it is let go: its
    /// `talk.exchange` events, then the steps that may go at once.
    pub(super) fn talk_flush(&self, live: &Arc<Live>) {
        loop {
            let (ready, notes) = {
                let mut st = self.group.st();
                (std::mem::take(&mut st.ready), std::mem::take(&mut st.notes))
            };
            if ready.is_empty() && notes.is_empty() {
                return;
            }
            for (g, p) in notes {
                self.group_event(live, &g, EXCHANGE_EVENT, p);
            }
            for w in ready {
                let lane = w.lane.clone();
                self.deliver(live, w);
                self.emit_lane(live, &lane);
            }
        }
    }

    /// Steps taken out of `ready` ([`GroupSt::take_ready`]) that will not be written: each fails
    /// with `reason` (its ask closes) and lets go of the folder it holds, which goes on.
    pub(super) fn talk_drop_ready(
        &self,
        live: &Arc<Live>,
        ready: Vec<Waiting<Delivery>>,
        reason: GroupFail,
    ) {
        for w in ready {
            self.fail_waiting(live, &w, reason, "failed");
            let next = self.group.st().order.release(&w.lane, mono());
            for n in next {
                let lane = n.lane.clone();
                self.deliver(live, n);
                self.emit_lane(live, &lane);
            }
            self.emit_agent(live, &w.item.group_id, &w.item.agent_id);
        }
    }

    /// Whether `lane` may call `say_to`: it was started with a live MCP token and the owner's
    /// `mcp_server` and `mcp_post` are on.
    fn lane_can_say(&self, lane: &str) -> bool {
        use bridge_rooms::features::Feature;
        let Some(w) = self.group.orch.get() else {
            return false;
        };
        w.gate().effective(Feature::McpServer)
            && w.gate().effective(Feature::McpPost)
            && self
                .rooms
                .mcp_cred()
                .is_some_and(|c| c.session_of(lane).is_some())
    }

    /// The agents of `v` that `agent` may ask now: enabled, approved, with a handle, not
    /// limited by the owner, with a running lane in the room. (name, handle) each.
    fn askable(&self, v: &View, agent: &str) -> Vec<(String, String, String)> {
        let now = now_secs();
        self.members(&v.group_id)
            .iter()
            .filter(|p| p.enabled && p.profile_id != agent && !manual_limited(p, now))
            .filter_map(|p| {
                let a = v.agents.get(&p.profile_id).filter(|a| a.approved)?;
                let handle = a.handle.clone()?;
                let running = v.lanes.iter().any(|l| {
                    l.agent == p.profile_id
                        && self
                            .rooms
                            .get(&l.id)
                            .is_some_and(|h| h.phase() == Phase::Active)
                });
                running.then(|| (p.profile_id.clone(), a.name.clone(), handle))
            })
            .collect()
    }

    /// The hint line of `lane`'s text for the owner message `gmid` (design §6.2): only for a
    /// lane that may call `say_to`, in the room's current talk, not stopped, asks left, and
    /// somebody to ask.
    pub(super) fn talk_hint(
        &self,
        lane: &str,
        v: &View,
        gmid: &str,
        agent: &str,
    ) -> Option<String> {
        if !self.lane_can_say(lane) {
            return None;
        }
        let (remaining, stopped, images) = {
            let st = self.group.st();
            let x = st.exchanges.get(&v.group_id)?;
            if x.gmid != gmid {
                return None;
            }
            (x.remaining(), x.stopped, x.images_open())
        };
        // No image hint once the owner stopped the talk (`images_open`) or for an agent the
        // owner limited (its `send_image` is refused, `image.limited`).
        let images = images
            && !self
                .member(&v.group_id, agent)
                .is_some_and(|m| manual_limited(&m, now_secs()));
        let say = if stopped {
            None
        } else {
            let others: Vec<(String, String)> = self
                .askable(v, agent)
                .into_iter()
                .map(|(_, name, handle)| (name, handle))
                .collect();
            exchange::hint(&others, remaining)
        };
        // `send_image` (design §6.3) has the same switches: one line more, merged.
        let image = images.then_some(exchange::IMAGE_HINT);
        match (say, image) {
            (Some(s), Some(i)) => Some(format!("{s}\n{i}")),
            (Some(s), None) => Some(s),
            (None, Some(i)) => Some(i.to_owned()),
            (None, None) => None,
        }
    }

    /// MCP `say_to` of `caller` (a lane of the chat room `gid`, checked by the port) to the
    /// agent `handle` names (design §6.2). `Err`: a wire code.
    pub(super) fn talk_say_to(
        &self,
        live: &Arc<Live>,
        caller: &Binding,
        gid: &str,
        handle: &str,
        text: &str,
    ) -> Result<SayAck, &'static str> {
        if self.rooms.emergency() {
            return Err("emergency.locked");
        }
        if self.seq_state_blocked(gid) {
            return Err("history.unavailable");
        }
        let v = self.view(live, gid).ok_or("talk.denied")?;
        let lane = caller.lane_room_id.as_str();
        // The caller's own run: its lane runs now, in this generation.
        let lane_live = self.rooms.get(lane).is_some_and(|h| {
            h.phase() == Phase::Active && u64::from(h.generation()) == caller.generation
        });
        let Some(cwd) = v
            .lanes
            .iter()
            .find(|l| l.id == lane)
            .map(|l| l.cwd.clone())
            .filter(|_| lane_live)
        else {
            return Err("talk.denied");
        };
        // The owner's manual limit holds its asks too (as it holds the owner's messages to it).
        let Some(me) = self.member(gid, &caller.agent_id) else {
            return Err("talk.denied");
        };
        if manual_limited(&me, now_secs()) {
            return Err("talk.limited");
        }
        // The target: an agent of this room by its handle (never an id, never another room).
        let handle = handle.trim();
        let handle = handle
            .strip_prefix('@')
            .unwrap_or(handle)
            .to_ascii_lowercase();
        let named = self.members(gid).into_iter().find_map(|p| {
            let a = v.agents.get(&p.profile_id)?;
            (a.handle.as_deref().map(str::to_ascii_lowercase).as_deref() == Some(handle.as_str()))
                .then_some(p.profile_id)
        });
        let askable = self.askable(&v, &caller.agent_id);
        let target_lane = named.as_deref().and_then(|t| {
            askable.iter().find(|(id, _, _)| id == t).and_then(|_| {
                v.lanes
                    .iter()
                    .find(|l| {
                        l.agent == t
                            && self
                                .rooms
                                .get(&l.id)
                                .is_some_and(|h| h.phase() == Phase::Active)
                    })
                    .map(|l| (l.id.clone(), l.cwd.clone()))
            })
        });
        let Some(mid) = new_id("amsg-") else {
            return Err("proto.invalid");
        };
        let persist = self.stored().contains(gid);
        let seq_now = self.log.progress().map_or(0, |p| p.seq);
        let mut refused_notes = false;
        let result = {
            let mut guard = self.group.st();
            let st: &mut GroupSt = &mut guard;
            // The caller asks only in its own turn of the conversation: the relay step it answers
            // now (`on_turn`), or a single `@` message's turn (no step: its lane holds the
            // folder with that message). Never after its turn ended, nor while another agent's
            // step runs (that output would be taken for the answer).
            let caller_turn = match st.on_turn.get(lane) {
                Some(o) => Some(o.gmid.clone()),
                None if st.order.holds(lane) => st.turns.get(lane).cloned(),
                None => None,
            };
            let outcome = (|| {
                let x = st
                    .exchanges
                    .get_mut(gid)
                    .ok_or(SayRefusal::NoConversation.code())?;
                if let Err(r) = x.check(&caller.agent_id, caller_turn.as_deref()) {
                    // The first refusal at the cap tells the room once.
                    if r == SayRefusal::Limit && !x.capped {
                        x.capped = true;
                        let note = exchange_note(gid, x, "capped");
                        st.notes.push(note);
                        refused_notes = true;
                    }
                    return Err(r.code());
                }
                exchange::target_check(&caller.agent_id, named.as_deref(), target_lane.is_some())
                    .map_err(SayRefusal::code)?;
                let (Some(target), Some((target_lane, target_cwd))) =
                    (named.clone(), target_lane.clone())
                else {
                    return Err(SayRefusal::Unavailable.code());
                };
                // One more step must fit the target's folder queue (each holds text): the ask is
                // queued where the asked lane runs; its answer back where the asker runs.
                if st.order.full(&target_cwd, &target_lane, false) {
                    return Err("room.busy");
                }
                let gmid = x.gmid.clone();
                // The ask as the caller's post: data, never routed (T66), stored with the room.
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": gid,
                    "messageId": mid,
                    "agentId": caller.agent_id,
                    "laneId": lane,
                    "text": text,
                    "to": target,
                    "groupMessageId": gmid,
                });
                let item = seq::group_item(gid, gid, "message.agent", p, persist, None);
                self.seq_tx
                    .try_send(SeqIn::Items(vec![item]))
                    .map_err(|_| "room.busy")?;
                let ask_n = st
                    .transcripts
                    .entry(gid.to_owned())
                    .or_insert_with(|| Transcript::new(false, 0))
                    .ask(&caller.agent_id, &gmid, &target, text, seq_now);
                let depth = st
                    .on_turn
                    .get(lane)
                    .filter(|o| o.gmid == gmid)
                    .map_or(0, |o| o.depth)
                    .saturating_add(1)
                    .min(MAX_DEPTH);
                x.used += 1;
                x.of += 1;
                x.pending.insert(
                    caller.agent_id.clone(),
                    Pending {
                        target: target.clone(),
                        asker_lane: lane.to_owned(),
                        target_lane: target_lane.clone(),
                        cwd: cwd.clone(),
                        ask_n,
                    },
                );
                let mut notes = Vec::new();
                if !x.running {
                    x.running = true;
                    notes.push(exchange_note(gid, x, "running"));
                }
                let d = Delivery {
                    device: x.device.clone(),
                    group_id: gid.to_owned(),
                    agent_id: target.clone(),
                    text: x.owner_text.clone(),
                    secret: false,
                    mode: Mode::Relay {
                        step: x.of,
                        of: x.of,
                        depth,
                    },
                    by: Some(caller.agent_id.clone()),
                    attachments: Arc::default(),
                    ask: Some(AskStep {
                        from: caller.agent_id.clone(),
                        question: Some(text.to_owned()),
                        ask_n,
                        after: ask_n,
                    }),
                };
                let remaining = x.remaining();
                st.notes.extend(notes);
                // Right behind the turn under way (or at once when the folder is free).
                let w = Waiting::new(target_lane, gmid, d, false);
                if let Offer::Go(w) = st.order.offer_front(&target_cwd, w, mono()) {
                    st.ready.push(w);
                }
                Ok((target, remaining))
            })();
            outcome
        };
        if refused_notes || result.is_ok() {
            self.talk_flush(live);
        }
        let (target, remaining) = result?;
        // It waits for its turn now (`waiting_for`).
        self.emit_agent(live, gid, &target);
        Ok(SayAck { remaining })
    }

    /// `talk.stop_exchange{roomId}` (design §6.2): the agents' talk of the room's current
    /// message stops: no more `say_to` until the owner's next message, the open asks close,
    /// what waits of it is cancelled (`superseded`); the agent answering now finishes, and
    /// nothing of it goes back.
    pub(super) fn talk_stop_exchange(
        &self,
        live: &Arc<Live>,
        device: &str,
        room: &str,
        crid: &str,
    ) -> ServerEvent {
        let Some(v) = self.view(live, room) else {
            return error(RoomError::PermDenied.code(), Some(crid));
        };
        // Fail closed while a group event is not recorded (B9), as the other commands.
        if self.seq_state_blocked(&v.group_id) {
            return error("history.unavailable", Some(crid));
        }
        let mut cwds: Vec<String> = v.lanes.iter().map(|l| l.cwd.clone()).collect();
        cwds.sort();
        cwds.dedup();
        let (gone, ready) = {
            let mut guard = self.group.st();
            let st: &mut GroupSt = &mut guard;
            match st.exchanges.get_mut(&v.group_id) {
                Some(x) => {
                    let open = x.running || !x.pending.is_empty();
                    x.stopped = true;
                    x.pending.clear();
                    x.running = false;
                    let gmid = x.gmid.clone();
                    if open {
                        let note = exchange_note(&v.group_id, x, "stopped");
                        st.notes.push(note);
                    }
                    let ours = |w: &Waiting<Delivery>| {
                        w.item.group_id == v.group_id
                            && w.group_message_id == gmid
                            && w.item.by.is_some()
                    };
                    let mut gone = Vec::new();
                    for cwd in &cwds {
                        gone.extend(st.order.cancel_waiting(cwd, ours));
                    }
                    // Those made ready hold their folder: failed and let go, never written.
                    let ready = st.take_ready(ours);
                    (gone, ready)
                }
                None => (Vec::new(), Vec::new()),
            }
        };
        for w in gone {
            self.fail_waiting(live, &w, GroupFail::Superseded, "failed");
            self.emit_agent(live, &w.item.group_id, &w.item.agent_id);
        }
        self.talk_drop_ready(live, ready, GroupFail::Superseded);
        self.talk_flush(live);
        self.group_reply(live, room, device, crid)
    }
}
