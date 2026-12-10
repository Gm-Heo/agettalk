//! The AI talk group on the service WebSocket (PROTOCOL §12, design `ai-talk-group.md`, G7).
//!
//! One `ai_group` room per Bridge; its agents run in hidden lanes (stored AI rooms with
//! `groupId` and no ACL of their own: the group's is read every time, SEC-TALK-04). The phone
//! names the group and an `agentId` (and a project name), never a lane or a path.
//!
//! * `message.send` to the group: the server parses the prefix tokens (`bridge_rooms::talk`),
//!   commits the group's `message.user` first, and only then hands each target lane its input
//!   (SEC-TALK-03). A failure of one agent (`not_running`, `busy`, `lease`, ...) is that agent's
//!   `message.delivery{failed}` under the group and never stops the others. A message never
//!   starts a lane. A routing error sends nothing (`message.route_error`, to the sender only).
//! * Lanes in one folder get one message one after another (SEC-TALK-09, [`FolderOrder`]).
//! * `participant.state` (not stored) goes to the group's viewers on every change and is in the
//!   group's `room.list` entry and snapshot.
//!
//! Locks: the group's own mutex, the rooms mutex and a room handle are never held together:
//! what one needs from the other is copied out first.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use bridge_protocol::messages::{MessageKey, MessageSend};
use bridge_protocol::{GroupFrame, ServerEvent};
use bridge_rooms::RoomError;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::talk::{ParticipantView, parse_routing, resolve_routing};
use bridge_rooms::wire;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_storage::ai_group::{AiSettings, MAX_ICON_BYTES, MAX_PARTICIPANTS, ParticipantRecord};
use bridge_storage::{AuditEvent, AuditNote};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use super::seq::{self, AiStream, SeqIn};
use super::{AiLive, ai_event, rfc3339_ms};
use crate::rooms::ai::{AiError, AiEvent, AiRoomRecord, LaneLaunch, Phase, StartRefused};
use crate::rooms::live::{Live, change_code, error, new_id};
use crate::rooms::talk::order::{FolderOrder, Offer, Waiting};
use crate::rooms::talk::state::{LaneTrack, Tick, hint};
use crate::rooms::talk::{
    AgentIcon, AgentMeta, AgentRef, GroupCreate, GroupFail, GroupInvite, IconLimit,
    MAX_EXCERPT_BYTES, MAX_RUNNING_LANES, ParticipantLane, ParticipantLimited, ProjectsList,
    StoreFail, TalkStore, excerpt, manual_limited, parse_until, project_of, project_ok, route_kind,
    until_ok,
};
use crate::rooms::{ChangeDone, ChangeError, ChangeOutcome, ChangeRequest};

pub(super) use crate::rooms::talk::GROUP_CAPABILITY;

mod orch_wire;
pub(crate) use orch_wire::OrchStartup;

/// How often lanes' activity estimates and the same-folder waits are looked at.
const TICK: Duration = Duration::from_millis(250);
/// Every this many ticks (5 s) the participants are read from the store again: one removed on
/// the PC has lost its lanes there, and the mirror follows (`prune_lanes`).
const REFRESH_TICKS: u32 = 20;
/// Lane message ids remembered with their group message (for `groupMessageId`).
const LANE_MSGS_MAX: usize = 4096;
/// Waiting group messages between their `message.user` and its commit.
const FANOUTS_MAX: usize = 64;
/// A fan-out whose commit has not answered for this long (past the sequencer's `hard_wait`)
/// is dropped by the tick (each target's delivery fails, see `sweep_fanouts`), so a lost item
/// can never fill [`FANOUTS_MAX`] and starve `message.send`.
const FANOUT_TTL: Duration = Duration::from_secs(180);
/// What is kept of a delivered text for the signal's echo check: its last
/// `MAX_WINDOW_BYTES`, all `bridge_pty::signals::detect_signal` looks at (so the check is the
/// same as with the whole text). A digest or a head would break it (it matches the output's
/// last line inside the echo). Kept from the delivery until its `sent`/`failed` only; with
/// [`LANE_MSGS_MAX`] ids that is at most 16 MiB in theory, in practice the few messages in the
/// lanes' queues (16 items each).
const ECHO_KEEP_BYTES: usize = bridge_pty::signals::MAX_WINDOW_BYTES;

/// The end of `s` that the echo check looks at ([`ECHO_KEEP_BYTES`], on a char boundary).
fn echo_tail(s: &str) -> String {
    let mut start = s.len().saturating_sub(ECHO_KEEP_BYTES);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_owned()
}

/// A delivery to one lane, kept until it is written to the lane's queue. A secret's text is
/// overwritten when dropped (best effort, as `message.send`'s).
pub(crate) struct Delivery {
    device: String,
    agent_id: String,
    text: String,
    secret: bool,
}

impl Drop for Delivery {
    fn drop(&mut self) {
        if self.secret {
            wipe(&mut self.text);
        }
    }
}

/// Overwrite a string's bytes (best effort: earlier reallocations are out of reach).
fn wipe(s: &mut String) {
    let mut b = std::mem::take(s).into_bytes();
    b.fill(0);
    std::hint::black_box(&b);
}

/// A secret message's text while `message.send` works on it: overwritten when dropped, on
/// every return path (B13).
struct Wiped {
    s: String,
    secret: bool,
}

impl Drop for Wiped {
    fn drop(&mut self) {
        if self.secret {
            wipe(&mut self.s);
        }
    }
}

/// One target of a group message.
struct Target {
    agent_id: String,
    /// `(lane, folder)` of its running lane; `None`: it fails with `fail`.
    lane: Option<(String, String)>,
    fail: GroupFail,
}

/// A group message between `message.user` and its commit.
struct Fanout {
    device: String,
    text: String,
    secret: bool,
    targets: Vec<Target>,
    /// When `message.send` made it ([`FANOUT_TTL`]).
    at: Instant,
    /// The emergency lock or a history lock came before the commit: the text is gone, and
    /// every target fails with this reason when the commit comes (nothing is written).
    void: Option<GroupFail>,
}

/// Every dropped fan-out's text is overwritten (best effort), secret or not: a swept or voided
/// one may have been in memory for minutes.
impl Drop for Fanout {
    fn drop(&mut self) {
        wipe(&mut self.text);
    }
}

#[derive(Default)]
struct GroupSt {
    /// Participants as last read from the store (every command that changes them reads again).
    participants: Vec<ParticipantRecord>,
    /// `participants` was read from the store at least once (before: never prune by it).
    participants_loaded: bool,
    settings: Option<AiSettings>,
    /// Project names below the root, as last listed.
    projects: Vec<String>,
    tracks: HashMap<String, LaneTrack>,
    /// Lane → the group message last handed to it (`turn`).
    turns: HashMap<String, String>,
    /// Lane → the last group message handed to it, with its delivered text (`None` for a
    /// secret message) and the lane's generation then: a schedule draft's origin
    /// (`orch_wire::GroupDraftOrigin`). Dropped when the lane ends.
    turn_origins: HashMap<String, TurnOrigin>,
    /// Lane message id → its group message and what the echo check needs.
    lane_msgs: HashMap<String, LaneMsg>,
    lane_msg_order: VecDeque<String>,
    fanouts: HashMap<String, Fanout>,
    order: FolderOrder<Delivery>,
    /// The last `participant.state` payload sent per key (agent or lane): only changes go out.
    shown: HashMap<String, Value>,
    /// Lane approval cards not answered yet: request id → (lane, decorated payload). The phone
    /// does not take them from the group's history; they are sent again after a sync.
    cards: BTreeMap<String, (String, Value)>,
}

/// See `GroupSt::lane_msgs`.
struct LaneMsg {
    group_message_id: String,
    /// The end of the delivered text ([`echo_tail`]) until its `sent`/`failed` (then handed to
    /// the lane's estimate or dropped); never a secret's.
    echo: Option<String>,
    secret: bool,
}

/// See `GroupSt::turn_origins`. The text is kept whole (it is the schedule card's
/// `originalText`); one per lane, so at most the lane count times 16 KiB. The emergency lock
/// and a history lock drop it.
struct TurnOrigin {
    group_message_id: String,
    /// The text written to the lane (routing tokens removed); `None` for a secret message.
    text: Option<String>,
    generation: u32,
}

/// At most this many open lane cards are kept for the re-send (oldest request ids go first).
const MAX_OPEN_CARDS: usize = 64;

/// The AI talk group's part of [`AiLive`].
#[derive(Default)]
pub(crate) struct GroupLive {
    store: OnceLock<Arc<dyn TalkStore>>,
    /// The `Live` this belongs to (for work started from a `&Live` call).
    live: OnceLock<Weak<Live>>,
    st: Mutex<GroupSt>,
    icons: Mutex<IconLimit>,
    /// `participant.start` one at a time (B7): the lane look-up, the running count, the lane's
    /// creation and its start are one step, so two starts never make two lanes or a ninth.
    starts: tokio::sync::Mutex<()>,
    /// Counts root changes (B8): a start that saw another value before its spawn is ended.
    root_epoch: AtomicU64,
    /// The orchestrator and MCP wiring (P3e2); unset until `enable_orchestration`.
    orch: OnceLock<Arc<orch_wire::OrchWire>>,
}

impl GroupLive {
    fn st(&self) -> std::sync::MutexGuard<'_, GroupSt> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// What a lane's events are decorated with (`seq::prepare`).
pub(super) struct LaneTag {
    pub(super) group_id: String,
    pub(super) agent_id: String,
    pub(super) project: Option<String>,
    pub(super) turn: Option<String>,
}

/// One stored lane.
#[derive(Clone)]
struct LaneRec {
    id: String,
    agent: String,
    cwd: String,
}

/// The group as the rooms mutex has it, copied out.
struct View {
    group_id: String,
    name: String,
    creator: String,
    lanes: Vec<LaneRec>,
    agents: HashMap<String, AgentMeta>,
}

fn now_secs() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn now_ms() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// `participant.state.since`: never null (the phone refuses `since:null`). `rfc3339_ms` fails
/// only past year 9999; then the Unix epoch stands in.
fn since_text(ms: u64) -> String {
    rfc3339_ms(ms).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

/// The monotonic now that follows tokio's clock (paused in tests).
fn mono() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn reason_of(e: &AiError) -> GroupFail {
    match e {
        AiError::Busy => GroupFail::Busy,
        AiError::LeaseNotHeld { .. } => GroupFail::Lease,
        AiError::InputLocked => GroupFail::InputLocked,
        AiError::EmergencyLocked => GroupFail::EmergencyLocked,
        AiError::Revoked => GroupFail::Revoked,
        AiError::TooLarge => GroupFail::TooLarge,
        AiError::Invalid => GroupFail::Invalid,
        _ => GroupFail::NotRunning,
    }
}

fn note(device: &str, detail: String) -> AuditNote {
    AuditNote {
        at: OffsetDateTime::now_utc(),
        event: AuditEvent::AiGroupParticipantChanged,
        device_id: Some(device.to_owned()),
        detail: Some(detail),
    }
}

impl Live {
    /// An AI talk group command (PROTOCOL §12.2). `None`: the group is not wired (no
    /// `ai.group.v1`). The answer comes on the stream (the store is asked first).
    pub(crate) fn ai_group_command(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        frame: GroupFrame,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Option<Result<AiStream, Box<ServerEvent>>> {
        let ai = self.ai.get()?.clone();
        if !ai.group_wired() {
            return None;
        }
        Some(ai.group_command(self, rec, raw, frame, envelope_room, crid))
    }

    /// G5's `AiRootChanged`: every running lane ends (`session.ended{root_changed}`), what
    /// waited for a folder fails, nothing starts again by itself.
    /// Returns how many lanes were running and ended (`lanesEnded` of `aiSettingsSet`).
    pub(crate) fn ai_root_changed(self: &Arc<Self>) -> usize {
        self.ai
            .get()
            .cloned()
            .map_or(0, |ai| ai.group_root_changed(self))
    }

    /// How many AI talk group lanes run now (G5's root review).
    pub(crate) fn ai_running_lanes(&self) -> usize {
        self.ai.get().map_or(0, |ai| ai.group_running_lanes(self))
    }
}

impl AiLive {
    /// **Tests only**: the group messages waiting for their commit.
    #[cfg(test)]
    pub(crate) fn group_fanouts_for_test(&self) -> Vec<String> {
        self.group.st().fanouts.keys().cloned().collect()
    }

    /// **Tests only**: a fan-out from `device` to `agents` whose commit (or its hand-off) never
    /// came, already past [`FANOUT_TTL`] (the ticker sweeps it). Its id.
    #[cfg(test)]
    pub(crate) fn group_stale_fanout_for_test(&self, device: &str, agents: &[&str]) -> String {
        let id = "msg-stale-fanout".to_owned();
        let at = mono()
            .checked_sub(FANOUT_TTL + Duration::from_secs(1))
            .expect("the monotonic clock runs long enough");
        self.group.st().fanouts.insert(
            id.clone(),
            Fanout {
                device: device.to_owned(),
                text: "lost".to_owned(),
                secret: false,
                targets: agents
                    .iter()
                    .map(|a| Target {
                        agent_id: (*a).to_owned(),
                        lane: None,
                        fail: GroupFail::NotRunning,
                    })
                    .collect(),
                at,
                void: None,
            },
        );
        id
    }

    /// **Tests only**: whether `lane` holds its folder (same-folder order).
    #[cfg(test)]
    pub(crate) fn group_holds_folder_for_test(&self, lane: &str) -> bool {
        self.group.st().order.holds(lane)
    }

    pub(super) fn group_wired(&self) -> bool {
        self.group.store.get().is_some()
    }

    fn talk(&self) -> Option<Arc<dyn TalkStore>> {
        self.group.store.get().cloned()
    }

    /// Wire the group (once, from `enable_ai`): the backend's store, the cache, the ticker.
    pub(super) async fn wire_group(self: &Arc<Self>, live: &Arc<Live>) {
        let Some(store) = live.backend.talk_store() else {
            return;
        };
        if self.group.store.set(store).is_err() {
            return;
        }
        let _ = self.group.live.set(Arc::downgrade(live));
        self.group_refresh().await;
        let weak: Weak<Live> = Arc::downgrade(live);
        self.runtime.spawn(async move {
            let mut every = tokio::time::interval(TICK);
            let mut ticks: u32 = 0;
            loop {
                every.tick().await;
                let Some(live) = weak.upgrade() else {
                    return;
                };
                let Some(ai) = live.ai.get().cloned() else {
                    return;
                };
                ai.group_tick(&live);
                ticks = ticks.wrapping_add(1);
                if ticks.is_multiple_of(REFRESH_TICKS) {
                    // A participant removed on the PC took its lanes in the store (`settle`):
                    // read the participants again (this prunes too).
                    ai.group_refresh().await;
                } else {
                    // A profile disabled on the PC: the registry knows at once.
                    ai.prune_lanes(&live);
                }
            }
        });
    }

    /// Read participants, settings and the project names again.
    async fn group_refresh(self: &Arc<Self>) {
        let Some(store) = self.talk() else {
            return;
        };
        let participants = store.participants().await;
        let settings = store.settings().await;
        let projects = match &settings {
            Ok(Some(s)) => {
                let (store, s) = (store.clone(), s.clone());
                tokio::task::spawn_blocking(move || store.list_projects(&s))
                    .await
                    .ok()
                    .and_then(Result::ok)
            }
            _ => None,
        };
        // The rooms' mirror of who may have a lane (`AiLaneCreate`); the rooms mutex is taken
        // alone, before the group's.
        if let Ok(p) = &participants
            && let Some(live) = self.group.live.get().and_then(Weak::upgrade)
            && let Some(mut g) = live.rooms.lock()
        {
            let group = g.ai_group().map(|e| e.record.room_id.clone());
            g.set_ai_participants(
                p.iter()
                    .filter(|x| Some(&x.group_id) == group.as_ref())
                    .map(|x| x.profile_id.clone())
                    .collect(),
            );
        }
        // Agents that were enabled participants before this read and are not any more (removed
        // or turned off on the PC, or by another path that only changed the store).
        let left: Vec<String> = {
            let mut st = self.group.st();
            let mut left = Vec::new();
            if let Ok(p) = participants {
                if st.participants_loaded {
                    left = st
                        .participants
                        .iter()
                        .filter(|old| old.enabled)
                        .filter(|old| {
                            !p.iter().any(|n| {
                                n.enabled
                                    && n.group_id == old.group_id
                                    && n.profile_id == old.profile_id
                            })
                        })
                        .map(|old| old.profile_id.clone())
                        .collect();
                }
                st.participants = p;
                st.participants_loaded = true;
            }
            if let Ok(s) = settings {
                st.settings = s;
            }
            st.projects = projects.map(|p| p.names).unwrap_or_default();
            left
        };
        for agent in &left {
            self.revoke_agent_tokens(agent);
        }
        if let Some(live) = self.group.live.get().and_then(Weak::upgrade) {
            self.prune_lanes(&live);
        }
    }

    /// Every MCP token of an agent that is no longer an enabled participant (removed, turned
    /// off, its profile disabled): lane tokens and static ones alike, at once, so even its read
    /// tools stop (`McpCred::revoke_agent`). An agent id is its execution profile id here.
    fn revoke_agent_tokens(&self, agent_id: &str) -> usize {
        let n = self
            .rooms
            .mcp_cred()
            .map_or(0, |c| c.revoke_agent(agent_id));
        if n > 0 {
            tracing::info!(
                tokens = n,
                "MCP tokens of an agent that left the AI group were revoked"
            );
        }
        n
    }

    /// The store's rule (storage `ai_group::settle`): every lane names a current participant
    /// and an exec profile that is not disabled; a participant's removal or its profile's
    /// disabling removes its lanes in the same commit. The mirror follows: such lanes end and
    /// leave memory (and the room table). Also from the ticker, for a profile disabled on the
    /// PC. Nothing is pruned before the participants were read once.
    fn prune_lanes(self: &Arc<Self>, live: &Arc<Live>) {
        // Copied out first: the group's mutex and the rooms mutex are never held together.
        let participants: Vec<ParticipantRecord> = {
            let st = self.group.st();
            if !st.participants_loaded {
                return;
            }
            st.participants.clone()
        };
        let (gone, off): (Vec<(String, String)>, Vec<String>) = {
            let Some(g) = live.rooms.lock() else {
                return;
            };
            let Some(group) = g.ai_group().map(|e| e.record.room_id.clone()) else {
                return;
            };
            // Participants turned off, or whose profile is disabled or gone: no MCP token of
            // theirs may work (a disabled profile shows in the registry at once).
            let off: Vec<String> = participants
                .iter()
                .filter(|x| x.group_id == group)
                .filter(|x| {
                    !x.enabled
                        || g.exec().registry().get(&x.profile_id).is_none_or(|v| {
                            *v.state() == bridge_rooms::exec_profile::ExecProfileState::Disabled
                        })
                })
                .map(|x| x.profile_id.clone())
                .collect();
            let gone = g
                .lanes()
                .filter(|e| {
                    let p = &e.record.profile_id;
                    let member = e.record.group_id.as_deref() == Some(group.as_str())
                        && participants
                            .iter()
                            .any(|x| x.group_id == group && &x.profile_id == p);
                    let disabled = g.exec().registry().get(p).is_none_or(|v| {
                        *v.state() == bridge_rooms::exec_profile::ExecProfileState::Disabled
                    });
                    !member || disabled
                })
                .map(|e| (e.record.room_id.clone(), e.record.profile_id.clone()))
                .collect();
            (gone, off)
        };
        for agent in &off {
            self.revoke_agent_tokens(agent);
        }
        if gone.is_empty() {
            return;
        }
        for (lane, _) in &gone {
            self.stop_for_delete(lane);
        }
        let ids: Vec<String> = gone.iter().map(|(l, _)| l.clone()).collect();
        if let Some(mut g) = live.rooms.lock() {
            g.forget_lanes(&ids);
        }
        tracing::info!(
            lanes = ids.len(),
            "AI group lanes of a removed participant or a disabled profile left memory"
        );
        self.reconcile(live);
        let agents: std::collections::BTreeSet<String> = gone.into_iter().map(|(_, a)| a).collect();
        for a in agents {
            self.emit_agent(live, &a);
        }
    }

    pub(super) fn is_group_room(&self, live: &Live, room: &str) -> bool {
        live.rooms
            .lock()
            .is_some_and(|g| g.ai_group().is_some_and(|e| e.record.room_id == room))
    }

    pub(super) fn is_lane_room(&self, live: &Live, room: &str) -> bool {
        live.rooms.lock().is_some_and(|g| g.is_lane(room))
    }

    /// The group's ACL, read now.
    pub(super) fn group_allows(&self, live: &Live, device: &str, p: RoomPermission) -> bool {
        live.rooms
            .lock()
            .is_some_and(|g| g.ai_group().is_some_and(|e| e.acl.allows(device, p)))
    }

    fn view(&self, live: &Live) -> Option<View> {
        let ids: Vec<String> = self
            .group
            .st()
            .participants
            .iter()
            .map(|p| p.profile_id.clone())
            .collect();
        let g = live.rooms.lock()?;
        let e = g.ai_group()?;
        let group_id = e.record.room_id.clone();
        let lanes = g
            .lanes()
            .filter(|l| l.record.group_id.as_deref() == Some(group_id.as_str()))
            .map(|l| LaneRec {
                id: l.record.room_id.clone(),
                agent: l.record.profile_id.clone(),
                cwd: l.record.cwd_canonical.clone().unwrap_or_default(),
            })
            .collect();
        let agents = ids
            .iter()
            .filter_map(|id| {
                g.exec
                    .registry()
                    .get(id)
                    .map(|v| (id.clone(), AgentMeta::of(&v)))
            })
            .collect();
        Some(View {
            group_id,
            name: e.record.name.clone(),
            creator: e.creator().to_owned(),
            lanes,
            agents,
        })
    }

    /// The participants of `group_id` (as last read).
    fn members(&self, group_id: &str) -> Vec<ParticipantRecord> {
        self.group
            .st()
            .participants
            .iter()
            .filter(|p| p.group_id == group_id)
            .cloned()
            .collect()
    }

    // ------------------------------------------------------------------ participant.state

    /// `participant.state` of every lane of `agent` (one without a lane: one entry). Nothing
    /// for an agent that is not (any more) a participant: none after `group.remove`.
    fn agent_states(&self, v: &View, agent: &str) -> Vec<(String, Value)> {
        let now = now_secs();
        let Some(member) = self
            .members(&v.group_id)
            .into_iter()
            .find(|p| p.profile_id == agent)
        else {
            return Vec::new();
        };
        let member = Some(member);
        let meta = v.agents.get(agent);
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        let base = |state: &str| {
            let mut p = json!({
                "v": wire::EVENT_VERSION,
                "roomId": v.group_id,
                "agentId": agent,
                "state": state,
                "since": since_text(now_ms()),
            });
            if let Some(m) = meta {
                p["handle"] = json!(m.handle);
                p["name"] = json!(m.name);
                p["adapterKind"] = json!(m.adapter_kind);
                if let Some(i) = m.custom_icon() {
                    p["iconId"] = json!(i);
                }
                // A preset icon: `iconPreset:"preset:<id>"` (the phone draws it).
                // Only an id of G5's list (`bridge_admin::proto::PRESET_ICON_IDS`).
                if let Some(i) = m
                    .icon
                    .as_deref()
                    .filter(|i| bridge_admin::proto::PRESET_ICON_IDS.contains(i))
                {
                    p["iconPreset"] = json!(i);
                }
            }
            p
        };
        let Some(m) = meta else {
            // The profile is gone from the registry.
            return vec![(agent.to_owned(), base("error"))];
        };
        if !m.approved {
            return vec![(agent.to_owned(), base("needs_reapproval"))];
        }
        let manual = member.as_ref().is_some_and(|r| manual_limited(r, now));
        let lanes: Vec<&LaneRec> = v.lanes.iter().filter(|l| l.agent == agent).collect();
        if lanes.is_empty() {
            return vec![(agent.to_owned(), base("installed"))];
        }
        let st = self.group.st();
        let mut out = Vec::new();
        for l in lanes {
            let phase = self.rooms.get(&l.id).map(|h| h.phase());
            let mut p = match phase {
                Some(Phase::Validating | Phase::Starting | Phase::AwaitingReady) => {
                    base("starting")
                }
                Some(Phase::Active) => {
                    let t = st.tracks.get(&l.id);
                    let (state, reason, ex) = t.map_or(
                        (if manual { "limited_manual" } else { "idle" }, None, None),
                        |t| t.shown(manual),
                    );
                    let mut p = base(state);
                    if let Some(r) = reason {
                        p["reason"] = json!(r);
                    }
                    if let Some(x) = ex {
                        p["excerpt"] = json!(excerpt(x, MAX_EXCERPT_BYTES));
                    }
                    if let Some(t) = t {
                        p["since"] = json!(since_text(t.since_ms));
                    }
                    // Same-folder order (SEC-TALK-09): `reason:"waiting_for"` + `waitingFor`.
                    // Only with the holder's agent (`waitingFor` is required with the reason).
                    if let Some(holder) = st.order.waiting_for(&l.id)
                        && let Some(h) = v.lanes.iter().find(|x| x.id == holder)
                    {
                        p["reason"] = json!("waiting_for");
                        p["waitingFor"] = json!(h.agent);
                    }
                    p
                }
                // `ended`, `interrupted` (after a restart: never started by itself), `failed`.
                _ => base("offline"),
            };
            p["laneId"] = json!(l.id);
            if let Some(r) = &root
                && let Some(project) = project_of(&l.cwd, r)
            {
                p["project"] = json!(project);
            }
            out.push((l.id.clone(), p));
        }
        out
    }

    /// Every participant's states (the snapshot and `room.list`).
    fn all_states(&self, v: &View) -> Vec<Value> {
        self.members(&v.group_id)
            .iter()
            .flat_map(|p| self.agent_states(v, &p.profile_id))
            .map(|(_, p)| p)
            .collect()
    }

    /// Send `agent`'s `participant.state`s that changed to the group's viewers.
    fn emit_agent(&self, live: &Arc<Live>, agent: &str) {
        let Some(v) = self.view(live) else {
            return;
        };
        let changed: Vec<Value> = {
            let states = self.agent_states(&v, agent);
            let mut st = self.group.st();
            states
                .into_iter()
                .filter(|(k, p)| {
                    // `since` alone does not make a change.
                    let mut cmp = p.clone();
                    cmp["since"] = Value::Null;
                    let key = format!("{agent}/{k}");
                    let same = st.shown.get(&key) == Some(&cmp);
                    st.shown.insert(key, cmp);
                    !same
                })
                .map(|(_, p)| p)
                .collect()
        };
        if changed.is_empty() {
            return;
        }
        let viewers = self.viewers(live, &v.group_id, &v.creator);
        for p in changed {
            let ev = ai_event("participant.state", &v.group_id, None, p);
            for d in &viewers {
                live.outbox.try_send_ai(d, &ev);
            }
        }
    }

    fn emit_lane(&self, live: &Arc<Live>, lane: &str) {
        let agent = live
            .rooms
            .lock()
            .and_then(|g| g.ai_rooms.get(lane).map(|e| e.record.profile_id.clone()));
        if let Some(a) = agent {
            self.emit_agent(live, &a);
        }
    }

    /// The group's entry for `room.list` / its state in a snapshot (`kind:"ai_group"`).
    pub(super) fn group_state(&self, live: &Live, device: &str) -> Option<Value> {
        let v = self.view(live)?;
        let allowed = live.rooms.lock().is_some_and(|g| {
            g.ai_group()
                .is_some_and(|e| e.acl.allows(device, RoomPermission::View))
        });
        if !allowed {
            return None;
        }
        // PROTOCOL §12.1: `{v, roomId, kind:"ai_group", name, emergency?, historyUnavailable?}`.
        // The participants come as `participant.state` events ([`Self::states_for`]).
        let blocked = self.seq_state_blocked(&v.group_id);
        Some(json!({
            "v": wire::EVENT_VERSION,
            "roomId": v.group_id,
            "kind": "ai_group",
            "name": v.name,
            "emergency": self.rooms.emergency(),
            "historyUnavailable": blocked,
        }))
    }

    /// `room.list`'s group entry. The participants' `participant.state`s follow it to the
    /// device (a moment later, so the list is there first).
    pub(super) fn group_list_entry(&self, live: &Live, device: &str) -> Option<Value> {
        if !self.group_wired() || !live.backend.device_has(device, perm::ROOM_READ) {
            return None;
        }
        let entry = self.group_state(live, device)?;
        let weak = self.group.live.get()?.clone();
        let device = device.to_owned();
        self.runtime.spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Some(live) = weak.upgrade()
                && let Some(ai) = live.ai.get().cloned()
            {
                for ev in ai.states_for(&live, &device) {
                    live.outbox.try_send_ai(&device, &ev);
                }
            }
        });
        Some(entry)
    }

    /// Every participant's `participant.state` for `device` (after the room list, after a
    /// replay): none without the group's `view`.
    pub(super) fn states_for(&self, live: &Live, device: &str) -> Vec<ServerEvent> {
        if !self.group_allows(live, device, RoomPermission::View)
            || !live.backend.device_has(device, perm::ROOM_READ)
        {
            return Vec::new();
        }
        let Some(v) = self.view(live) else {
            return Vec::new();
        };
        self.all_states(&v)
            .into_iter()
            .map(|p| ai_event("participant.state", &v.group_id, None, p))
            .collect()
    }

    /// A lane event about a prompt (`seq::prepare`, after decoration): a detected card is kept
    /// until any later event of the same request (resolved, stale, sent, …) closes it.
    pub(super) fn note_card(&self, lane: &str, kind: &str, payload: &Value) {
        let Some(id) = payload.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let mut st = self.group.st();
        if kind == "interaction.detected" {
            st.cards
                .insert(id.to_owned(), (lane.to_owned(), payload.clone()));
            while st.cards.len() > MAX_OPEN_CARDS {
                st.cards.pop_first();
            }
        } else {
            st.cards.remove(id);
        }
    }

    /// After a sync (`sync.complete`): each lane card still waiting for an answer, as the live
    /// `interaction.detected` (envelope and payload `roomId` = the lane, no `sequence`): the
    /// phone does not restore lane cards from history (PROTOCOL §12.3). None without the
    /// group's `view`. The phone keeps one card per `requestId`.
    pub(super) fn cards_for(&self, live: &Live, device: &str) -> Vec<ServerEvent> {
        if !self.group_allows(live, device, RoomPermission::View)
            || !live.backend.device_has(device, perm::ROOM_READ)
        {
            return Vec::new();
        }
        let cards: Vec<(String, String, Value)> = self
            .group
            .st()
            .cards
            .iter()
            .map(|(id, (lane, p))| (id.clone(), lane.clone(), p.clone()))
            .collect();
        cards
            .into_iter()
            .filter(|(id, lane, _)| {
                self.is_lane_room(live, lane)
                    && self
                        .approvals
                        .get(id)
                        .is_some_and(|r| r.state.as_str() == "pending")
            })
            .map(|(_, lane, p)| ai_event("interaction.detected", &lane, None, p))
            .collect()
    }

    // ------------------------------------------------------------------ lane events

    /// What `seq::prepare` adds to a lane's events.
    pub(super) fn lane_tag(&self, live: &Live, room: &str) -> Option<LaneTag> {
        let (group_id, agent_id, cwd) = {
            let g = live.rooms.lock()?;
            let e = g.ai_rooms.get(room)?;
            let gid = e.record.group_id.clone()?;
            (
                gid,
                e.record.profile_id.clone(),
                e.record.cwd_canonical.clone().unwrap_or_default(),
            )
        };
        let st = self.group.st();
        let project = st
            .settings
            .as_ref()
            .and_then(|s| project_of(&cwd, &s.root_canonical));
        Some(LaneTag {
            group_id,
            agent_id,
            project,
            turn: st.turns.get(room).cloned(),
        })
    }

    /// A lane-scoped payload names its group and agent (PROTOCOL §12.3): `groupId`, `agentId`,
    /// `project?` and `turn{groupMessageId, laneId}?` are added (kept if already there). The
    /// phone takes a frame for a lane event only by `groupId`, so **every** frame whose room is a
    /// lane passes here (`seq::begin_batch`, `forward_now`, `lock_room`, `history_works`, the
    /// clear, the lane commands' answers). False: `room` is not a lane (nothing changed).
    pub(super) fn tag_lane_payload(&self, live: &Live, room: &str, p: &mut Value) -> bool {
        let Some(tag) = self.lane_tag(live, room) else {
            return false;
        };
        let Some(o) = p.as_object_mut() else {
            return true;
        };
        if o.contains_key("groupId") {
            return true;
        }
        o.insert("groupId".into(), json!(tag.group_id));
        o.insert("agentId".into(), json!(tag.agent_id));
        if let Some(project) = tag.project {
            o.insert("project".into(), json!(project));
        }
        if let Some(turn) = tag.turn {
            o.insert(
                "turn".into(),
                json!({"groupMessageId": turn, "laneId": room}),
            );
        }
        true
    }

    /// The group message a lane message delivers.
    pub(super) fn group_message_of(&self, lane_message: &str) -> Option<String> {
        self.group
            .st()
            .lane_msgs
            .get(lane_message)
            .map(|m| m.group_message_id.clone())
    }

    /// Every event of every room passes here (from its pump, in order) before it is handed on:
    /// a lane's activity estimate.
    pub(super) fn group_observe(&self, live: &Arc<Live>, ev: &AiEvent) {
        if !self.group_wired() {
            return;
        }
        // Lanes that run a task tell the orchestrator first (nothing without one).
        self.orch_observe(ev);
        let room = match ev {
            AiEvent::RoomState { room_id, .. }
            | AiEvent::MessageDelivery { room_id, .. }
            | AiEvent::MessageDelta { room_id, .. }
            | AiEvent::MessageOutput { room_id, .. }
            | AiEvent::ScreenSnapshot { room_id, .. }
            | AiEvent::RoomActivity { room_id, .. }
            | AiEvent::SessionEnded { room_id, .. } => room_id.clone(),
            _ => return,
        };
        let Some((agent, kind)) = live.rooms.lock().and_then(|g| {
            let e = g.ai_rooms.get(&room)?;
            e.record.group_id.as_ref()?;
            let kind = g
                .exec
                .registry()
                .get(&e.record.profile_id)
                .map(|v| v.agent().adapter_kind.clone())
                .unwrap_or_default();
            Some((e.record.profile_id.clone(), kind))
        }) else {
            return;
        };
        let now = mono();
        let mut emit = false;
        let mut ended = false;
        let mut released = Vec::new();
        {
            let mut st = self.group.st();
            match ev {
                AiEvent::RoomState { phase, .. } => {
                    if *phase == Phase::Active {
                        st.tracks
                            .entry(room.clone())
                            .or_insert_with(|| LaneTrack::new(now_ms()));
                    } else if !phase.is_running() {
                        ended = true;
                    }
                    emit = true;
                }
                AiEvent::SessionEnded { .. } => {
                    ended = true;
                    emit = true;
                }
                AiEvent::MessageDelivery {
                    message_id, state, ..
                } => match state {
                    // The echo text moves to the lane's estimate (not kept twice).
                    crate::rooms::ai::DeliveryState::Sent => {
                        let msg = st
                            .lane_msgs
                            .get_mut(message_id)
                            .map(|m| (m.echo.take(), m.secret));
                        if let Some((echo, secret)) = msg {
                            let t = st
                                .tracks
                                .entry(room.clone())
                                .or_insert_with(|| LaneTrack::new(now_ms()));
                            if secret {
                                t.written_secret(now, now_ms());
                            } else {
                                t.written(now, now_ms(), echo);
                            }
                            emit = true;
                        }
                    }
                    // Not written: nothing will come of it; its folder goes on.
                    crate::rooms::ai::DeliveryState::Failed(_) => {
                        let known = match st.lane_msgs.get_mut(message_id) {
                            Some(m) => {
                                m.echo = None;
                                true
                            }
                            None => false,
                        };
                        if known {
                            released = st.order.release(&room, now);
                        }
                    }
                    _ => {}
                },
                AiEvent::MessageOutput { text, .. } => {
                    if let Some(t) = st.tracks.get_mut(&room) {
                        t.output(now);
                        emit |= t.block(hint(&kind), text, now);
                    }
                }
                AiEvent::MessageDelta { .. } | AiEvent::ScreenSnapshot { .. } => {
                    if let Some(t) = st.tracks.get_mut(&room) {
                        t.output(now);
                    }
                }
                AiEvent::RoomActivity { state, .. } => {
                    if let Some(t) = st.tracks.get_mut(&room) {
                        match state {
                            crate::rooms::ai::ActivityState::Output => t.output(now),
                            crate::rooms::ai::ActivityState::Quiet => t.quiet(now),
                        }
                    }
                }
                _ => {}
            }
        }
        if ended {
            self.lane_ended(live, &room);
        }
        for w in released {
            self.deliver(live, w);
        }
        if emit {
            self.emit_agent(live, &agent);
        }
    }

    /// A lane stopped: its estimate goes, what waited for its folder behind it goes on, what
    /// waited to reach it fails (`not_running`).
    fn lane_ended(&self, live: &Arc<Live>, lane: &str) {
        let (failed, next) = {
            let mut st = self.group.st();
            st.tracks.remove(lane);
            st.turn_origins.remove(lane);
            st.cards.retain(|_, (l, _)| l != lane);
            st.order.drop_lane(lane, mono())
        };
        for w in failed {
            self.fail_delivery(
                live,
                &w.group_message_id,
                &w.item.agent_id,
                GroupFail::NotRunning,
            );
        }
        for w in next {
            self.deliver(live, w);
        }
    }

    /// The emergency lock ([`Self::group_tick`]) or a lock of the group's history
    /// ([`Self::group_history_locked`]): the in-memory copies of delivered texts go (echo
    /// checks, draft origins), what waits for a folder fails with `reason`, and the fan-outs
    /// not committed yet are voided (their targets fail with `reason` at the commit; nothing is
    /// written). The folders' holders stay: their lanes still run, and a message to another
    /// lane in the same folder after the lock lifts still waits for them (SEC-TALK-09).
    /// Idempotent and cheap when there is nothing to drop.
    fn group_scrub(&self, live: &Arc<Live>, reason: GroupFail) {
        let waiting = {
            let mut st = self.group.st();
            for m in st.lane_msgs.values_mut() {
                m.echo = None;
            }
            for o in st.turn_origins.values_mut() {
                o.text = None;
            }
            for t in st.tracks.values_mut() {
                t.forget_echo();
            }
            for f in st.fanouts.values_mut() {
                if f.void.is_none() {
                    wipe(&mut f.text);
                    f.void = Some(reason);
                }
            }
            st.order.clear_waiting()
        };
        for w in waiting {
            self.fail_delivery(live, &w.group_message_id, &w.item.agent_id, reason);
        }
    }

    /// The group's history stopped recording (`seq::lock_room`): see [`Self::group_scrub`].
    pub(super) fn group_history_locked(&self, live: &Arc<Live>) {
        if self.group_wired() {
            self.group_scrub(live, GroupFail::HistoryUnavailable);
        }
    }

    /// Fan-outs past [`FANOUT_TTL`] (their commit never answered, or the commit was made and
    /// only its hand-off here was lost): they go, their text is overwritten, and nothing of
    /// them is delivered, even if the commit comes later. Each target fails on its own
    /// (`message.delivery{failed}`, the void reason or `history_unavailable`), never the whole
    /// message with `history.unavailable`: the message may well be in the group's history, and
    /// a resend after that error would show it twice.
    fn sweep_fanouts(&self, live: &Arc<Live>, now: Instant) {
        let old: Vec<(String, Fanout)> = {
            let mut st = self.group.st();
            let ids: Vec<String> = st
                .fanouts
                .iter()
                .filter(|(_, f)| now.saturating_duration_since(f.at) >= FANOUT_TTL)
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter()
                .filter_map(|k| st.fanouts.remove(&k).map(|f| (k, f)))
                .collect()
        };
        for (gmid, mut f) in old {
            tracing::warn!("a group message waited too long for its commit and was dropped");
            wipe(&mut f.text);
            let reason = f.void.unwrap_or(GroupFail::HistoryUnavailable);
            for t in std::mem::take(&mut f.targets) {
                self.fail_delivery(live, &gmid, &t.agent_id, reason);
            }
        }
    }

    /// Time passed: idle and no-reply estimates, same-folder waits past their time, manual
    /// limits that ran out, fan-outs that never got their commit, the emergency lock's scrub.
    pub(super) fn group_tick(&self, live: &Arc<Live>) {
        let now = mono();
        if self.rooms.emergency() {
            self.group_scrub(live, GroupFail::EmergencyLocked);
        }
        self.sweep_fanouts(live, now);
        let (changed, released) = {
            let mut st = self.group.st();
            let mut changed = Vec::new();
            let mut settled = Vec::new();
            for (lane, t) in st.tracks.iter_mut() {
                match t.tick(now, now_ms()) {
                    Tick::Nothing => {}
                    Tick::Settled => {
                        settled.push(lane.clone());
                        changed.push(lane.clone());
                    }
                    Tick::NoReply => changed.push(lane.clone()),
                }
            }
            let mut released = Vec::new();
            for l in settled {
                released.extend(st.order.release(&l, now));
            }
            released.extend(st.order.expired(now));
            (changed, released)
        };
        for w in released {
            let lane = w.lane.clone();
            self.deliver(live, w);
            self.emit_lane(live, &lane);
        }
        for lane in changed {
            self.emit_lane(live, &lane);
        }
        // Manual limits that ran out show again (only changes go out).
        let agents: Vec<String> = {
            let now = now_secs();
            self.group
                .st()
                .participants
                .iter()
                .filter(|p| {
                    p.manual_limited
                        .is_some_and(|m| m.until.is_some_and(|u| u <= now))
                })
                .map(|p| p.profile_id.clone())
                .collect()
        };
        for a in agents {
            self.emit_agent(live, &a);
        }
    }

    fn group_root_changed(self: &Arc<Self>, live: &Arc<Live>) -> usize {
        // First: a start between its last check and its spawn sees this and ends its lane
        // itself (B8); one after the loop below is ended there.
        self.group.root_epoch.fetch_add(1, Ordering::SeqCst);
        let lanes = Self::lane_ids(live);
        let n = self.rooms.end_for_root_change(&lanes);
        tracing::info!(
            lanes = n,
            "the AI group's root folder changed; its running lanes end"
        );
        let waiting = self.group.st().order.clear();
        for w in waiting {
            self.fail_delivery(
                live,
                &w.group_message_id,
                &w.item.agent_id,
                GroupFail::RootChanged,
            );
        }
        let (ai, live) = (self.clone(), live.clone());
        self.runtime.spawn(async move {
            ai.group_refresh().await;
            ai.drop_stale_lanes(&live).await;
        });
        n
    }

    /// After a root change (B15): lanes whose folder is neither the new root nor a project
    /// directly below it can never run again; they are deleted (record and history, as the
    /// PC deletes a room), so they do not use up the stored-lane limit. Their agents stay
    /// participants. Lanes in the same folders stay (`offline`, started again by hand).
    async fn drop_stale_lanes(self: &Arc<Self>, live: &Arc<Live>) {
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        let Some(v) = self.view(live) else {
            return;
        };
        let stale: Vec<LaneRec> = v
            .lanes
            .iter()
            .filter(|l| match &root {
                None => true,
                Some(r) => l.cwd != *r && project_of(&l.cwd, r).is_none(),
            })
            .cloned()
            .collect();
        if stale.is_empty() {
            return;
        }
        let _one = self.group.starts.lock().await;
        for l in &stale {
            self.stop_for_delete(&l.id);
            let request = ChangeRequest::RoomDelete {
                device_id: None,
                room_id: l.id.clone(),
            };
            match live.backend.change(request).await {
                Ok(_) => {
                    tracing::info!(lane = %l.id, "an AI group lane outside the new root was deleted")
                }
                Err(e) => {
                    tracing::warn!(lane = %l.id, error = ?e, "an AI group lane outside the new root was not deleted")
                }
            }
        }
        self.reconcile(live);
        self.group
            .st()
            .shown
            .retain(|k, _| !stale.iter().any(|l| k.ends_with(&format!("/{}", l.id))));
        for a in stale
            .iter()
            .map(|l| l.agent.clone())
            .collect::<std::collections::BTreeSet<_>>()
        {
            self.emit_agent(live, &a);
        }
    }

    /// Every stored lane's id.
    fn lane_ids(live: &Live) -> Vec<String> {
        live.rooms
            .lock()
            .map(|g| g.lanes().map(|e| e.record.room_id.clone()).collect())
            .unwrap_or_default()
    }

    /// How many lanes run now (starting, awaiting `room.ready` or active).
    fn group_running_lanes(&self, live: &Live) -> usize {
        Self::lane_ids(live)
            .iter()
            .filter(|l| self.rooms.get(l).is_some_and(|h| h.phase().is_running()))
            .count()
    }

    // ------------------------------------------------------------------ message.send

    /// `message.send` to the group (the caller checked `room.write` and the frame).
    pub(super) fn group_message_send(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        room: &str,
        mut m: MessageSend,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        // A secret's text is overwritten on every way out of here (B13); its one copy that
        // lives on is the fan-out's (also overwritten when dropped).
        let text = Wiped {
            s: std::mem::take(&mut m.text),
            secret: m.secret,
        };
        if !self.group_wired() {
            return error(RoomError::NotImplemented.code(), c);
        }
        if !self.group_allows(live, device, RoomPermission::Exec) {
            return error(RoomError::PermDenied.code(), c);
        }
        if self.rooms.emergency() {
            return error(AiError::EmergencyLocked.code(), c);
        }
        // PROTOCOL §12.2: text ≤ 16 KiB (what a lane takes).
        if text.s.len() > bridge_pty::input::MAX_TEXT_BYTES {
            return error(AiError::TooLarge.code(), c);
        }
        let secret = m.secret;
        let route_error = |e: &bridge_rooms::talk::RouteError| {
            let (kind, token, choices) = route_kind(e);
            // A secret message's text is never sent back, not even its faulty token.
            let token = if secret { None } else { token };
            ai_event(
                "message.route_error",
                room,
                c,
                json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room,
                    "clientRequestId": crid,
                    // `""` when no single token is at fault (`no_targets`, `too_many`, ...).
                    "token": token.unwrap_or_default(),
                    "kind": kind,
                    "choices": choices,
                }),
            )
        };
        // Tokens only at the very start; agent output is never parsed (T66).
        let mut parsed = match parse_routing(&text.s) {
            Ok(p) => p,
            Err(e) => return route_error(&e),
        };
        let body = Wiped {
            s: std::mem::take(&mut parsed.body),
            secret: m.secret,
        };
        let Some(v) = self.view(live) else {
            return error(RoomError::PermDenied.code(), c);
        };
        // Fail closed (B9): while a group event is not recorded, nothing more is taken.
        if self.seq_state_blocked(&v.group_id) {
            return error("history.unavailable", c);
        }
        let now = now_secs();
        let views: Vec<ParticipantView> = self
            .members(&v.group_id)
            .iter()
            .filter_map(|p| {
                let a = v.agents.get(&p.profile_id)?;
                Some(ParticipantView {
                    agent_id: p.profile_id.clone(),
                    handle: a.handle.clone()?,
                    enabled: p.enabled && a.approved,
                    manual_limited: manual_limited(p, now),
                    invited: true,
                })
            })
            .collect();
        let projects = self.group.st().projects.clone();
        let routing = match resolve_routing(&parsed.tokens, &views, &projects) {
            Ok(r) => r,
            Err(e) => return route_error(&e),
        };
        if body.s.trim().is_empty() {
            return route_error(&bridge_rooms::talk::RouteError::EmptyBody);
        }
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        // Each target's running lane in the routed folder (root or the project). A message
        // never starts one: no lane is that agent's `not_running` (SEC-TALK-03).
        let targets: Vec<Target> = routing
            .targets
            .iter()
            .map(|t| {
                let lane = v.lanes.iter().find(|l| {
                    l.agent == t.agent_id
                        && root.as_deref().is_some_and(|r| {
                            project_of(&l.cwd, r) == routing.project && {
                                // The root itself, or the named project directly below it.
                                routing.project.is_some() || l.cwd == r
                            }
                        })
                        && self
                            .rooms
                            .get(&l.id)
                            .is_some_and(|h| h.phase() == Phase::Active)
                });
                match lane {
                    Some(l) => Target {
                        agent_id: t.agent_id.clone(),
                        lane: Some((l.id.clone(), l.cwd.clone())),
                        fail: GroupFail::NotRunning,
                    },
                    None => Target {
                        agent_id: t.agent_id.clone(),
                        lane: None,
                        fail: GroupFail::NotRunning,
                    },
                }
            })
            .collect();
        let Some(gmid) = new_id("msg-") else {
            return error(RoomError::Internal.code(), c);
        };
        let tokens: Vec<String> = parsed.tokens.iter().map(|t| t.display()).collect();
        let agent_ids: Vec<&str> = targets.iter().map(|t| t.agent_id.as_str()).collect();
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": v.group_id,
            "messageId": gmid,
            "deviceId": device,
            "clientRequestId": crid,
            "routing": {"targets": agent_ids, "tokens": tokens},
        });
        // The project is in `tokens` (`#name`); §12.3 has no other field for it.
        if m.secret {
            p["redacted"] = json!(true);
        } else {
            p["text"] = json!(text.s);
        }
        {
            let mut st = self.group.st();
            if st.fanouts.len() >= FANOUTS_MAX {
                return error(RoomError::RateLimited.code(), c);
            }
            st.fanouts.insert(
                gmid.clone(),
                Fanout {
                    device: device.to_owned(),
                    text: body.s.clone(),
                    secret: m.secret,
                    targets,
                    at: mono(),
                    void: None,
                },
            );
        }
        let persist = self.stored().contains(&v.group_id);
        let item = seq::group_item(
            device,
            &v.group_id,
            "message.user",
            p,
            persist,
            Some(gmid.clone()),
        );
        // In order with the sender's other messages: never a task of its own.
        if self.seq_tx.try_send(SeqIn::Items(vec![item])).is_err() {
            self.group.st().fanouts.remove(&gmid);
            return error(AiError::Busy.code(), c);
        }
        self.book().insert(device, crid, &v.group_id, &gmid);
        seq::accepted_event(&v.group_id, &gmid, "accepted", None, false, crid)
    }

    /// The group's `message.user` is committed: each target in order, now or after its folder.
    pub(super) fn group_user_committed(&self, live: &Arc<Live>, gmid: &str) {
        let Some(mut f) = self.group.st().fanouts.remove(gmid) else {
            return;
        };
        let targets = std::mem::take(&mut f.targets);
        // Voided by the emergency lock or a history lock before the commit: nothing goes.
        if let Some(reason) = f.void {
            for t in targets {
                self.fail_delivery(live, gmid, &t.agent_id, reason);
            }
            return;
        }
        let now = mono();
        let mut waiting_lanes = Vec::new();
        for t in targets {
            let Some((lane, cwd)) = t.lane else {
                self.fail_delivery(live, gmid, &t.agent_id, t.fail);
                continue;
            };
            let d = Delivery {
                device: f.device.clone(),
                agent_id: t.agent_id.clone(),
                text: f.text.clone(),
                secret: f.secret,
            };
            let w = Waiting {
                lane: lane.clone(),
                group_message_id: gmid.to_owned(),
                item: d,
            };
            // At most `MAX_WAITING_PER_FOLDER` wait per folder (`offer` refuses more): one more
            // is this agent's `busy` (each waiting one holds the text, possibly for minutes).
            let offered = self.group.st().order.offer(&cwd, w, now);
            match offered {
                Offer::Go(w) => self.deliver(live, w),
                Offer::Waits => waiting_lanes.push(t.agent_id),
                Offer::Full(w) => self.fail_delivery(live, gmid, &w.item.agent_id, GroupFail::Busy),
            }
        }
        for a in waiting_lanes {
            self.emit_agent(live, &a);
        }
    }

    /// Not committed: no agent gets it; the sender hears `history.unavailable`.
    pub(super) fn group_user_failed(&self, live: &Arc<Live>, gmid: &str) {
        if let Some(f) = self.group.st().fanouts.remove(gmid) {
            live.outbox
                .try_send_ai(&f.device, &error("history.unavailable", None));
        }
    }

    /// Write one delivery into its lane's queue (lease taken there, auto-acquired as for
    /// `message.send`). A refusal is this agent's failure only, and its folder goes on.
    fn deliver(&self, live: &Arc<Live>, w: Waiting<Delivery>) {
        let Waiting {
            lane,
            group_message_id: gmid,
            item,
        } = w;
        let fail = |reason: GroupFail| {
            self.fail_delivery(live, &gmid, &item.agent_id, reason);
            let next = self.group.st().order.release(&lane, mono());
            for n in next {
                self.deliver(live, n);
            }
        };
        // Read again now (a folder wait can be minutes): the sender may have been revoked or
        // lost the right to message the group, the agent may be out (B6); the group's history
        // may have stopped recording (B9). Nothing is written to the lane then.
        if let Some(why) = self.delivery_refused(live, &item.device, &item.agent_id) {
            return fail(why);
        }
        let Some(h) = self.rooms.get(&lane).filter(|h| h.phase() == Phase::Active) else {
            return fail(GroupFail::NotRunning);
        };
        let Some(mid) = new_id("msg-") else {
            return fail(GroupFail::NotRunning);
        };
        // Read before the group's mutex (a handle and that mutex are never held together).
        let generation = h.generation();
        {
            let mut st = self.group.st();
            let echo = (!item.secret).then(|| item.text.clone());
            st.lane_msgs.insert(
                mid.clone(),
                LaneMsg {
                    group_message_id: gmid.clone(),
                    echo: echo.as_deref().map(echo_tail),
                    secret: item.secret,
                },
            );
            st.lane_msg_order.push_back(mid.clone());
            while st.lane_msg_order.len() > LANE_MSGS_MAX {
                if let Some(old) = st.lane_msg_order.pop_front() {
                    st.lane_msgs.remove(&old);
                }
            }
            st.turns.insert(lane.clone(), gmid.clone());
            st.turn_origins.insert(
                lane.clone(),
                TurnOrigin {
                    group_message_id: gmid.clone(),
                    text: echo,
                    generation,
                },
            );
        }
        if let Err(e) = h.send_group_message(&item.device, &mid, &item.text, item.secret) {
            self.group.st().lane_msgs.remove(&mid);
            fail(reason_of(&e));
        }
    }

    /// Why a delivery from `device` to `agent` may not be written now (`None`: it may):
    /// the device is revoked (`revoked`); it lacks `room.write` or the group's `exec`, or the
    /// agent is no longer an enabled participant (`perm`); the group's history is locked
    /// (`history_unavailable`); the emergency lock (`emergency_locked`).
    fn delivery_refused(&self, live: &Live, device: &str, agent: &str) -> Option<GroupFail> {
        if !live.backend.device_active(device) {
            return Some(GroupFail::Revoked);
        }
        if self.rooms.emergency() {
            return Some(GroupFail::EmergencyLocked);
        }
        let Some(group) = live
            .rooms
            .lock()
            .and_then(|g| g.ai_group().map(|e| e.record.room_id.clone()))
        else {
            return Some(GroupFail::Perm);
        };
        if !live.backend.device_has(device, perm::ROOM_WRITE)
            || !self.group_allows(live, device, RoomPermission::Exec)
        {
            return Some(GroupFail::Perm);
        }
        let member_ok = self
            .group
            .st()
            .participants
            .iter()
            .any(|p| p.group_id == group && p.profile_id == agent && p.enabled);
        if !member_ok {
            return Some(GroupFail::Perm);
        }
        if self.seq_state_blocked(&group) {
            return Some(GroupFail::HistoryUnavailable);
        }
        None
    }

    /// `message.delivery{failed}` of one agent, stored under the group.
    fn fail_delivery(&self, live: &Arc<Live>, gmid: &str, agent: &str, reason: GroupFail) {
        let reason = reason.as_str();
        let Some(gid) = live
            .rooms
            .lock()
            .and_then(|g| g.ai_group().map(|e| e.record.room_id.clone()))
        else {
            return;
        };
        let p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": gid,
            "groupMessageId": gmid,
            "agentId": agent,
            "state": "failed",
            "reason": reason,
        });
        let persist = self.stored().contains(&gid);
        let item = seq::group_item(&gid, &gid, "message.delivery", p, persist, None);
        // Called from the sequencer itself: never wait for its queue here.
        match self.seq_tx.try_send(SeqIn::Items(vec![item])) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(x)) => {
                let tx = self.seq_tx.clone();
                self.runtime.spawn(async move {
                    let _ = tx.send(x).await;
                });
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    // ------------------------------------------------------------------ commands

    fn group_command(
        self: &Arc<Self>,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        frame: GroupFrame,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Result<AiStream, Box<ServerEvent>> {
        let c = Some(crid);
        let refuse = |code: &str| Err(Box::new(error(code, c)));
        let device = rec.device_id.clone();
        if !live.limiter().may_send_frame(&device, Instant::now()) {
            return refuse(RoomError::RateLimited.code());
        }
        if wire::check_unique_keys(raw).is_err() {
            return refuse(RoomError::Invalid.code());
        }
        let payload_room = frame.payload.get("roomId").and_then(Value::as_str);
        if let (Some(e), Some(p)) = (envelope_room, payload_room)
            && e != p
        {
            return refuse(RoomError::Invalid.code());
        }
        // Device permission first (PROTOCOL §12.2).
        let device_perm = match frame.kind.as_str() {
            "group.create" => perm::ROOM_CREATE,
            "ai.projects.list" | "agent.icon" | "task.get" | "schedule.list" => perm::ROOM_READ,
            _ => perm::ROOM_WRITE,
        };
        if !rec.has(device_perm) {
            return refuse(RoomError::PermDenied.code());
        }
        if frame.kind != "group.create" {
            // Every other command names the group; it must be this Bridge's group.
            match payload_room {
                Some(r) if self.is_group_room(live, r) => {}
                _ => return refuse(RoomError::PermDenied.code()),
            }
            let acl = match frame.kind.as_str() {
                "ai.projects.list" | "agent.icon" | "task.get" | "schedule.list" => {
                    RoomPermission::View
                }
                "participant.start" | "participant.stop" => RoomPermission::Connect,
                _ => RoomPermission::Exec,
            };
            if !self.group_allows(live, &device, acl) {
                return refuse(RoomError::PermDenied.code());
            }
        }
        let (tx, rx) = mpsc::channel(1);
        let (ai, live, crid) = (self.clone(), live.clone(), crid.to_owned());
        self.runtime.spawn(async move {
            let ev = ai.group_run(&live, &device, frame, &crid).await;
            let _ = tx.send(ev).await;
        });
        Ok(AiStream { events: rx })
    }

    async fn group_run(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        frame: GroupFrame,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let invalid = || error(RoomError::Invalid.code(), c);
        let p = frame.payload;
        match frame.kind.as_str() {
            "group.create" => match serde_json::from_value::<GroupCreate>(p) {
                Ok(x) => self.group_create(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "group.invite" => match serde_json::from_value::<GroupInvite>(p) {
                Ok(x) => self.group_invite(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "group.remove" => match serde_json::from_value::<AgentRef>(p) {
                Ok(x) => self.group_remove(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "participant.start" => match serde_json::from_value::<ParticipantLane>(p) {
                Ok(x) => self.participant_start(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "participant.stop" => match serde_json::from_value::<ParticipantLane>(p) {
                Ok(x) => self.participant_stop(live, device, x, crid),
                Err(_) => invalid(),
            },
            "participant.next" => match serde_json::from_value::<ParticipantLane>(p) {
                Ok(x) => self.participant_next(live, device, x, crid),
                Err(_) => invalid(),
            },
            "participant.limited" => match serde_json::from_value::<ParticipantLimited>(p) {
                Ok(x) => self.participant_limited(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "ai.projects.list" => match serde_json::from_value::<ProjectsList>(p) {
                Ok(x) => self.projects_list(x, crid).await,
                Err(_) => invalid(),
            },
            "agent.icon" => match serde_json::from_value::<AgentIcon>(p) {
                Ok(x) => self.agent_icon(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            // PROTOCOL §13.1 (`room.not_implemented` without an orchestrator).
            k if orch_wire::is_task_command(k) => self.task_command(live, device, k, p, crid).await,
            // PROTOCOL §13.7: the answer to an agent's confirm card (`room.not_implemented`
            // before the orchestration wiring).
            k if orch_wire::is_confirm_command(k) => {
                self.confirm_command(live, device, p, crid).await
            }
            // PROTOCOL §13.6 (`room.not_implemented` without a scheduler).
            k if orch_wire::is_schedule_command(k) => {
                self.schedule_command(live, device, k, p, crid).await
            }
            _ => error(RoomError::NotImplemented.code(), c),
        }
    }

    /// The answer of a command that changed something: the group as `device` sees it.
    fn group_reply(&self, live: &Live, device: &str, crid: &str) -> ServerEvent {
        match self.group_state(live, device) {
            Some(p) => {
                let room = p["roomId"].as_str().unwrap_or_default().to_owned();
                ai_event("room.state", &room, Some(crid), p)
            }
            None => error(RoomError::PermDenied.code(), Some(crid)),
        }
    }

    async fn group_create(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: GroupCreate,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if x.name.len() > bridge_rooms::room::MAX_NAME_BYTES
            || !bridge_protocol::text::is_valid_name(&x.name)
        {
            return error(RoomError::Invalid.code(), c);
        }
        if live.rooms.lock().is_some_and(|g| g.ai_group().is_some()) {
            return error("group.exists", c);
        }
        let Some(room_id) = new_id("group-") else {
            return error(RoomError::Internal.code(), c);
        };
        let request = ChangeRequest::AiGroupCreate {
            device_id: device.to_owned(),
            room_id: room_id.clone(),
            name: x.name,
        };
        match live.backend.change(request).await {
            Ok(ChangeDone {
                outcome: ChangeOutcome::RoomCreated(id),
                ..
            }) if id == room_id => {
                self.stored().insert(id);
                self.group_reply(live, device, crid)
            }
            Ok(_) => error(RoomError::Internal.code(), c),
            Err(ChangeError::AlreadyExists) => error("group.exists", c),
            Err(e) => error(change_code(&e), c),
        }
    }

    /// `manage` on the group: its creator (there is no grant for it yet).
    fn manages(&self, live: &Live, device: &str) -> bool {
        live.rooms.lock().is_some_and(|g| {
            g.ai_group().is_some_and(|e| {
                e.creator() == device && e.acl.allows(device, RoomPermission::Exec)
            })
        })
    }

    async fn group_invite(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: GroupInvite,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !self.manages(live, device) {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // The profile as the registry has it now: approved, not disabled, with a handle.
        let meta = live.rooms.lock().and_then(|g| {
            g.exec
                .registry()
                .get(&x.profile_id)
                .map(|v| AgentMeta::of(&v))
        });
        let Some(meta) = meta else {
            return error("agent.unknown", c);
        };
        if meta.disabled || !meta.approved {
            return error("profile.reapproval_required", c);
        }
        if meta.handle.is_none() {
            return error("agent.handle_invalid", c);
        }
        self.group_refresh().await;
        let members = self.members(&x.room_id);
        if members.iter().any(|p| p.profile_id == x.profile_id) {
            return self.group_reply(live, device, crid);
        }
        if members.len() >= MAX_PARTICIPANTS {
            return error("group.limit", c);
        }
        let record = ParticipantRecord {
            group_id: x.room_id.clone(),
            profile_id: x.profile_id.clone(),
            invited_by: device.to_owned(),
            invited_at: now_secs(),
            enabled: true,
            manual_limited: None,
        };
        let detail = format!("group={} profile={} op=invite", x.room_id, x.profile_id);
        match store.put_participant(record, note(device, detail)).await {
            Ok(()) => {}
            Err(StoreFail::Limit) => return error("group.limit", c),
            Err(_) => return error("store.unavailable", c),
        }
        self.group_refresh().await;
        self.emit_agent(live, &x.profile_id);
        self.group_reply(live, device, crid)
    }

    async fn group_remove(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: AgentRef,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !self.manages(live, device) {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // Its lanes end first (PROTOCOL §12.2).
        if let Some(v) = self.view(live) {
            for l in v.lanes.iter().filter(|l| l.agent == x.agent_id) {
                if let Some(h) = self.rooms.get(&l.id) {
                    let _ = h.stop();
                }
            }
        }
        let row = ParticipantRecord::row_id_of(&x.room_id, &x.agent_id);
        let detail = format!("group={} profile={} op=remove", x.room_id, x.agent_id);
        match store.remove_participant(row, note(device, detail)).await {
            Ok(()) => {}
            Err(StoreFail::NotFound) => return error("agent.not_invited", c),
            Err(_) => return error("store.unavailable", c),
        }
        // Removed: every MCP token of it ends now, reads included.
        self.revoke_agent_tokens(&x.agent_id);
        self.group_refresh().await;
        self.group
            .st()
            .shown
            .retain(|k, _| !k.starts_with(&format!("{}/", x.agent_id)));
        self.group_reply(live, device, crid)
    }

    /// The participant record of `agent` in the group, if invited.
    fn member(&self, group: &str, agent: &str) -> Option<ParticipantRecord> {
        self.members(group)
            .into_iter()
            .find(|p| p.profile_id == agent)
    }

    async fn participant_start(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: ParticipantLane,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !project_ok(x.project.as_deref()) {
            return error(RoomError::Invalid.code(), c);
        }
        if self.rooms.emergency() {
            return error(AiError::EmergencyLocked.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // One start at a time, to its end (B7).
        let _one = self.group.starts.lock().await;
        // A root change from here on ends this start (B8).
        let epoch = self.group.root_epoch.load(Ordering::SeqCst);
        self.group_refresh().await;
        match self.member(&x.room_id, &x.agent_id) {
            None => return error("agent.not_invited", c),
            // Turned off on the PC (B14).
            Some(p) if !p.enabled => return error("participant.disabled", c),
            Some(_) => {}
        }
        let meta = live.rooms.lock().and_then(|g| {
            g.exec
                .registry()
                .get(&x.agent_id)
                .map(|v| AgentMeta::of(&v))
        });
        let Some(meta) = meta else {
            return error("agent.unknown", c);
        };
        if !meta.approved {
            return error("profile.reapproval_required", c);
        }
        if !meta.root_policy {
            return error("ai.cwd_policy", c);
        }
        let Some(settings) = self.group.st().settings.clone() else {
            return error("ai.root_not_set", c);
        };
        // The folder from the PC's saved root, checked now (never from the phone).
        let project = x.project.clone();
        let resolved = {
            let (store, s) = (store.clone(), settings.clone());
            tokio::task::spawn_blocking(move || store.resolve_lane_cwd(&s, project.as_deref()))
                .await
        };
        // The identity of what was checked goes with the folder: the launcher compares it when
        // it opens the folder right before the spawn (a folder swapped in meanwhile refuses).
        let (cwd, cwd_identity) = match resolved {
            Ok(Ok(r)) => (r.path, r.identity),
            // The root moved, or is a forbidden place now (`root_forbidden`: the PC owner
            // must set it again): both are `ai.root_changed` for the phone. A forbidden
            // project is `ai.project_unknown` (below), like any project that does not pass.
            Ok(Err(code)) if code == "root_changed" => return error("ai.root_changed", c),
            Ok(Err(code)) if code == "root_forbidden" && x.project.is_none() => {
                return error("ai.root_changed", c);
            }
            Ok(Err(_)) if x.project.is_some() => return error("ai.project_unknown", c),
            Ok(Err(_)) | Err(_) => return error("ai.root_changed", c),
        };
        let Some(v) = self.view(live) else {
            return error(RoomError::PermDenied.code(), c);
        };
        let running = v
            .lanes
            .iter()
            .filter(|l| {
                self.rooms
                    .get(&l.id)
                    .is_some_and(|h| h.phase().is_running())
            })
            .count();
        let existing = v
            .lanes
            .iter()
            .find(|l| l.agent == x.agent_id && l.cwd == cwd)
            .cloned();
        if let Some(l) = &existing
            && self
                .rooms
                .get(&l.id)
                .is_some_and(|h| h.phase().is_running())
        {
            self.emit_agent(live, &x.agent_id);
            return self.group_reply(live, device, crid);
        }
        if running >= MAX_RUNNING_LANES {
            return error("room.limit", c);
        }
        let lane = match existing {
            Some(l) => l.id,
            None => match self
                .create_lane(live, device, &v.group_id, &x.agent_id, &cwd)
                .await
            {
                Ok(id) => id,
                Err(code) => return error(code, c),
            },
        };
        // The argv the digest bound (G5 `launch_argv`), read now.
        let args = live.rooms.lock().and_then(|g| {
            g.exec
                .registry()
                .startable(&x.agent_id)
                .ok()
                .and_then(|v| crate::rooms::exec::launch_argv(&v))
        });
        let Some(args) = args else {
            return error("profile.reapproval_required", c);
        };
        let Some(h) = self.rooms.get(&lane) else {
            return error(RoomError::Internal.code(), c);
        };
        // The root as saved now must be the one the folder was resolved under (B8).
        let now_root = store.settings().await;
        let same_root = matches!(
            &now_root,
            Ok(Some(s)) if s.revision == settings.revision
                && s.root_canonical == settings.root_canonical
        );
        if !same_root || self.group.root_epoch.load(Ordering::SeqCst) != epoch {
            return error("ai.root_changed", c);
        }
        // A project lane may get a run token (only when MCP is in effect, listening and the
        // profile has `mcp:on`: `mcp_cred.rs`); a root lane has no project and never gets one.
        // Rw is asked for; the issuer gives rw only when the profile and the gates allow it.
        let launch = LaneLaunch {
            cwd,
            args,
            cwd_identity,
        };
        let started = match x.project.as_deref() {
            Some(project) => self.rooms.start_lane_mcp(
                &lane,
                device,
                launch,
                crate::rooms::ai::mcp_cred::LaneMcpScope {
                    agent_id: x.agent_id.clone(),
                    project_id: project.to_owned(),
                },
            ),
            None => self.rooms.start_lane(&lane, device, launch),
        };
        // A root change that came while it was being started: its sweep may have missed this
        // lane, so it ends here (`session.ended{root_changed}`), never left running.
        if started.is_ok() && self.group.root_epoch.load(Ordering::SeqCst) != epoch {
            self.rooms.end_for_root_change(std::slice::from_ref(&lane));
            return error("ai.root_changed", c);
        }
        match started {
            Ok(done) => {
                self.watch_start(
                    live,
                    &lane,
                    &x.agent_id,
                    device,
                    h.generation(),
                    false,
                    done,
                    crid,
                );
                self.emit_agent(live, &x.agent_id);
                self.group_reply(live, device, crid)
            }
            Err(StartRefused::Room(e)) => Self::ai_error(live, &e, crid),
            Err(StartRefused::Failed(f)) => {
                self.mismatch(live, &x.agent_id, &lane, &f);
                error(f.code.code(), c)
            }
        }
    }

    /// A new lane record (stored before its first start) and its room, `interrupted`.
    async fn create_lane(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        group_id: &str,
        agent: &str,
        cwd: &str,
    ) -> Result<String, &'static str> {
        let lane = new_id("lane-").ok_or(RoomError::Internal.code())?;
        // Kept from `reconcile` until it is in the table (it brings it back itself).
        self.restoring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(lane.clone());
        let request = ChangeRequest::AiLaneCreate {
            device_id: device.to_owned(),
            room_id: lane.clone(),
            group_id: group_id.to_owned(),
            profile_id: agent.to_owned(),
            cwd: cwd.to_owned(),
        };
        let done = live.backend.change(request).await;
        match done {
            Ok(ChangeDone {
                outcome: ChangeOutcome::RoomCreated(id),
                ..
            }) if id == lane => {}
            other => {
                self.restoring
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&lane);
                return Err(match other {
                    Err(ChangeError::TooMany) => "room.limit",
                    Err(e) => change_code(&e),
                    Ok(_) => RoomError::Internal.code(),
                });
            }
        }
        let record = AiRoomRecord {
            room_id: lane.clone(),
            name: "lane".to_owned(),
            profile_id: agent.to_owned(),
            cwd_index: 0,
            created_by: device.to_owned(),
        };
        // As a stored room after a restart: `interrupted`, its history read, pumped.
        self.restore(live, record).await;
        if self.rooms.get(&lane).is_none() {
            return Err(RoomError::Internal.code());
        }
        Ok(lane)
    }

    /// The lanes of `agent` (in `project` if named; every one otherwise).
    fn lanes_of(&self, v: &View, agent: &str, project: Option<&str>) -> Vec<LaneRec> {
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        v.lanes
            .iter()
            .filter(|l| l.agent == agent)
            .filter(|l| match (project, &root) {
                (None, _) => true,
                (Some(p), Some(r)) => project_of(&l.cwd, r).as_deref() == Some(p),
                (Some(_), None) => false,
            })
            .cloned()
            .collect()
    }

    fn participant_stop(
        &self,
        live: &Arc<Live>,
        device: &str,
        x: ParticipantLane,
        crid: &str,
    ) -> ServerEvent {
        let Some(v) = self.view(live) else {
            return error(RoomError::PermDenied.code(), Some(crid));
        };
        if self.member(&v.group_id, &x.agent_id).is_none() {
            return error("agent.not_invited", Some(crid));
        }
        for l in self.lanes_of(&v, &x.agent_id, x.project.as_deref()) {
            if let Some(h) = self.rooms.get(&l.id)
                && h.phase().is_running()
            {
                let _ = h.stop();
            }
        }
        self.emit_agent(live, &x.agent_id);
        self.group_reply(live, device, crid)
    }

    /// `message.key {roomId:<group>, agentId, project?, key}`: one key to that agent's running
    /// lane (the lease as for any input; the group's `exec`, checked by the caller).
    pub(super) fn group_key(
        &self,
        live: &Arc<Live>,
        device: &str,
        k: &MessageKey,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(agent) = k.agent_id.as_deref() else {
            return error(RoomError::Invalid.code(), c);
        };
        if !project_ok(k.project.as_deref()) {
            return error(RoomError::Invalid.code(), c);
        }
        let Some(v) = self.view(live) else {
            return error(RoomError::PermDenied.code(), c);
        };
        if self.member(&v.group_id, agent).is_none() {
            return error("agent.not_invited", c);
        }
        // Fail closed while a group event is not recorded (B9).
        if self.seq_state_blocked(&v.group_id) {
            return error("history.unavailable", c);
        }
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        let lane = v.lanes.iter().find(|l| {
            l.agent == agent
                && root.as_deref().is_some_and(|r| {
                    project_of(&l.cwd, r) == k.project && (k.project.is_some() || l.cwd == r)
                })
                && self
                    .rooms
                    .get(&l.id)
                    .is_some_and(|h| h.phase() == Phase::Active)
        });
        let Some(h) = lane.and_then(|l| self.rooms.get(&l.id)) else {
            return error(AiError::IllegalState.code(), c);
        };
        match h.send_key(device, &k.key) {
            Ok(()) => self.group_reply(live, device, crid),
            Err(e) => Self::ai_error(live, &e, crid),
        }
    }

    /// `participant.next`: the folder where `agent` waits lets the next one go now.
    fn participant_next(
        &self,
        live: &Arc<Live>,
        device: &str,
        x: ParticipantLane,
        crid: &str,
    ) -> ServerEvent {
        let Some(v) = self.view(live) else {
            return error(RoomError::PermDenied.code(), Some(crid));
        };
        let lanes = self.lanes_of(&v, &x.agent_id, x.project.as_deref());
        let mut released = Vec::new();
        {
            let mut st = self.group.st();
            for l in &lanes {
                released.extend(st.order.next_for(&l.id, mono()));
            }
        }
        for w in released {
            let lane = w.lane.clone();
            self.deliver(live, w);
            self.emit_lane(live, &lane);
        }
        self.emit_agent(live, &x.agent_id);
        self.group_reply(live, device, crid)
    }

    async fn participant_limited(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: ParticipantLimited,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let until = match x.until.as_deref().map(parse_until) {
            None => None,
            Some(Some(u)) => Some(u),
            Some(None) => return error(RoomError::Invalid.code(), c),
        };
        if x.on && !until_ok(until, now_secs()) {
            return error(RoomError::Invalid.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        self.group_refresh().await;
        let Some(mut record) = self.member(&x.room_id, &x.agent_id) else {
            return error("agent.not_invited", c);
        };
        record.manual_limited =
            x.on.then_some(bridge_storage::ai_group::ManualLimit { until });
        let detail = format!(
            "group={} profile={} op=limited on={}",
            x.room_id,
            x.agent_id,
            u8::from(x.on)
        );
        if store
            .put_participant(record, note(device, detail))
            .await
            .is_err()
        {
            return error("store.unavailable", c);
        }
        self.group_refresh().await;
        self.emit_agent(live, &x.agent_id);
        self.group_reply(live, device, crid)
    }

    async fn projects_list(self: &Arc<Self>, x: ProjectsList, crid: &str) -> ServerEvent {
        let c = Some(crid);
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        let settings = match store.settings().await {
            Ok(Some(s)) => s,
            Ok(None) => return error("ai.root_not_set", c),
            Err(_) => return error("store.unavailable", c),
        };
        let listed = {
            let (store, s) = (store.clone(), settings.clone());
            tokio::task::spawn_blocking(move || store.list_projects(&s)).await
        };
        let projects = match listed {
            Ok(Ok(p)) => p,
            Ok(Err(_)) | Err(_) => return error("ai.root_changed", c),
        };
        {
            let mut st = self.group.st();
            st.settings = Some(settings);
            st.projects = projects.names.clone();
        }
        ai_event(
            "ai.projects.list.result",
            &x.room_id,
            c,
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": x.room_id,
                "projects": projects.names,
                "truncated": projects.truncated,
            }),
        )
    }

    async fn agent_icon(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: AgentIcon,
        crid: &str,
    ) -> ServerEvent {
        use base64::Engine as _;
        let c = Some(crid);
        if !self
            .group
            .icons
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow(device, mono())
        {
            return error(RoomError::RateLimited.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // Only the agent's current custom icon, of a participant of this group.
        let current = self.member(&x.room_id, &x.agent_id).and_then(|_| {
            live.rooms.lock().and_then(|g| {
                g.exec
                    .registry()
                    .get(&x.agent_id)
                    .and_then(|v| AgentMeta::of(&v).custom_icon().map(str::to_owned))
            })
        });
        if current.as_deref() != Some(x.icon_id.as_str()) {
            return error("agent.icon_unknown", c);
        }
        let bytes = match store.icon(x.icon_id.clone()).await {
            Ok(Some(b)) if b.len() <= MAX_ICON_BYTES => b,
            Ok(_) => return error("agent.icon_unknown", c),
            Err(_) => return error("store.unavailable", c),
        };
        ai_event(
            "agent.icon.result",
            &x.room_id,
            c,
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": x.room_id,
                "agentId": x.agent_id,
                "iconId": x.icon_id,
                "mime": "image/png",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
    }
}

#[cfg(test)]
mod echo_tests {
    use super::*;

    /// The kept echo is what the signal check looks at: a short text whole, a long one its
    /// last `MAX_WINDOW_BYTES`, cut on a character boundary.
    #[test]
    fn the_kept_echo_is_the_checked_tail() {
        assert_eq!(echo_tail("hello"), "hello");
        let long = format!("{}{}", "a".repeat(10_000), "end");
        let t = echo_tail(&long);
        assert_eq!(t.len(), ECHO_KEEP_BYTES);
        assert!(t.ends_with("end"));
        // Multi-byte characters: never a broken one.
        let wide = "한".repeat(5_000);
        let t = echo_tail(&wide);
        assert!(t.len() <= ECHO_KEEP_BYTES && t.len() + 3 > ECHO_KEEP_BYTES);
        assert!(t.chars().all(|c| c == '한'));
    }
}
