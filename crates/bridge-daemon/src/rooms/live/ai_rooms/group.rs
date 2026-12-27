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
use bridge_rooms::talk::{ParticipantView, RouteToken, parse_routing, resolve_routing};
use bridge_rooms::wire;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_storage::ai_group::{AiSettings, MAX_ICON_BYTES, MAX_PARTICIPANTS, ParticipantRecord};
use bridge_storage::rooms::ChatFolderRecord;
use bridge_storage::{AuditEvent, AuditNote};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use super::seq::{self, AiStream, SeqIn};
use super::{AiLive, ai_event, rfc3339_ms};
use crate::rooms::ai::{
    AiError, AiEvent, AiRoomRecord, LaneLaunch, Phase, ReplyMark, StartRefused, is_notice_id,
};
use crate::rooms::live::{Live, change_code, error, new_id};
use crate::rooms::talk::exchange::Exchange;
use crate::rooms::talk::order::{FolderOrder, Offer, Waiting};
use crate::rooms::talk::relay::{self, Transcript};
use crate::rooms::talk::state::{LaneTrack, Tick, hint};
use crate::rooms::talk::{
    AgentIcon, AgentMeta, AgentRef, FOLDER_MISSING, GroupCreate, GroupFail, GroupInvite, IconLimit,
    MAX_EXCERPT_BYTES, MAX_RUNNING_LANES, ParticipantLane, ParticipantLimited, ParticipantNext,
    ProjectsList,
    StoreFail, TalkStore, excerpt, manual_limited, parse_until, project_of, project_ok, route_kind,
    until_ok,
};
use crate::rooms::{ChangeDone, ChangeError, ChangeOutcome, ChangeRequest};

pub(super) use crate::rooms::talk::{GROUP_CAPABILITY, SEND_NOW_CAPABILITY};

mod activity;
mod orch_wire;
mod images;
pub(super) mod attach;
mod talk_ex;
pub(crate) use orch_wire::OrchStartup;
#[cfg(test)]
pub(crate) use orch_wire::SiteStore;
pub(crate) use activity::ACTIVITY_CAPABILITY;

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
/// How long `participant.start` waits for the SEC-PROF-11 check it set off (a measurement of
/// a large CLI may take longer): past it the start goes on with the profile as it is, and the
/// check, on its own task, still finishes (the next start sees its approval).
const VENDOR_START_WAIT: Duration = Duration::from_secs(10);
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

/// How a delivery's text is made when it is written ([`AiLive::relay_text`], design §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The owner's text as it is: a secret message, a CLI command (`/…`, `!…`).
    Raw,
    /// The only target: with what it has not seen of the room, if anything.
    Single,
    /// Step `step` (1-based) of a relay of `of` targets known when it was queued: with the
    /// earlier ones' replies too. A chain is the folder's queue of these steps
    /// ([`FolderOrder`]), not a fixed list: a later step may be put in (an agent asking another
    /// one, planned; `depth` then counts how far from the owner's message it is, 0 = the
    /// owner's targets, and `Delivery::by` names the agent that asked), and its replies join
    /// the chain since the chain is read by group message id ([`relay::Transcript::snapshot`]).
    Relay { step: usize, of: usize, depth: u8 },
}

/// A delivery to one lane, kept until it is written to the lane's queue. Its text is the
/// owner's (routing tokens removed); what the lane gets is made from it at the write
/// ([`Mode`]). A secret's text is overwritten when dropped (best effort, as `message.send`'s).
pub(crate) struct Delivery {
    device: String,
    /// The chat room the message was sent to.
    group_id: String,
    agent_id: String,
    text: String,
    secret: bool,
    mode: Mode,
    /// Who caused this step: `None` = the owner's message; an agent id for a step an agent
    /// caused (design §6.2: the asker of a question, the answerer of an answer back).
    by: Option<String>,
    /// The owner message's attachments, one line each for the lane's «N 첨부» block (design
    /// `attachments.md` §2.1); empty for most messages and for steps an agent caused.
    attachments: Arc<Vec<String>>,
    /// A step an agent caused (`say_to`, design §6.2): what it carries besides the owner's
    /// text (`text` is the owner's then).
    ask: Option<AskStep>,
}

/// See [`Delivery::ask`].
#[derive(Debug, Clone)]
struct AskStep {
    /// The asker (a question) or the answerer (an answer back).
    from: String,
    /// A question's text (the asker's words); `None`: an answer, read from the transcript.
    question: Option<String>,
    /// The ask's transcript entry.
    ask_n: u64,
    /// An answer: the transcript's newest entry when the ask was written to the answerer (its
    /// replies after it are the answer, never what it printed for an earlier step). A
    /// question: its `ask_n`.
    after: u64,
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
    /// The chat room the message was sent to.
    group_id: String,
    text: String,
    secret: bool,
    /// The body is a CLI command (`/…`, `!…`): written as it is, never recorded.
    command: bool,
    /// In delivery order (an un-addressed message or `@all`: shuffled; else token order).
    targets: Vec<Target>,
    /// The room's lane folders: what still waits there for an older message is superseded.
    cwds: Vec<String>,
    /// When `message.send` made it ([`FANOUT_TTL`]).
    at: Instant,
    /// The emergency lock or a history lock came before the commit: the text is gone, and
    /// every target fails with this reason when the commit comes (nothing is written).
    void: Option<GroupFail>,
    /// Its attachments' lines for the lanes (see `Delivery::attachments`).
    attachments: Arc<Vec<String>>,
    /// Its attachments' note for the transcript (`[첨부: …]`).
    attach_note: Option<String>,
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
    /// The last `participant.state` payload sent per key (`room/agent/agent-or-lane`): only
    /// changes go out.
    shown: HashMap<String, Value>,
    /// Lane approval cards not answered yet: request id → (lane, decorated payload). The phone
    /// does not take them from the group's history; they are sent again after a sync.
    cards: BTreeMap<String, (String, Value)>,
    /// Chat room → its recent conversation for the relay (design §6.1; memory only, wiped by
    /// the emergency lock, a history lock or clear, and the room's deletion).
    transcripts: HashMap<String, Transcript>,
    /// Lane → the relay step it answers now (`relay.step{turn}` went out).
    on_turn: HashMap<String, OnTurn>,
    /// Lane → the class of what was last written to it (its `message.delivery{sent}`, in order
    /// with its output): output after it is that input's answer. Set to [`Record::Skip`] by a
    /// write that is not a group delivery, and by the emergency lock or a history lock.
    sent_class: HashMap<String, Record>,
    /// Lane → the group message last written to it (its `message.delivery{sent}`): what its work
    /// is for, also after its turn ended (`send_image` in a follow-up answer, design §6.3).
    /// Dropped by a write that is not a group delivery and by the lane's end.
    sent_msg: HashMap<String, String>,
    /// Chat room → the agents' talk of its current owner message (design §6.2; memory only,
    /// dropped with the transcripts).
    exchanges: HashMap<String, Exchange>,
    /// Steps an agent caused that may go now (a relay-back whose folder was free): delivered
    /// once the mutex is let go ([`AiLive::talk_flush`]).
    ready: Vec<Waiting<Delivery>>,
    /// `talk.exchange` events to send once the mutex is let go: (chat room, payload).
    notes: Vec<(String, Value)>,
    /// Lane → "바로 전달" writes taken out of the folder queue and not yet `sent`/`failed`
    /// (counted under the same lock as the take): the lane's turn neither ends nor lets its
    /// folder go meanwhile ([`Self::may_settle`]).
    injecting: HashMap<String, u32>,
    /// Lanes whose settle was put off by [`Self::injecting`]: done once the write failed.
    deferred: std::collections::HashSet<String>,
    /// **Tests only**: run once between a "바로 전달" take and its write.
    #[cfg(test)]
    send_now_hook: Option<Box<dyn FnOnce() + Send>>,
}

impl GroupSt {
    /// The room's transcript (an empty one that knows nothing older if there is none: after a
    /// restart or a wipe).
    fn transcript(&mut self, group: &str) -> &mut Transcript {
        self.transcripts
            .entry(group.to_owned())
            .or_insert_with(|| Transcript::new(false, 0))
    }

    /// Whether `lane`'s turn may end (and its folder go) now: not while a "바로 전달" write to
    /// it is on its way ([`Self::injecting`]); that settle is put off ([`Self::deferred`]).
    fn may_settle(&mut self, lane: &str) -> bool {
        if self.injecting.contains_key(lane) {
            self.deferred.insert(lane.to_owned());
            return false;
        }
        true
    }

    /// One "바로 전달" write to `lane` was written (`written`) or will not be (or may not have
    /// been: `delivery_unknown`). Whether a settle
    /// put off meanwhile must happen now (the write failed: nothing more will settle the lane).
    fn injected(&mut self, lane: &str, written: bool) -> bool {
        if let Some(n) = self.injecting.get_mut(lane) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.injecting.remove(lane);
            }
        }
        // A write that is in answers for itself (its own turn end settles the lane): a settle
        // put off before it is dropped, also while other writes are still on their way.
        if written {
            self.deferred.remove(lane);
        }
        if self.injecting.contains_key(lane) {
            return false;
        }
        self.deferred.remove(lane)
    }

    /// The relay step `lane` answers ends (`done`, or `skipped` with a reason): its
    /// `relay.step` to send. A skipped one's reply so far is relayed as partial.
    fn finish_turn(&mut self, lane: &str, reason: Option<&'static str>) -> Option<StepOut> {
        self.end_turn(lane, reason, true)
    }

    /// [`Self::finish_turn`]; `answer_back: false`: an asked agent's turn ends with nothing sent
    /// back (its asker's ask just closes).
    fn end_turn(
        &mut self,
        lane: &str,
        reason: Option<&'static str>,
        answer_back: bool,
    ) -> Option<StepOut> {
        let t = self.on_turn.remove(lane)?;
        if reason.is_some()
            && let Some(r) = self.transcripts.get_mut(&t.group_id)
        {
            r.mark_partial(&t.agent_id, &t.gmid);
        }
        // An asked agent's turn ended: its answer goes back to the asker (design §6.2).
        self.talk_turn_ended(&t, reason, answer_back);
        Some(StepOut {
            group_id: t.group_id,
            gmid: t.gmid,
            agent_id: t.agent_id,
            step: t.step,
            of: t.of,
            by: t.by,
            depth: t.depth,
            state: if reason.is_some() { "skipped" } else { "done" },
            reason,
            relayed: None,
        })
    }
}

/// A text made for a lane ([`AiLive::relay_text`]) and what the agent saw with it.
struct Made {
    built: relay::Built,
    /// The transcript's newest entry when it was made (the agent's cursor once written).
    upto_n: u64,
    /// The history's sequence number then.
    seq: u64,
    /// The transcript it was made from ([`relay::Transcript::epoch`]): the cursor is set on
    /// that one only, never on one made after a wipe in between.
    epoch: u64,
}

/// See `GroupSt::on_turn`.
struct OnTurn {
    group_id: String,
    gmid: String,
    agent_id: String,
    step: usize,
    of: usize,
    by: Option<String>,
    depth: u8,
    /// The lane message that carried it (a failure of that one ends the step).
    lane_message: String,
    /// It answers an agent's ask (design §6.2): the asker, the ask's transcript entry, and the
    /// transcript's newest entry when the ask was written (the answer is what comes after it).
    asked_by: Option<(String, u64, u64)>,
}

/// One `relay.step` to send (PROTOCOL §12.3): ids and counts only, never text.
struct StepOut {
    group_id: String,
    gmid: String,
    agent_id: String,
    step: usize,
    of: usize,
    /// `by`/`depth` of the step ([`Mode::Relay`]); sent only when not the owner's / not 0.
    by: Option<String>,
    depth: u8,
    /// `turn`, `done`, `skipped`.
    state: &'static str,
    /// Why a step was skipped: `no_reply`, `stalled`, `timeout`, `next`, `ended`, `failed`.
    reason: Option<&'static str>,
    /// `{replies, earlier, cut}` of a `turn`.
    relayed: Option<Value>,
}

/// What a turn's replies are recorded as in the transcript, and whether `get_messages` may
/// return them (only [`Record::Text`]; SEC-TALK-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    Text,
    /// A secret message's turn: placeholders only; never readable through `get_messages`.
    Masked,
    /// A CLI command's turn (`/…`, `!…`), or a turn not known: nothing.
    Skip,
}

impl Record {
    /// The stricter of two classes (`Skip` over `Masked` over `Text`).
    fn stricter(self, other: Record) -> Record {
        match (self, other) {
            (Record::Skip, _) | (_, Record::Skip) => Record::Skip,
            (Record::Masked, _) | (_, Record::Masked) => Record::Masked,
            _ => Record::Text,
        }
    }
}

/// See `GroupSt::lane_msgs`.
struct LaneMsg {
    group_message_id: String,
    /// The end of the delivered text ([`echo_tail`]) until its `sent`/`failed` (then handed to
    /// the lane's estimate or dropped); never a secret's.
    echo: Option<String>,
    secret: bool,
    /// The class of its turn (`GroupSt::sent_class` once it is written).
    record: Record,
    /// It joined its lane's open turn ([`Waiting::joined`]): its failure does not let the
    /// folder go.
    joined: bool,
    /// The agent that caused the step it carries ([`Delivery::by`]): its `message.delivery`
    /// says so, so the phone never takes it for the owner's step of that agent.
    by: Option<String>,
    /// A "바로 전달" write ([`AiLive::participant_send_now`]): counted in
    /// `GroupSt::injecting` until its `sent`/`failed`.
    inject: bool,
}

/// See `GroupSt::turn_origins`. The text is kept whole (it is the schedule card's
/// `originalText`); one per lane, so at most the lane count times 16 KiB. The emergency lock
/// and a history lock drop it.
struct TurnOrigin {
    group_message_id: String,
    /// The owner's text (routing tokens removed; never the relay's frame or context); `None`
    /// for a secret message.
    text: Option<String>,
    generation: u32,
    /// How the lane's replies in this turn are recorded for the relay.
    record: Record,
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
    /// `image.get` parts per device ([`crate::rooms::talk::IMAGE_PARTS_PER_MINUTE`]).
    image_gets: Mutex<IconLimit>,
    /// `participant.start` one at a time (B7): the lane look-up, the running count, the lane's
    /// creation and its start are one step, so two starts never make two lanes or one over
    /// `MAX_RUNNING_LANES`.
    starts: tokio::sync::Mutex<()>,
    /// Counts root changes (B8): a start that saw another value before its spawn is ended.
    root_epoch: AtomicU64,
    /// Phone attachments (design `attachments.md`, `attach.rs`).
    attach: attach::AttachLive,
    /// The orchestrator and MCP wiring (P3e2); unset until `enable_orchestration`.
    orch: OnceLock<Arc<orch_wire::OrchWire>>,
    /// Lanes' tool-call lists and who asked for them (`activity.rs`; a leaf mutex).
    activity: Mutex<activity::ActivitySt>,
    /// `browser.view.open`/`.close` per device (the agent browser's live view, step 6).
    view_budget: ViewBudget,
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

/// One chat room as the rooms mutex has it, copied out.
struct View {
    group_id: String,
    name: String,
    creator: String,
    /// The room's own folder (`None`: a room of an older store, which can't start a lane).
    folder: Option<ChatFolderRecord>,
    lanes: Vec<LaneRec>,
    agents: HashMap<String, AgentMeta>,
}

/// Whether a lane's stored folder is the room folder `name` (its last name; the parent is the
/// root, checked at every start).
fn lane_in_folder(cwd: &str, name: &str) -> bool {
    std::path::Path::new(cwd)
        .file_name()
        .is_some_and(|n| n == std::ffi::OsStr::new(name))
}

/// A command's `project`: none, or the room's own folder name (the only project a room has).
fn project_is_folder(project: Option<&str>, folder: Option<&ChatFolderRecord>) -> bool {
    project.is_none_or(|p| folder.is_some_and(|f| f.name == p))
}

/// The `participant.state` cache key of `agent` in `group` (`k`: the agent or its lane).
fn shown_key(group: &str, agent: &str, k: &str) -> String {
    format!("{group}/{agent}/{k}")
}

fn now_secs() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn now_ms() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

/// `participant.state.since`: never null (the phone refuses `since:null`). `rfc3339_ms` fails
/// only past year 9999; then the Unix epoch stands in.
/// `map[key]` back to `prev` (removed when there was none).
fn put_back<V>(map: &mut HashMap<String, V>, key: &str, prev: Option<V>) {
    match prev {
        Some(v) => {
            map.insert(key.to_owned(), v);
        }
        None => {
            map.remove(key);
        }
    }
}

fn since_text(ms: u64) -> String {
    rfc3339_ms(ms).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

/// An un-addressed message's targets in a random order (Fisher–Yates over the OS's random
/// source; should it fail, the order is fixed but still a permutation).
fn shuffle_targets<T>(v: &mut [T]) {
    relay::shuffle(v, || {
        bridge_security::rng::random_bytes::<4>().map_or(0, u32::from_le_bytes)
    });
}

/// A fresh nonce for one relayed text ([`relay::nonce_of`]); `None`: no random source.
fn relay_nonce() -> Option<String> {
    bridge_security::rng::random_bytes::<5>()
        .ok()
        .map(relay::nonce_of)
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

/// The error code of a "바로 전달" that a delivery check refuses now (the message keeps waiting).
fn send_now_code(why: GroupFail) -> &'static str {
    match why {
        GroupFail::EmergencyLocked => AiError::EmergencyLocked.code(),
        GroupFail::HistoryUnavailable => "history.unavailable",
        GroupFail::Revoked | GroupFail::Perm => RoomError::PermDenied.code(),
        _ => AiError::IllegalState.code(),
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
    pub(crate) fn group_stale_fanout_for_test(
        &self,
        group: &str,
        device: &str,
        agents: &[&str],
    ) -> String {
        let id = "msg-stale-fanout".to_owned();
        let at = mono()
            .checked_sub(FANOUT_TTL + Duration::from_secs(1))
            .expect("the monotonic clock runs long enough");
        self.group.st().fanouts.insert(
            id.clone(),
            Fanout {
                device: device.to_owned(),
                group_id: group.to_owned(),
                text: "lost".to_owned(),
                secret: false,
                command: false,
                cwds: Vec::new(),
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
                attachments: Arc::default(),
                attach_note: None,
            },
        );
        id
    }

    /// **Tests only**: whether `lane` holds its folder (same-folder order).
    #[cfg(test)]
    pub(crate) fn group_holds_folder_for_test(&self, lane: &str) -> bool {
        self.group.st().order.holds(lane)
    }

    /// **Tests only**: a step `by` caused for `agent`'s `lane` in `group`, collected as
    /// `say_to` and an answer back do (`offer_front`; made ready when the folder is free) but
    /// not flushed yet. Whether it was made ready (it holds the folder then).
    #[cfg(test)]
    pub(crate) fn group_ready_step_for_test(
        &self,
        live: &Arc<Live>,
        group: &str,
        lane: &str,
        agent: &str,
        by: &str,
    ) -> bool {
        let Some(cwd) = self
            .view(live, group)
            .and_then(|v| v.lanes.into_iter().find(|l| l.id == lane).map(|l| l.cwd))
        else {
            return false;
        };
        let d = Delivery {
            device: String::new(),
            group_id: group.to_owned(),
            agent_id: agent.to_owned(),
            text: "q".to_owned(),
            secret: false,
            mode: Mode::Relay {
                step: 1,
                of: 1,
                depth: 1,
            },
            by: Some(by.to_owned()),
            ask: None,
            attachments: Arc::default(),
        };
        let w = Waiting::new(lane.to_owned(), "msg-ready-test".to_owned(), d, false);
        let mut st = self.group.st();
        match st.order.offer_front(&cwd, w, mono()) {
            Offer::Go(w) => {
                st.ready.push(w);
                true
            }
            _ => false,
        }
    }

    /// **Tests only**: the emergency lock's scrub ([`Self::group_scrub`]).
    #[cfg(test)]
    pub(crate) fn group_scrub_for_test(&self, live: &Arc<Live>) {
        self.group_scrub(live, GroupFail::EmergencyLocked);
    }

    /// **Tests only**: `lane`'s estimate as if `d` passed with nothing new (the relay's timers).
    #[cfg(test)]
    pub(crate) fn group_age_lane_for_test(&self, lane: &str, d: Duration) {
        if let Some(t) = self.group.st().tracks.get_mut(lane) {
            t.age(d);
        }
    }

    /// **Tests only**: `ev` as if its room's pump had shown it (a reply source's mark, which
    /// the fake lanes do not make).
    #[cfg(test)]
    pub(crate) fn group_observe_for_test(&self, live: &Arc<Live>, ev: &AiEvent) {
        self.group_observe(live, ev);
    }

    /// **Tests only**: `hook` runs once between the next "바로 전달" take and its write.
    #[cfg(test)]
    pub(crate) fn group_send_now_hook_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        self.group.st().send_now_hook = Some(Box::new(hook));
    }

    /// **Tests only**: count one more "바로 전달" write on its way to `lane`.
    #[cfg(test)]
    pub(crate) fn group_injecting_for_test(&self, lane: &str) {
        *self.group.st().injecting.entry(lane.to_owned()).or_default() += 1;
    }

    /// **Tests only**: [`GroupSt::injected`].
    #[cfg(test)]
    pub(crate) fn group_injected_for_test(&self, lane: &str, written: bool) -> bool {
        self.group.st().injected(lane, written)
    }

    /// **Tests only**: entries in the chat room `group`'s relay transcript.
    #[cfg(test)]
    pub(crate) fn group_transcript_len_for_test(&self, group: &str) -> usize {
        self.group
            .st()
            .transcripts
            .get(group)
            .map_or(0, Transcript::len)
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
        if self.group.store.set(store.clone()).is_err() {
            return;
        }
        // The lanes' remembered CLI conversations, before any lane can start (a lane starts only
        // through the wired group). Unreadable: none (every lane starts fresh, banner shown).
        match store.lane_sessions().await {
            Ok(s) => self.lane_sessions.load(s),
            Err(_) => tracing::warn!("the AI lanes' remembered conversations could not be read"),
        }
        // Phone attachments' staging (emptied: a restart clears it, design `attachments.md`
        // §1.3); none: uploads are refused.
        let s2 = store.clone();
        let staging = tokio::task::spawn_blocking(move || s2.attach_staging())
            .await
            .ok()
            .flatten();
        self.group.attach.set_staging(staging);
        self.lane_sessions.connect(&self.runtime, store);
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

    /// Read participants (of every chat room) and the root settings again.
    async fn group_refresh(self: &Arc<Self>) {
        let Some(store) = self.talk() else {
            return;
        };
        let participants = store.participants().await;
        let settings = store.settings().await;
        // The rooms' mirror of who may have a lane in which room (`AiLaneCreate`); the rooms
        // mutex is taken alone, before the group's.
        if let Ok(p) = &participants
            && let Some(live) = self.group.live.get().and_then(Weak::upgrade)
            && let Some(mut g) = live.rooms.lock()
        {
            let pairs = p
                .iter()
                .filter(|x| g.ai_group(&x.group_id).is_some())
                .map(|x| (x.group_id.clone(), x.profile_id.clone()))
                .collect();
            g.set_ai_participants(pairs);
        }
        // Agents that were enabled participants of some room before this read and are now an
        // enabled participant of none (removed or turned off on the PC, or by another path that
        // only changed the store). One that is still enabled in another room keeps its tokens:
        // its lanes in the room it left end (`prune_lanes`), and their tokens with them.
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
                            !p.iter()
                                .any(|n| n.enabled && n.profile_id == old.profile_id)
                        })
                        .map(|old| old.profile_id.clone())
                        .collect();
                    left.sort();
                    left.dedup();
                }
                st.participants = p;
                st.participants_loaded = true;
            }
            if let Ok(s) = settings {
                st.settings = s;
            }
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
        let (gone, off): (Vec<(String, String, String)>, Vec<String>) = {
            let Some(g) = live.rooms.lock() else {
                return;
            };
            let disabled = |p: &str| {
                g.exec().registry().get(p).is_none_or(|v| {
                    *v.state() == bridge_rooms::exec_profile::ExecProfileState::Disabled
                })
            };
            // Agents whose profile is disabled or gone, or that are an enabled participant of no
            // room: no MCP token of theirs may work (a disabled profile shows in the registry at
            // once).
            let mut off: Vec<String> = participants
                .iter()
                .filter(|x| {
                    disabled(&x.profile_id)
                        || !participants.iter().any(|y| {
                            y.enabled
                                && y.profile_id == x.profile_id
                                && g.ai_group(&y.group_id).is_some()
                        })
                })
                .map(|x| x.profile_id.clone())
                .collect();
            off.sort();
            off.dedup();
            let gone = g
                .lanes()
                .filter(|e| {
                    let p = &e.record.profile_id;
                    let group = e.record.group_id.as_deref().unwrap_or_default();
                    let member = participants
                        .iter()
                        .any(|x| x.group_id == group && &x.profile_id == p);
                    !member || disabled(p)
                })
                .map(|e| {
                    (
                        e.record.room_id.clone(),
                        e.record.group_id.clone().unwrap_or_default(),
                        e.record.profile_id.clone(),
                    )
                })
                .collect();
            (gone, off)
        };
        for agent in &off {
            self.revoke_agent_tokens(agent);
        }
        if gone.is_empty() {
            return;
        }
        for (lane, _, _) in &gone {
            self.stop_for_delete(lane);
        }
        let ids: Vec<String> = gone.iter().map(|(l, _, _)| l.clone()).collect();
        if let Some(mut g) = live.rooms.lock() {
            g.forget_lanes(&ids);
        }
        tracing::info!(
            lanes = ids.len(),
            "AI group lanes of a removed participant or a disabled profile left memory"
        );
        self.reconcile(live);
        let agents: std::collections::BTreeSet<(String, String)> =
            gone.into_iter().map(|(_, g, a)| (g, a)).collect();
        for (g, a) in agents {
            self.emit_agent(live, &g, &a);
        }
    }

    /// Whether `room` is one of the chat rooms.
    pub(super) fn is_group_room(&self, live: &Live, room: &str) -> bool {
        live.rooms
            .lock()
            .is_some_and(|g| g.ai_group(room).is_some())
    }

    pub(super) fn is_lane_room(&self, live: &Live, room: &str) -> bool {
        live.rooms.lock().is_some_and(|g| g.is_lane(room))
    }

    /// The chat room `group`'s ACL, read now (`false` for a room that is not one).
    pub(super) fn group_allows(
        &self,
        live: &Live,
        group: &str,
        device: &str,
        p: RoomPermission,
    ) -> bool {
        live.rooms
            .lock()
            .is_some_and(|g| g.ai_group(group).is_some_and(|e| e.acl.allows(device, p)))
    }

    /// Every chat room's id.
    fn group_ids(live: &Live) -> Vec<String> {
        live.rooms
            .lock()
            .map(|g| g.ai_groups().map(|e| e.record.room_id.clone()).collect())
            .unwrap_or_default()
    }

    fn view(&self, live: &Live, group: &str) -> Option<View> {
        let ids: Vec<String> = self
            .group
            .st()
            .participants
            .iter()
            .filter(|p| p.group_id == group)
            .map(|p| p.profile_id.clone())
            .collect();
        let g = live.rooms.lock()?;
        let e = g.ai_group(group)?;
        let group_id = e.record.room_id.clone();
        let lanes = g
            .lanes_of(&group_id)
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
            folder: e.record.folder.clone(),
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
                    // A lane whose next message waits for its own turn shows that turn.
                    if let Some(holder) = st.order.waiting_for(&l.id)
                        && holder != l.id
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
            // The room's folder name (every lane of a room runs in it).
            if let Some(f) = &v.folder
                && lane_in_folder(&l.cwd, &f.name)
            {
                p["project"] = json!(f.name);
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

    /// Send `agent`'s `participant.state`s in the chat room `group` that changed to the room's
    /// viewers.
    fn emit_agent(&self, live: &Arc<Live>, group: &str, agent: &str) {
        let Some(v) = self.view(live, group) else {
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
                    let key = shown_key(group, agent, k);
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
        let who = live.rooms.lock().and_then(|g| {
            let e = g.ai_rooms.get(lane)?;
            Some((e.record.group_id.clone()?, e.record.profile_id.clone()))
        });
        if let Some((g, a)) = who {
            self.emit_agent(live, &g, &a);
        }
    }

    /// A chat room's entry for `room.list` / its state in a snapshot (`kind:"ai_group"`).
    pub(super) fn group_state(&self, live: &Live, group: &str, device: &str) -> Option<Value> {
        if !self.group_allows(live, group, device, RoomPermission::View) {
            return None;
        }
        let v = self.view(live, group)?;
        // PROTOCOL §12.1: `{v, roomId, kind:"ai_group", name, folder?, emergency?,
        // historyUnavailable?}`. `folder`: the room folder's name only (never a path); absent for
        // a room of an older store, which can't start an agent. The participants come as
        // `participant.state` events ([`Self::states_for`]).
        let blocked = self.seq_state_blocked(&v.group_id);
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": v.group_id,
            "kind": "ai_group",
            "name": v.name,
            "emergency": self.rooms.emergency(),
            "historyUnavailable": blocked,
        });
        if let Some(f) = &v.folder {
            p["folder"] = json!(f.name);
        }
        Some(p)
    }

    /// `room.list`'s chat room entries (each room `device` may view). The participants'
    /// `participant.state`s follow them to the device (a moment later, so the list is there
    /// first).
    pub(super) fn group_list_entry(&self, live: &Live, device: &str) -> Vec<Value> {
        if !self.group_wired() || !live.backend.device_has(device, perm::ROOM_READ) {
            return Vec::new();
        }
        let entries: Vec<Value> = Self::group_ids(live)
            .iter()
            .filter_map(|g| self.group_state(live, g, device))
            .collect();
        if entries.is_empty() {
            return entries;
        }
        let Some(weak) = self.group.live.get().cloned() else {
            return entries;
        };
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
        entries
    }

    /// Every participant's `participant.state` of every chat room `device` may view (after the
    /// room list, after a replay).
    pub(super) fn states_for(&self, live: &Live, device: &str) -> Vec<ServerEvent> {
        if !live.backend.device_has(device, perm::ROOM_READ) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for g in Self::group_ids(live) {
            if !self.group_allows(live, &g, device, RoomPermission::View) {
                continue;
            }
            let Some(v) = self.view(live, &g) else {
                continue;
            };
            out.extend(
                self.all_states(&v)
                    .into_iter()
                    .map(|p| ai_event("participant.state", &v.group_id, None, p)),
            );
        }
        out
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
    /// group's `view`. The phone keeps one card per `requestId`. Since 2026-12-14 a 1:1 room's
    /// unanswered cards too (its own ACL's `view`), so a phone reopened after a full app kill
    /// sees them even when they fell out of its snapshot (cards no longer expire).
    pub(super) fn cards_for(&self, live: &Live, device: &str) -> Vec<ServerEvent> {
        if !live.backend.device_has(device, perm::ROOM_READ) {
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
                // Only cards of the rooms `device` may view (each lane's own room; a 1:1
                // room's own ACL).
                let (group, solo) = live.rooms.lock().map_or((None, false), |g| {
                    match g.group_of_lane(lane).map(|e| e.record.room_id.clone()) {
                        Some(gid) => (Some(gid), false),
                        None => (
                            None,
                            g.ai_rooms.contains_key(lane)
                                && g.ai_acl(lane)
                                    .is_some_and(|acl| acl.allows(device, RoomPermission::View)),
                        ),
                    }
                });
                (solo
                    || group
                        .is_some_and(|g| self.group_allows(live, &g, device, RoomPermission::View)))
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
        let (group_id, agent_id, project) = {
            let g = live.rooms.lock()?;
            let e = g.ai_rooms.get(room)?;
            let gid = e.record.group_id.clone()?;
            let cwd = e.record.cwd_canonical.clone().unwrap_or_default();
            // The room's folder name, for a lane that runs in it.
            let project = g
                .ai_group(&gid)
                .and_then(|r| r.record.folder.as_ref())
                .filter(|f| lane_in_folder(&cwd, &f.name))
                .map(|f| f.name.clone());
            (gid, e.record.profile_id.clone(), project)
        };
        let st = self.group.st();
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

    /// The group message a lane message delivers, and the agent that caused that step (`None`:
    /// the owner's own step; design §6.2).
    pub(super) fn group_message_of(&self, lane_message: &str) -> Option<(String, Option<String>)> {
        self.group
            .st()
            .lane_msgs
            .get(lane_message)
            .map(|m| (m.group_message_id.clone(), m.by.clone()))
    }

    /// Every event of every room passes here (from its pump, in order) before it is handed on:
    /// a lane's activity estimate. For a lane's `message.output`: whether the room's agents
    /// may read it (`get_messages`, stored beside it: [`seq`]'s `Item::relay`); `None` for
    /// anything else.
    pub(super) fn group_observe(&self, live: &Arc<Live>, ev: &AiEvent) -> Option<bool> {
        if !self.group_wired() {
            return None;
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
            | AiEvent::ReplyMark { room_id, .. }
            | AiEvent::ToolActivity { room_id, .. }
            | AiEvent::SessionEnded { room_id, .. } => room_id.clone(),
            _ => return None,
        };
        let (group, agent, kind) = live.rooms.lock().and_then(|g| {
            let e = g.ai_rooms.get(&room)?;
            let group = e.record.group_id.clone()?;
            let kind = g
                .exec
                .registry()
                .get(&e.record.profile_id)
                .map(|v| v.agent().adapter_kind.clone())
                .unwrap_or_default();
            Some((group, e.record.profile_id.clone(), kind))
        })?;
        // The lane's tool calls: display only, nothing else changes (`activity.rs`).
        if let AiEvent::ToolActivity { items, earlier, .. } = ev {
            self.activity_note(live, &room, &group, &agent, items, *earlier);
            return None;
        }
        let mut readable = None;
        let now = mono();
        let mut emit = false;
        let mut ended = false;
        let mut released = Vec::new();
        let mut steps = Vec::new();
        // A reply's place in the history (a floor: its own sequence number is later).
        let seq_now = match ev {
            AiEvent::MessageOutput { .. } => self.log.progress().map_or(0, |p| p.seq),
            _ => 0,
        };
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
                            .map(|m| (m.echo.take(), m.secret, m.record, std::mem::take(&mut m.inject)));
                        // What comes out after this write answers it: its class from now on
                        // (a write that is not a group delivery: nothing of it is readable).
                        let class = msg.as_ref().map_or(Record::Skip, |m| m.2);
                        // A "바로 전달" write is in: the lane runs again (written below).
                        if msg.as_ref().is_some_and(|m| m.3) {
                            st.injected(&room, true);
                        }
                        let msg = msg.map(|(e, s, r, _)| (e, s, r));
                        match st.lane_msgs.get(message_id).map(|m| m.group_message_id.clone()) {
                            Some(gmid) => st.sent_msg.insert(room.clone(), gmid),
                            None => st.sent_msg.remove(&room),
                        };
                        st.sent_class.insert(room.clone(), class);
                        if let Some((echo, secret, _)) = msg {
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
                    // Not written: nothing will come of it; its folder goes on (unless it only
                    // joined the lane's open turn: that turn still holds the folder). A "바로
                    // 전달" write of unknown fate counts as failed here: no `sent` follows it,
                    // so its count must come down now.
                    state @ (crate::rooms::ai::DeliveryState::Failed(_)
                    | crate::rooms::ai::DeliveryState::DeliveryUnknown) => {
                        let unknown =
                            matches!(state, crate::rooms::ai::DeliveryState::DeliveryUnknown);
                        let owned = match st.lane_msgs.get_mut(message_id) {
                            Some(m) if !unknown || m.inject => {
                                m.echo = None;
                                Some((!m.joined, std::mem::take(&mut m.inject)))
                            }
                            _ => None,
                        };
                        if let Some((owned, inject)) = owned {
                            // The relay step it carried ends first: never written, so the
                            // put-off settle below must not report it done.
                            if st
                                .on_turn
                                .get(&room)
                                .is_some_and(|t| t.lane_message == *message_id)
                            {
                                steps.extend(st.finish_turn(&room, Some("failed")));
                            }
                            // A "바로 전달" write that failed: a settle put off meanwhile
                            // happens now (the lane's earlier turn ended). Released once: a
                            // second release would free a hold just handed out.
                            if inject && st.injected(&room, false) {
                                steps.extend(st.finish_turn(&room, None));
                                released.extend(st.order.release(&room, now));
                            } else if owned {
                                released.extend(st.order.release(&room, now));
                            }
                        }
                    }
                    _ => {}
                },
                AiEvent::MessageOutput {
                    message_id,
                    text,
                    masked,
                    screen,
                    ..
                } => {
                    if let Some(t) = st.tracks.get_mut(&room) {
                        t.output(now);
                        emit |= t.block(hint(&kind), text, now);
                    }
                    // The relay's transcript (design §6.1): a reply in the lane's turn, never a
                    // screen block or the Bridge's own notice; masked after a secret, nothing
                    // for a CLI command's turn. The class is the stricter of the turn handed
                    // over last and the input written last (output in between may still be
                    // the earlier input's answer); a lane with neither: nothing.
                    let turn = st
                        .turn_origins
                        .get(&room)
                        .map(|o| (o.group_message_id.clone(), o.record));
                    let written = st.sent_class.get(&room).copied().unwrap_or(Record::Skip);
                    let record = match (&turn, *screen || is_notice_id(message_id)) {
                        (Some((_, r)), false) => r.stricter(written),
                        _ => Record::Skip,
                    };
                    // `get_messages` reads only an ordinary turn's replies (SEC-TALK-16).
                    readable = Some(record == Record::Text);
                    if let Some((gmid, _)) = turn
                        && record != Record::Skip
                    {
                        let hidden = *masked || record == Record::Masked;
                        let body = (!hidden).then_some(text.as_str());
                        if hidden || !text.trim().is_empty() {
                            st.transcript(&group).reply(&agent, &gmid, body, seq_now);
                        }
                    }
                }
                AiEvent::ReplyMark { mark, .. } => {
                    let t = st
                        .tracks
                        .entry(room.clone())
                        .or_insert_with(|| LaneTrack::new(now_ms()));
                    match mark {
                        ReplyMark::Bound => t.bind(true),
                        ReplyMark::Unbound => t.bind(false),
                        // Its log says the answer is complete: the next one goes.
                        ReplyMark::TurnEnd => {
                            if t.turn_end(now, now_ms()) == Tick::Settled {
                                emit = true;
                                // The turn ends first: an answer back to an asker goes right
                                // behind it (design §6.2), before the folder moves on. Not
                                // while a "바로 전달" write to it is on its way.
                                if st.may_settle(&room) {
                                    steps.extend(st.finish_turn(&room, None));
                                    released.extend(st.order.release(&room, now));
                                }
                            }
                        }
                    }
                }
                // A whole screen a device asked for (unchanged) is not the lane's output
                // (2026-12-14): it would keep an unbound lane from settling.
                AiEvent::MessageDelta { .. } | AiEvent::ScreenSnapshot { asked: false, .. } => {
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
        for s in steps {
            self.emit_step(live, s);
        }
        if ended {
            self.lane_ended(live, &room);
        }
        for w in released {
            self.deliver(live, w);
        }
        self.talk_flush(live);
        if emit {
            self.emit_agent(live, &group, &agent);
        }
        readable
    }

    /// A lane stopped: its estimate goes, what waited for its folder behind it goes on, what
    /// waited to reach it fails (`not_running`).
    fn lane_ended(&self, live: &Arc<Live>, lane: &str) {
        self.activity_lane_ended(lane);
        let (failed, next, step) = {
            let mut st = self.group.st();
            st.tracks.remove(lane);
            st.injecting.remove(lane);
            st.deferred.remove(lane);
            st.turn_origins.remove(lane);
            st.sent_class.remove(lane);
            st.sent_msg.remove(lane);
            st.cards.retain(|_, (l, _)| l != lane);
            let step = st.finish_turn(lane, Some("ended"));
            // Its open asks, and those asked of it, end: no answer comes of them (§6.2).
            st.talk_lane_ended(lane);
            let (failed, next) = st.order.drop_lane(lane, mono());
            (failed, next, step)
        };
        if let Some(s) = step {
            self.emit_step(live, s);
        }
        for w in failed {
            self.fail_waiting(live, &w, GroupFail::NotRunning, "ended");
        }
        for w in next {
            self.deliver(live, w);
        }
        self.talk_flush(live);
    }

    /// A delivery that will not be written: its `message.delivery{failed, reason}`, and a
    /// relay step's `relay.step{skipped, reason: step_reason}` (none for `superseded`: the
    /// delivery says it).
    fn fail_waiting(
        &self,
        live: &Arc<Live>,
        w: &Waiting<Delivery>,
        reason: GroupFail,
        step_reason: &'static str,
    ) {
        // A step an agent caused that will not be written: its ask ends (design §6.2).
        if w.item.ask.is_some() {
            self.group.st().talk_step_dropped(w);
        }
        self.fail_delivery(
            live,
            &w.item.group_id,
            &w.group_message_id,
            &w.item.agent_id,
            reason,
            w.item.by.as_deref(),
        );
        if let Mode::Relay { step, of, depth } = w.item.mode
            && reason != GroupFail::Superseded
        {
            self.emit_step(
                live,
                StepOut {
                    group_id: w.item.group_id.clone(),
                    gmid: w.group_message_id.clone(),
                    agent_id: w.item.agent_id.clone(),
                    step,
                    of,
                    by: w.item.by.clone(),
                    depth,
                    state: "skipped",
                    reason: Some(step_reason),
                    relayed: None,
                },
            );
        }
        if w.item.ask.is_some() {
            self.talk_flush(live);
        }
    }

    /// `relay.step` (PROTOCOL §12.3), stored under its chat room like `message.delivery`
    /// (nothing when the room is gone). Ids and counts only, never text.
    fn emit_step(&self, live: &Arc<Live>, s: StepOut) {
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": s.group_id,
            "groupMessageId": s.gmid,
            "agentId": s.agent_id,
            "step": s.step,
            "of": s.of,
            "state": s.state,
        });
        if let Some(r) = s.reason {
            p["reason"] = json!(r);
        }
        if let Some(b) = s.by {
            p["by"] = json!(b);
        }
        if s.depth > 0 {
            p["depth"] = json!(s.depth);
        }
        if let Some(r) = s.relayed {
            p["relayed"] = r;
        }
        self.group_event(live, &s.group_id, "relay.step", p);
    }

    /// The emergency lock ([`Self::group_tick`]) or a lock of the group's history
    /// ([`Self::group_history_locked`]): the in-memory copies of delivered texts go (echo
    /// checks, draft origins), what waits for a folder fails with `reason`, and the fan-outs
    /// not committed yet are voided (their targets fail with `reason` at the commit; nothing is
    /// written). The folders' holders stay: their lanes still run, and a message to another
    /// lane in the same folder after the lock lifts still waits for them (SEC-TALK-09).
    /// Idempotent and cheap when there is nothing to drop. An agent-caused step made ready but
    /// not written yet holds its folder without a turn: it fails and lets the folder go.
    fn group_scrub(&self, live: &Arc<Live>, reason: GroupFail) {
        let (waiting, ready) = {
            let mut st = self.group.st();
            for m in st.lane_msgs.values_mut() {
                m.echo = None;
            }
            // Nothing more of the turns under way is recorded for the relay (or readable
            // through `get_messages`): what they still print came before the wipe's cut.
            for o in st.turn_origins.values_mut() {
                o.text = None;
                o.record = Record::Skip;
            }
            for c in st.sent_class.values_mut() {
                *c = Record::Skip;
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
            // The relay's transcripts go (SEC-TALK-16); each room starts again knowing nothing
            // older (an agent is told there may be messages it has not seen). The agents' talk
            // goes with them (SEC-TALK-17): no ask stays open, nothing is answered back; a
            // running talk is told ended. The steps it made ready hold their folders: they fail
            // and let go below (never left held).
            st.transcripts.clear();
            let groups: Vec<String> = st.exchanges.keys().cloned().collect();
            for g in groups {
                st.talk_drop(&g);
            }
            let ready = std::mem::take(&mut st.ready);
            (st.order.clear_waiting(), ready)
        };
        for w in waiting {
            self.fail_waiting(live, &w, reason, "failed");
        }
        self.talk_drop_ready(live, ready, reason);
        self.talk_flush(live);
    }

    /// The relay transcript of the chat room `group` goes (its history was cleared, or a lane's
    /// of it; the room was deleted).
    pub(super) fn relay_forget(&self, group: &str) {
        let mut st = self.group.st();
        st.transcripts.remove(group);
        // Its agents' talk too (its asks point into the transcript that went); a running one
        // is told ended (sent by the next flush: the tick's at the latest). A step it made
        // ready is refused at its write (`deliver`), which lets its folder go.
        st.talk_drop(group);
    }

    /// `room` (a lane or a chat room) had its history cleared: its chat room's transcript goes.
    pub(super) fn relay_history_cleared(&self, live: &Live, room: &str) {
        let group = live.rooms.lock().and_then(|g| {
            g.ai_group(room)
                .map(|e| e.record.room_id.clone())
                .or_else(|| g.group_of_lane(room).map(|e| e.record.room_id.clone()))
        });
        if let Some(g) = group {
            self.relay_forget(&g);
        }
    }

    /// An agent's post to the chat room `group` (`message.agent`, MCP `send_message`): in the
    /// relay's transcript (the text was checked for live secrets before it was posted).
    pub(super) fn relay_post(&self, group: &str, agent: &str, text: &str) {
        let seq = self.log.progress().map_or(0, |p| p.seq);
        self.group.st().transcript(group).post(agent, text, seq);
    }

    /// An image post of `agent` in `group` for the relay (MCP `send_image`): its caption and
    /// its path relative to the room folder (design `attachments.md` §12 item 6).
    pub(super) fn relay_image(
        &self,
        group: &str,
        agent: &str,
        caption: Option<&str>,
        path: Option<&str>,
    ) {
        let seq = self.log.progress().map_or(0, |p| p.seq);
        self.group
            .st()
            .transcript(group)
            .image(agent, caption, path, seq);
    }

    /// The history of the chat room `_room` stopped recording (`seq::lock_room`): see
    /// [`Self::group_scrub`]. The in-memory state is shared by every chat room, so all of them
    /// are scrubbed (fail closed: one history store backs them all).
    pub(super) fn group_history_locked(&self, live: &Arc<Live>, _room: &str) {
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
                self.fail_delivery(live, &f.group_id, &gmid, &t.agent_id, reason, None);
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
        self.attach_tick();
        let (changed, released, steps) = {
            let mut guard = self.group.st();
            let st: &mut GroupSt = &mut guard;
            let mut changed = Vec::new();
            // Lanes whose turn ends now, with the relay step's reason (`None`: done).
            let mut ends: Vec<(String, Option<&'static str>)> = Vec::new();
            // A lane with an open card waits for its owner: its `no_reply` and fallback clocks
            // pause, and the quiet never settles it then.
            let carded: std::collections::HashSet<&str> =
                st.cards.values().map(|(l, _)| l.as_str()).collect();
            for (lane, t) in st.tracks.iter_mut() {
                t.pause(carded.contains(lane.as_str()));
                let end = match t.tick(now, now_ms()) {
                    Tick::Nothing => continue,
                    Tick::Settled => None,
                    Tick::NoReply => Some("no_reply"),
                };
                changed.push(lane.clone());
                ends.push((lane.clone(), end));
            }
            let mut released = Vec::new();
            let mut steps = Vec::new();
            // Each turn ends before its folder moves on: an answer back to an asker goes right
            // behind it (design §6.2).
            for (l, end) in ends {
                // Not while a "바로 전달" write to it is on its way (put off).
                if !st.may_settle(&l) {
                    continue;
                }
                steps.extend(st.finish_turn(&l, end));
                released.extend(st.order.release(&l, now));
            }
            // The folder's own backstop, for a holder whose turn its estimate does not time.
            let (tracks, injecting) = (&st.tracks, &st.injecting);
            let gone = st.order.stale(now, |l| {
                injecting.contains_key(l) || tracks.get(l).is_some_and(LaneTrack::holds_turn)
            });
            for l in gone {
                steps.extend(st.finish_turn(&l, Some("timeout")));
                released.extend(st.order.release(&l, now));
            }
            (changed, released, steps)
        };
        for s in steps {
            self.emit_step(live, s);
        }
        for w in released {
            let lane = w.lane.clone();
            self.deliver(live, w);
            self.emit_lane(live, &lane);
        }
        self.talk_flush(live);
        for lane in changed {
            self.emit_lane(live, &lane);
        }
        // Manual limits that ran out show again (only changes go out).
        let agents: Vec<(String, String)> = {
            let now = now_secs();
            self.group
                .st()
                .participants
                .iter()
                .filter(|p| {
                    p.manual_limited
                        .is_some_and(|m| m.until.is_some_and(|u| u <= now))
                })
                .map(|p| (p.group_id.clone(), p.profile_id.clone()))
                .collect()
        };
        for (g, a) in agents {
            self.emit_agent(live, &g, &a);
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
            self.fail_waiting(live, &w, GroupFail::RootChanged, "failed");
        }
        let (ai, live) = (self.clone(), live.clone());
        self.runtime.spawn(async move {
            ai.group_refresh().await;
            ai.drop_stale_lanes(&live).await;
        });
        n
    }

    /// After a root change (B15): lanes (of every chat room) whose folder is not directly below
    /// the new root can never run again; they are deleted (record and history, as the PC
    /// deletes a room), so they do not use up the stored-lane limit. Their agents stay
    /// participants. Lanes in the same folders stay (`offline`, started again by hand). A room
    /// whose folder is not below the new root as the same object stays, and its starts are
    /// `ai.folder_missing` (the folder is never made again by itself).
    async fn drop_stale_lanes(self: &Arc<Self>, live: &Arc<Live>) {
        let root = self
            .group
            .st()
            .settings
            .as_ref()
            .map(|s| s.root_canonical.clone());
        let mut stale: Vec<(String, LaneRec)> = Vec::new();
        for g in Self::group_ids(live) {
            let Some(v) = self.view(live, &g) else {
                continue;
            };
            stale.extend(
                v.lanes
                    .iter()
                    .filter(|l| match &root {
                        None => true,
                        Some(r) => project_of(&l.cwd, r).is_none(),
                    })
                    .map(|l| (g.clone(), l.clone())),
            );
        }
        if stale.is_empty() {
            return;
        }
        let _one = self.group.starts.lock().await;
        for (_, l) in &stale {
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
        self.group.st().shown.retain(|k, _| {
            !stale
                .iter()
                .any(|(_, l)| k.ends_with(&format!("/{}", l.id)))
        });
        for (g, a) in stale
            .iter()
            .map(|(g, l)| (g.clone(), l.agent.clone()))
            .collect::<std::collections::BTreeSet<_>>()
        {
            self.emit_agent(live, &g, &a);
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

    /// `message.send` to the group (the caller checked `room.write` and the frame). `attached`:
    /// its attachments, already placed in the room folder and indexed (`attach.rs`); `None`
    /// for a message without.
    pub(super) fn group_message_send(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        room: &str,
        mut m: MessageSend,
        crid: &str,
        attached: Option<attach::Attached>,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        // Attachments come only through `attach::attach_send` (it placed them).
        if m.attachments.is_some() != attached.is_some() {
            return error(RoomError::Invalid.code(), c);
        }
        // A secret's text is overwritten on every way out of here (B13); its one copy that
        // lives on is the fan-out's (also overwritten when dropped).
        let text = Wiped {
            s: std::mem::take(&mut m.text),
            secret: m.secret,
        };
        if !self.group_wired() {
            return error(RoomError::NotImplemented.code(), c);
        }
        if !self.group_allows(live, room, device, RoomPermission::Exec) {
            return error(RoomError::PermDenied.code(), c);
        }
        if self.rooms.emergency() {
            return error(AiError::EmergencyLocked.code(), c);
        }
        // PROTOCOL §12.2: text ≤ 16 KiB (what a lane takes); with attachments 4 KiB less, so
        // the frame with its «N 첨부» block always fits.
        let max_text = if attached.is_some() {
            bridge_pty::input::MAX_TEXT_BYTES - attach::TEXT_RESERVE
        } else {
            bridge_pty::input::MAX_TEXT_BYTES
        };
        if text.s.len() > max_text {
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
        let mut parsed = match bridge_rooms::talk::parse_routing_with(&text.s, attached.is_some()) {
            Ok(p) => p,
            Err(e) => return route_error(&e),
        };
        let body = Wiped {
            s: std::mem::take(&mut parsed.body),
            secret: m.secret,
        };
        let Some(v) = self.view(live, room) else {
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
        // No `#project` any more (owner decision 2026-12-10: a room is its own folder): with no
        // project to choose, a leading `#x` is a route error (`project_not_allowed`).
        let mut routing = match resolve_routing(&parsed.tokens, &views, &[]) {
            Ok(r) => r,
            Err(e) => return route_error(&e),
        };
        // A message of attachments only is fine (design `attachments.md` §2.1).
        if body.s.trim().is_empty() && attached.is_none() {
            return route_error(&bridge_rooms::talk::RouteError::EmptyBody);
        }
        // Delivery order (design §6.1): an un-addressed message or `@all` goes to the agents in
        // an order drawn for this message; named agents keep the owner's order.
        let named = parsed
            .tokens
            .iter()
            .any(|t| matches!(t, RouteToken::Agent(_)));
        let all = parsed.tokens.iter().any(|t| matches!(t, RouteToken::All));
        if all || !named {
            shuffle_targets(&mut routing.targets);
        }
        // Each target's running lane in this room (all of them run in the room's folder). A
        // message never starts one: no lane is that agent's `not_running` (SEC-TALK-03).
        let targets: Vec<Target> = routing
            .targets
            .iter()
            .map(|t| {
                let lane = v.lanes.iter().find(|l| {
                    l.agent == t.agent_id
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
        // A CLI command (`/…`, `!…`) and a secret go as they are, never with context.
        let command = relay::is_command(&body.s);
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": v.group_id,
            "messageId": gmid,
            "deviceId": device,
            "clientRequestId": crid,
            // `targets`: the delivery order.
            "routing": {"targets": agent_ids, "tokens": tokens},
        });
        // Each target after the first gets the earlier ones' replies (design §6.1).
        if agent_ids.len() > 1 && !m.secret && !command {
            p["routing"]["relay"] = json!(true);
        }
        let mut cwds: Vec<String> = v.lanes.iter().map(|l| l.cwd.clone()).collect();
        cwds.sort();
        cwds.dedup();
        if m.secret {
            p["redacted"] = json!(true);
        } else {
            p["text"] = json!(text.s);
        }
        let (lines, attach_note) = match attached {
            Some(a) => {
                p["attachments"] = Value::Array(a.payload);
                (Arc::new(a.lines), Some(a.note))
            }
            None => (Arc::default(), None),
        };
        {
            let mut st = self.group.st();
            if st.fanouts.len() >= FANOUTS_MAX {
                return error(RoomError::RateLimited.code(), c);
            }
            st.fanouts.insert(
                gmid.clone(),
                Fanout {
                    device: device.to_owned(),
                    group_id: v.group_id.clone(),
                    text: body.s.clone(),
                    secret: m.secret,
                    command,
                    targets,
                    cwds,
                    at: mono(),
                    void: None,
                    attachments: lines,
                    attach_note,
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
                self.fail_delivery(live, &f.group_id, gmid, &t.agent_id, reason, None);
            }
            return;
        }
        let now = mono();
        let of = targets.len();
        let seq_now = self.log.progress().map_or(0, |p| p.seq);
        let (superseded, ready) = {
            let mut st = self.group.st();
            // A newer message to the room: the relay steps of older ones that have not had
            // their turn yet are cancelled (the one answering now finishes; design §6.1). A
            // single `@x` message and a raw one (a CLI command, a secret) are never cancelled:
            // they keep waiting (at most `MAX_WAITING_PER_FOLDER`).
            let mut gone = Vec::new();
            for cwd in &f.cwds {
                gone.extend(st.order.cancel_waiting(cwd, |w| {
                    w.item.group_id == f.group_id && matches!(w.item.mode, Mode::Relay { .. })
                }));
            }
            // The relay's transcript: the owner's message (a secret as a placeholder; a CLI
            // command not at all).
            if !f.command {
                let ids: Vec<String> = targets.iter().map(|t| t.agent_id.clone()).collect();
                let text = (!f.secret).then_some(f.text.as_str());
                st.transcript(&f.group_id).user_attached(
                    gmid,
                    &ids,
                    text,
                    f.attach_note.as_deref(),
                    seq_now,
                );
            }
            // The agents' talk (design §6.2) starts again with every owner message (a fresh
            // count); a secret or a CLI command has none. The earlier one, if running, is told
            // ended. Its waiting agent steps were cancelled above with its other relay steps;
            // those it made ready (holding their folder, not written) are taken here.
            st.talk_drop(&f.group_id);
            let ready = st.take_ready(|w| w.item.group_id == f.group_id);
            if !(f.secret || f.command) {
                let x = Exchange::new(gmid, &f.device, &f.text, of);
                st.exchanges.insert(f.group_id.clone(), x);
            }
            (gone, ready)
        };
        for w in superseded {
            self.fail_waiting(live, &w, GroupFail::Superseded, "failed");
            // It no longer waits (`waiting_for` goes).
            self.emit_agent(live, &w.item.group_id, &w.item.agent_id);
        }
        self.talk_drop_ready(live, ready, GroupFail::Superseded);
        let mut waiting_lanes = Vec::new();
        for (i, t) in targets.into_iter().enumerate() {
            let mode = if f.secret || f.command {
                Mode::Raw
            } else if of > 1 {
                Mode::Relay {
                    step: i + 1,
                    of,
                    depth: 0,
                }
            } else {
                Mode::Single
            };
            let d = Delivery {
                device: f.device.clone(),
                group_id: f.group_id.clone(),
                agent_id: t.agent_id.clone(),
                text: f.text.clone(),
                secret: f.secret,
                mode,
                by: None,
                ask: None,
                attachments: f.attachments.clone(),
            };
            // A raw delivery joins its lane's open turn at once (its lane's own queue keeps the
            // order); a relay step or a single `@x` message waits for that turn to end, so the
            // lane answers its current message fully first (design §6.1).
            let joins = mode == Mode::Raw;
            let Some((lane, cwd)) = t.lane else {
                let w = Waiting::new(String::new(), gmid.to_owned(), d, joins);
                self.fail_waiting(live, &w, t.fail, "failed");
                continue;
            };
            let w = Waiting::new(lane.clone(), gmid.to_owned(), d, joins);
            // At most `MAX_WAITING_PER_FOLDER` wait per folder (`offer` refuses more): one more
            // is this agent's `busy` (each waiting one holds the text, possibly for minutes).
            let offered = self.group.st().order.offer(&cwd, w, now);
            match offered {
                Offer::Go(w) => self.deliver(live, w),
                Offer::Waits => waiting_lanes.push(t.agent_id),
                Offer::Full(w) => self.fail_waiting(live, &w, GroupFail::Busy, "failed"),
            }
        }
        for a in waiting_lanes {
            self.emit_agent(live, &f.group_id, &a);
        }
        // The old talk's `ended`, and anything the deliveries above made ready.
        self.talk_flush(live);
    }

    /// Not committed: no agent gets it; the sender hears `history.unavailable`.
    pub(super) fn group_user_failed(&self, live: &Arc<Live>, gmid: &str) {
        if let Some(f) = self.group.st().fanouts.remove(gmid) {
            live.outbox
                .try_send_ai(&f.device, &error("history.unavailable", None));
        }
    }

    /// Write one delivery into its lane's queue (lease taken there, auto-acquired as for
    /// `message.send`). A refusal is this agent's failure only, and its folder goes on, unless
    /// it only joined the lane's open turn ([`Waiting::joined`]): that turn still holds the
    /// folder and is not this delivery's to end.
    fn deliver(&self, live: &Arc<Live>, w: Waiting<Delivery>) {
        self.deliver_as(live, w, false);
    }

    /// [`Self::deliver`]; `inject`: a "바로 전달" write ([`Self::participant_send_now`]),
    /// counted in `GroupSt::injecting` by the caller, never typed into any prompt on the screen
    /// (the lane's strict check).
    fn deliver_as(&self, live: &Arc<Live>, w: Waiting<Delivery>, inject: bool) {
        let w = &w;
        let (lane, gmid, item) = (&w.lane, &w.group_message_id, &w.item);
        let fail = |reason: GroupFail| {
            self.fail_waiting(live, w, reason, "failed");
            // A settle put off for this write happens now (nothing more will settle the lane).
            let settle_now = inject && self.group.st().injected(lane, false);
            if w.joined && !settle_now {
                return;
            }
            let (next, step) = {
                let mut st = self.group.st();
                // The lane let go of its folder: a relay step it was still answering ends too
                // (a turn that ended while this write was on its way: done).
                let reason = if w.joined { None } else { Some("failed") };
                let step = st.finish_turn(lane, reason);
                (st.order.release(lane, mono()), step)
            };
            if let Some(s) = step {
                self.emit_step(live, s);
            }
            for n in next {
                self.deliver(live, n);
            }
        };
        // Read again now (a folder wait can be minutes): the sender may have been revoked or
        // lost the right to message the group, the agent may be out (B6); the group's history
        // may have stopped recording (B9). Nothing is written to the lane then.
        if let Some(why) = self.delivery_refused(live, &item.group_id, &item.device, &item.agent_id)
        {
            return fail(why);
        }
        // A step an agent caused goes only in its talk, still running: not after a new owner
        // message, the owner's stop, a lock or a clear (design §6.2).
        if item.by.is_some() && !self.group.st().talk_open(&item.group_id, gmid) {
            return fail(GroupFail::Superseded);
        }
        let Some(h) = self.rooms.get(lane).filter(|h| h.phase() == Phase::Active) else {
            return fail(GroupFail::NotRunning);
        };
        let Some(mid) = new_id("msg-") else {
            return fail(GroupFail::NotRunning);
        };
        // Read before the group's mutex (a handle and that mutex are never held together).
        let generation = h.generation();
        // The text the lane gets, made now (design §6.1): the owner's, or framed with the
        // chain's earlier replies and what the agent has not seen.
        let made = self.relay_text(live, lane, gmid, item);
        // A step an agent caused is never the owner's text alone (no random source: no frame);
        // nor is a message with attachments (its block would be missing).
        if (item.ask.is_some() || !item.attachments.is_empty()) && made.is_none() {
            return fail(GroupFail::Invalid);
        }
        let text = made
            .as_ref()
            .map_or(item.text.as_str(), |m| m.built.text.as_str());
        let record = match item.mode {
            _ if item.secret => Record::Masked,
            Mode::Raw => Record::Skip,
            Mode::Single | Mode::Relay { .. } => Record::Text,
        };
        let step = match item.mode {
            Mode::Relay { step, of, depth } => Some((step, of, depth)),
            Mode::Raw | Mode::Single => None,
        };
        // Everything the lane's own events look for is in place before the write: a fast
        // `message.delivery{failed}` from its pump finds the message and the step. What it
        // replaces is put back should the write be refused.
        let (replaced, ended) = {
            let mut st = self.group.st();
            // A step still open on this lane ends first (never overwritten): an asked agent's
            // ends with nothing sent back, its asker's ask closes (design §6.2).
            let ended = if step.is_some() && st.on_turn.contains_key(lane) {
                st.end_turn(lane, Some("next"), false)
            } else {
                None
            };
            st.lane_msgs.insert(
                mid.clone(),
                LaneMsg {
                    group_message_id: gmid.clone(),
                    // The echo check compares with what the CLI got (the reply log too).
                    echo: (!item.secret).then(|| echo_tail(text)),
                    secret: item.secret,
                    record,
                    joined: w.joined,
                    by: item.by.clone(),
                    inject,
                },
            );
            st.lane_msg_order.push_back(mid.clone());
            while st.lane_msg_order.len() > LANE_MSGS_MAX {
                let Some(old) = st.lane_msg_order.pop_front() else {
                    break;
                };
                // A "바로 전달" write still on its way is kept until its `sent`/`failed` (its
                // count must come down: the lane would never settle otherwise).
                if st.lane_msgs.get(&old).is_some_and(|m| m.inject) {
                    st.lane_msg_order.push_back(old);
                    break;
                }
                st.lane_msgs.remove(&old);
            }
            let turn = st.turns.insert(lane.clone(), gmid.clone());
            let origin = st.turn_origins.insert(
                lane.clone(),
                TurnOrigin {
                    group_message_id: gmid.clone(),
                    // The schedule card's `originalText`: the owner's words only (none for a
                    // step another agent caused: the owner did not ask this agent then).
                    text: (!item.secret && item.by.is_none()).then(|| item.text.clone()),
                    generation,
                    record,
                },
            );
            // An ask's answer is what the asked agent prints from this write on: the
            // transcript's position now (not the ask's own entry: it may have printed for an
            // earlier step since).
            let after = st
                .transcripts
                .get(&item.group_id)
                .map_or(0, Transcript::last_n);
            let on_turn = step.map(|(step, of, depth)| {
                st.on_turn.insert(
                    lane.clone(),
                    OnTurn {
                        group_id: item.group_id.clone(),
                        gmid: gmid.clone(),
                        agent_id: item.agent_id.clone(),
                        step,
                        of,
                        by: item.by.clone(),
                        depth,
                        lane_message: mid.clone(),
                        asked_by: item
                            .ask
                            .as_ref()
                            .filter(|a| a.question.is_some())
                            .map(|a| (a.from.clone(), a.ask_n, after.max(a.ask_n))),
                    },
                )
            });
            ((turn, origin, on_turn), ended)
        };
        if let Some(s) = ended {
            self.emit_step(live, s);
        }
        // A relay step's turn starts with its write (before any `skipped` of it).
        if let Some((step, of, depth)) = step {
            let relayed = made.as_ref().map_or_else(
                || json!({"replies": [], "earlier": 0, "cut": false}),
                |m| {
                    json!({
                        "replies": m.built.replies,
                        "earlier": m.built.earlier,
                        "cut": m.built.cut,
                    })
                },
            );
            self.emit_step(
                live,
                StepOut {
                    group_id: item.group_id.clone(),
                    gmid: gmid.clone(),
                    agent_id: item.agent_id.clone(),
                    step,
                    of,
                    by: item.by.clone(),
                    depth,
                    state: "turn",
                    reason: None,
                    relayed: Some(relayed),
                },
            );
        }
        let sent = if inject {
            h.send_group_message_now(&item.device, &mid, text, item.secret)
        } else {
            h.send_group_message(&item.device, &mid, text, item.secret)
        };
        if let Err(e) = sent {
            {
                let mut st = self.group.st();
                st.lane_msgs.remove(&mid);
                let (turn, origin, on_turn) = replaced;
                // Only what is still this delivery's own is put back.
                if st.turns.get(lane) == Some(gmid) {
                    put_back(&mut st.turns, lane, turn);
                }
                if st
                    .turn_origins
                    .get(lane)
                    .is_some_and(|o| o.group_message_id == *gmid && o.generation == generation)
                {
                    put_back(&mut st.turn_origins, lane, origin);
                }
                if let Some(prev) = on_turn
                    && st.on_turn.get(lane).is_some_and(|t| t.lane_message == mid)
                {
                    put_back(&mut st.on_turn, lane, prev);
                }
            }
            return fail(reason_of(&e));
        }
        // An answer back is written: the asker's ask is closed, it may ask again (§6.2).
        if item.ask.as_ref().is_some_and(|a| a.question.is_none()) {
            self.group
                .st()
                .talk_answered(&item.group_id, gmid, &item.agent_id);
        }
        // Handed over: what it was given is seen (never given twice). Only a framed text or
        // one with nothing to relay counts: the owner's text alone because the context did not
        // fit (`cut`) gave it nothing, so it is still unseen. And only in the transcript the
        // text was made from: a wipe in between made a new one that it saw nothing of.
        if let Some(m) = made
            && (m.built.wrapped || !m.built.cut)
        {
            let mut st = self.group.st();
            if let Some(t) = st.transcripts.get_mut(&item.group_id)
                && t.epoch() == m.epoch
            {
                t.seen(&item.agent_id, m.upto_n, m.seq);
            }
        }
    }

    /// The text for `item`'s lane, made at its write (design §6.1, SEC-TALK-15/16). `None`: the
    /// owner's text as it is, nothing seen (a secret, a CLI command, no random source). The
    /// transcript is read under the group's mutex only; the names, the MCP switches and the
    /// redaction are read with no lock held.
    fn relay_text(&self, live: &Live, lane: &str, gmid: &str, item: &Delivery) -> Option<Made> {
        let step = match item.mode {
            Mode::Raw => return None,
            Mode::Single => None,
            Mode::Relay { step, of, .. } => Some((step, of)),
        };
        let nonce = relay_nonce()?;
        let view = self.view(live, &item.group_id);
        let names: HashMap<String, String> = view
            .as_ref()
            .map(|v| {
                v.agents
                    .iter()
                    .map(|(id, a)| (id.clone(), a.name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let name_of = |id: &str| names.get(id).cloned().unwrap_or_else(|| id.to_owned());
        let mcp = self.lane_reads_room(lane);
        let seq = self.log.progress().map_or(0, |p| p.seq);
        // A lane that may call `say_to` gets the hint line (design §6.2).
        let hint = view
            .as_ref()
            .and_then(|v| self.talk_hint(lane, v, gmid, &item.agent_id));
        let focus = match &item.ask {
            None => relay::Focus::None,
            Some(a) if a.question.is_some() => relay::Focus::Ask { n: a.ask_n },
            Some(a) => relay::Focus::Answer {
                by: &a.from,
                after: a.after,
            },
        };
        let snap = self
            .group
            .st()
            .transcript(&item.group_id)
            .snapshot_for(&item.agent_id, gmid, focus);
        let target = name_of(&item.agent_id);
        let redact = |s: &str| self.relay_redact(s);
        let built = relay::build(&relay::Build {
            nonce: &nonce,
            body: &item.text,
            target_name: &target,
            names: &name_of,
            step,
            snap: &snap,
            mcp,
            redact: &redact,
            hint: hint.as_deref(),
            ask: item.ask.as_ref().map(|a| relay::AskFrame {
                from: &a.from,
                question: a.question.as_deref(),
            }),
            attachments: &item.attachments,
        });
        Some(Made {
            built,
            upto_n: snap.upto_n,
            seq,
            epoch: snap.epoch,
        })
    }

    /// Whether `lane` can read its room itself: it was started with a live MCP token and the
    /// owner's `mcp_server` and `mcp_read` are on (then the relay points to `get_messages`).
    fn lane_reads_room(&self, lane: &str) -> bool {
        use bridge_rooms::features::Feature;
        let Some(w) = self.group.orch.get() else {
            return false;
        };
        w.gate().effective(Feature::McpServer)
            && w.gate().effective(Feature::McpRead)
            && self
                .rooms
                .mcp_cred()
                .is_some_and(|c| c.session_of(lane).is_some())
    }

    /// `text` as a relay may pass it on: live MCP tokens and completion codes replaced, as
    /// `get_messages` does (`mcp::backend`).
    fn relay_redact(&self, text: &str) -> String {
        let Some(w) = self.group.orch.get() else {
            return text.to_owned();
        };
        let text = w
            .registry
            .redact_live_tokens(text)
            .unwrap_or_else(|| text.to_owned());
        match w.slot.get().and_then(|o| o.redact_completion_codes(&text)) {
            Some(r) => r,
            None => text,
        }
    }

    /// Why a delivery from `device` to `agent` may not be written now (`None`: it may):
    /// the device is revoked (`revoked`); it lacks `room.write` or the group's `exec`, or the
    /// agent is no longer an enabled participant (`perm`); the group's history is locked
    /// (`history_unavailable`); the emergency lock (`emergency_locked`).
    fn delivery_refused(
        &self,
        live: &Live,
        group: &str,
        device: &str,
        agent: &str,
    ) -> Option<GroupFail> {
        if !live.backend.device_active(device) {
            return Some(GroupFail::Revoked);
        }
        if self.rooms.emergency() {
            return Some(GroupFail::EmergencyLocked);
        }
        // The room is gone (deleted meanwhile): its ACL is gone with it.
        if !live.backend.device_has(device, perm::ROOM_WRITE)
            || !self.group_allows(live, group, device, RoomPermission::Exec)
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
        if self.seq_state_blocked(group) {
            return Some(GroupFail::HistoryUnavailable);
        }
        None
    }

    /// `message.delivery{failed}` of one agent, stored under its chat room `group` (nothing
    /// when the room is gone). `by`: the agent that caused the step (design §6.2).
    fn fail_delivery(
        &self,
        live: &Arc<Live>,
        group: &str,
        gmid: &str,
        agent: &str,
        reason: GroupFail,
        by: Option<&str>,
    ) {
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": group,
            "groupMessageId": gmid,
            "agentId": agent,
            "state": "failed",
            "reason": reason.as_str(),
        });
        if let Some(b) = by {
            p["by"] = json!(b);
        }
        self.group_event(live, group, "message.delivery", p);
    }

    /// A group event of the chat room `group` through its sequencer (stored when the room
    /// is; nothing when the room is gone). Never waits for the sequencer's queue.
    fn group_event(&self, live: &Arc<Live>, group: &str, kind: &'static str, p: Value) {
        let Some(gid) = live
            .rooms
            .lock()
            .and_then(|g| g.ai_group(group).map(|e| e.record.room_id.clone()))
        else {
            return;
        };
        let persist = self.stored().contains(&gid);
        let item = seq::group_item(&gid, &gid, kind, p, persist, None);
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
        // Phone attachments: their own budgets, not the room frame budget (SEC-ATT-05).
        if frame.kind.starts_with("attach.") {
            return self.attach_command(live, rec, raw, frame, envelope_room, crid);
        }
        // The agent browser's live view (step 6): its own budget too (acks come with frames).
        if frame.kind.starts_with("browser.view.") || frame.kind.starts_with("browser.control.") {
            return self.browser_view_command(live, rec, raw, frame, envelope_room, crid);
        }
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
            "ai.projects.list" | "agent.icon" | "image.get" | "task.get" | "schedule.list"
            | "activity.watch" => {
                perm::ROOM_READ
            }
            _ => perm::ROOM_WRITE,
        };
        if !rec.has(device_perm) {
            return refuse(RoomError::PermDenied.code());
        }
        if frame.kind != "group.create" {
            // Every other command names a chat room; the device's rights are that room's.
            let Some(room) = payload_room.filter(|r| self.is_group_room(live, r)) else {
                return refuse(RoomError::PermDenied.code());
            };
            let acl = match frame.kind.as_str() {
                "ai.projects.list" | "agent.icon" | "image.get" | "task.get" | "schedule.list"
            | "activity.watch" => {
                    RoomPermission::View
                }
                "participant.start" | "participant.stop" => RoomPermission::Connect,
                _ => RoomPermission::Exec,
            };
            if !self.group_allows(live, room, &device, acl) {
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
            "participant.next" => match serde_json::from_value::<ParticipantNext>(p) {
                Ok(x) => match x.group_message_id.clone() {
                    Some(gmid) => self.participant_send_now(live, device, &x, &gmid, crid),
                    None => self.participant_next(
                        live,
                        device,
                        ParticipantLane {
                            room_id: x.room_id,
                            agent_id: x.agent_id,
                            project: x.project,
                        },
                        crid,
                    ),
                },
                Err(_) => invalid(),
            },
            "participant.limited" => match serde_json::from_value::<ParticipantLimited>(p) {
                Ok(x) => self.participant_limited(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "ai.projects.list" => match serde_json::from_value::<ProjectsList>(p) {
                Ok(x) => self.projects_list(live, x, crid),
                Err(_) => invalid(),
            },
            "agent.icon" => match serde_json::from_value::<AgentIcon>(p) {
                Ok(x) => self.agent_icon(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "image.get" => match serde_json::from_value::<crate::rooms::talk::ImageGet>(p) {
                Ok(x) => self.image_get(live, device, x, crid).await,
                Err(_) => invalid(),
            },
            "talk.stop_exchange" => {
                match serde_json::from_value::<crate::rooms::talk::StopExchange>(p) {
                    Ok(x) => self.talk_stop_exchange(live, device, &x.room_id, crid),
                    Err(_) => invalid(),
                }
            }
            // The lanes' tool-call lists from now on (PROTOCOL §12.2, `ai.activity.v1`).
            "activity.watch" => {
                match serde_json::from_value::<crate::rooms::talk::ActivityWatch>(p) {
                    Ok(x) => self.activity_watch(
                        live,
                        device,
                        &x.room_id,
                        x.browser.unwrap_or(false),
                        crid,
                    ),
                    Err(_) => invalid(),
                }
            }
            // PROTOCOL §13.1 (`room.not_implemented` without an orchestrator).
            k if orch_wire::is_task_command(k) => self.task_command(live, device, k, p, crid).await,
            // PROTOCOL §13.7: the answer to an agent's confirm card (`room.not_implemented`
            // before the orchestration wiring).
            k if orch_wire::is_confirm_command(k) => {
                self.confirm_command(live, device, p, crid).await
            }
            // PROTOCOL §13.9: the owner's answers about the agent browser's saved logins.
            k if orch_wire::is_browser_cred_command(k) => {
                self.browser_cred_command(live, device, k, p, crid).await
            }
            // PROTOCOL §13.6 (`room.not_implemented` without a scheduler).
            k if orch_wire::is_schedule_command(k) => {
                self.schedule_command(live, device, k, p, crid).await
            }
            _ => error(RoomError::NotImplemented.code(), c),
        }
    }

    /// The answer of a command that changed something: the chat room `group` as `device` sees
    /// it.
    fn group_reply(&self, live: &Live, group: &str, device: &str, crid: &str) -> ServerEvent {
        match self.group_state(live, group, device) {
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
        if self.rooms.emergency() {
            return error(AiError::EmergencyLocked.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // The room's folder is made below the PC's root: none set, no room.
        let settings = match store.settings().await {
            Ok(Some(s)) => s,
            Ok(None) => return error("ai.root_not_set", c),
            Err(_) => return error("store.unavailable", c),
        };
        // The room limits before a folder is made (the change checks them again).
        let full = live.rooms.lock().is_none_or(|g| {
            let (all, mine) = g.room_counts(device);
            all >= crate::rooms::MAX_ROOMS || mine >= crate::rooms::MAX_ROOMS_PER_DEVICE
        });
        if full {
            return error("room.limit", c);
        }
        let Some(room_id) = new_id("group-") else {
            return error(RoomError::Internal.code(), c);
        };
        // A root change from here on refuses this room (its folder would be below the old one).
        let epoch = self.group.root_epoch.load(Ordering::SeqCst);
        let made = {
            let (store, s) = (store.clone(), settings.clone());
            tokio::task::spawn_blocking(move || store.create_folder(&s)).await
        };
        let folder = match made {
            Ok(Ok(f)) => f,
            Ok(Err(code)) if code == "root_changed" || code == "root_forbidden" => {
                return error("ai.root_changed", c);
            }
            Ok(Err(_)) | Err(_) => return error("ai.folder_unavailable", c),
        };
        // The folder is empty and ours until the room is stored; any refusal removes it again.
        let roll_back = |folder: ChatFolderRecord| {
            let (store, s) = (store.clone(), settings.clone());
            async move {
                let removed =
                    tokio::task::spawn_blocking(move || store.remove_empty_folder(&s, &folder))
                        .await
                        .unwrap_or(false);
                if !removed {
                    tracing::warn!("a refused chat room's new folder could not be removed");
                }
            }
        };
        let now_root = store.settings().await;
        let same_root = matches!(
            &now_root,
            Ok(Some(s)) if s.revision == settings.revision
                && s.root_canonical == settings.root_canonical
        );
        if !same_root || self.group.root_epoch.load(Ordering::SeqCst) != epoch {
            roll_back(folder).await;
            return error("ai.root_changed", c);
        }
        let request = ChangeRequest::AiGroupCreate {
            device_id: device.to_owned(),
            room_id: room_id.clone(),
            name: x.name,
            folder: folder.clone(),
        };
        match live.backend.change(request).await {
            Ok(ChangeDone {
                outcome: ChangeOutcome::RoomCreated(id),
                ..
            }) if id == room_id => {
                // A new room: its relay transcript has every message from now on.
                let seq = self.log.progress().map_or(0, |p| p.seq);
                self.group
                    .st()
                    .transcripts
                    .insert(id.clone(), Transcript::new(true, seq));
                self.stored().insert(id);
                self.group_reply(live, &room_id, device, crid)
            }
            // Maybe stored: the folder stays (a stored room without its folder would be worse
            // than an empty folder nobody uses).
            Err(e @ ChangeError::SaveUnknown(_)) => error(change_code(&e), c),
            Ok(_) => error(RoomError::Internal.code(), c),
            Err(e) => {
                roll_back(folder).await;
                match e {
                    ChangeError::TooMany => error("room.limit", c),
                    e => error(change_code(&e), c),
                }
            }
        }
    }

    /// `manage` on the chat room `group`: its creator (there is no grant for it yet).
    fn manages(&self, live: &Live, group: &str, device: &str) -> bool {
        live.rooms.lock().is_some_and(|g| {
            g.ai_group(group).is_some_and(|e| {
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
        if !self.manages(live, &x.room_id, device) {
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
            return self.group_reply(live, &x.room_id, device, crid);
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
        self.emit_agent(live, &x.room_id, &x.profile_id);
        self.group_reply(live, &x.room_id, device, crid)
    }

    async fn group_remove(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: AgentRef,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !self.manages(live, &x.room_id, device) {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(store) = self.talk() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // Its lanes in this room end first (PROTOCOL §12.2).
        let mut lanes = Vec::new();
        if let Some(v) = self.view(live, &x.room_id) {
            for l in v.lanes.iter().filter(|l| l.agent == x.agent_id) {
                if let Some(h) = self.rooms.get(&l.id) {
                    let _ = h.stop();
                }
                lanes.push(l.id.clone());
            }
        }
        let row = ParticipantRecord::row_id_of(&x.room_id, &x.agent_id);
        let detail = format!("group={} profile={} op=remove", x.room_id, x.agent_id);
        match store.remove_participant(row, note(device, detail)).await {
            Ok(()) => {}
            Err(StoreFail::NotFound) => return error("agent.not_invited", c),
            Err(_) => return error("store.unavailable", c),
        }
        // Removed: every MCP token of its lanes in this room ends now, reads included; every
        // token of it when it is an enabled participant of no other room.
        if let Some(cred) = self.rooms.mcp_cred() {
            cred.revoke_rooms(&lanes);
        }
        self.group_refresh().await;
        let elsewhere = self
            .group
            .st()
            .participants
            .iter()
            .any(|p| p.enabled && p.profile_id == x.agent_id && p.group_id != x.room_id);
        if !elsewhere {
            self.revoke_agent_tokens(&x.agent_id);
        }
        let prefix = format!("{}/{}/", x.room_id, x.agent_id);
        self.group.st().shown.retain(|k, _| !k.starts_with(&prefix));
        self.group_reply(live, &x.room_id, device, crid)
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
        // SEC-PROF-11: a profile whose CLI only updated itself is approved again first, so this
        // start runs the new file instead of `profile.reapproval_required` or a failed identity
        // check. Only for an enabled participant (checked again below), and before the one-start
        // lock. The check runs on its own task, never cancelled; this start waits for it at most
        // `VENDOR_START_WAIT`. Nothing ends; anything else changes nothing.
        if self
            .member(&x.room_id, &x.agent_id)
            .is_some_and(|p| p.enabled)
        {
            let check = self
                .runtime
                .spawn(live.backend.exec_vendor_update(x.agent_id.clone()));
            let _ = tokio::time::timeout(VENDOR_START_WAIT, check).await;
        }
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
        let Some(settings) = self.group.st().settings.clone() else {
            return error("ai.root_not_set", c);
        };
        let Some(v) = self.view(live, &x.room_id) else {
            return error(RoomError::PermDenied.code(), c);
        };
        // Every lane of a room runs in the room's own folder (owner decision 2026-12-10): no
        // other project may be named. A room of an older store has none.
        if !project_is_folder(x.project.as_deref(), v.folder.as_ref()) {
            return error("ai.project_unknown", c);
        }
        let Some(folder) = v.folder.clone() else {
            return error("ai.folder_missing", c);
        };
        // The room's folder below the PC's saved root, checked now (never from the phone).
        let resolved = {
            let (store, s, f) = (store.clone(), settings.clone(), folder.clone());
            tokio::task::spawn_blocking(move || store.resolve_folder(&s, &f)).await
        };
        // The identity of what was checked goes with the folder: the launcher compares it when
        // it opens the folder right before the spawn (a folder swapped in meanwhile refuses).
        let (cwd, cwd_identity) = match resolved {
            Ok(Ok(r)) => (r.path, r.identity),
            // Gone, replaced or a link: never made again by itself (the owner deletes the room
            // or puts the folder back).
            Ok(Err(code)) if code == FOLDER_MISSING => return error("ai.folder_missing", c),
            // The root moved, or is a forbidden place now (`root_forbidden`: the PC owner must
            // set it again): both are `ai.root_changed` for the phone.
            Ok(Err(_)) | Err(_) => return error("ai.root_changed", c),
        };
        // Running lanes of every room at once (`MAX_RUNNING_LANES` is the Bridge's).
        let running = self.group_running_lanes(live);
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
            self.emit_agent(live, &x.room_id, &x.agent_id);
            return self.group_reply(live, &x.room_id, device, crid);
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
        // The argv the digest bound (G5 `launch_argv`), read now, and the agent's CLI for its
        // per-lane MCP config (`mcp_cred::lane_mcp_args`).
        let args = live.rooms.lock().and_then(|g| {
            g.exec.registry().startable(&x.agent_id).ok().and_then(|v| {
                let cli = crate::rooms::ai::mcp_cred::LaneCli::of_kind(&v.agent().adapter_kind);
                crate::rooms::exec::launch_argv(&v).map(|a| (a, cli))
            })
        });
        let Some((args, cli)) = args else {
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
        // Every lane may get a run token (only when MCP is in effect, listening and the profile
        // has `mcp:on`: `mcp_cred.rs`); its project is the room's folder name, so delegation
        // stays in the caller's room (`OrchEnv::room_of_project`). Rw is asked for; the issuer
        // gives rw only when the profile and the gates allow it.
        let launch = LaneLaunch {
            cwd,
            args,
            cwd_identity,
        };
        let started = self.rooms.start_lane_mcp(
            &lane,
            device,
            launch,
            crate::rooms::ai::mcp_cred::LaneMcpScope {
                agent_id: x.agent_id.clone(),
                project_id: folder.name.clone(),
                cli,
            },
        );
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
                self.emit_agent(live, &x.room_id, &x.agent_id);
                self.group_reply(live, &x.room_id, device, crid)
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

    /// The lanes of `agent` in the room `v` (all of them run in the room's folder).
    fn lanes_of(v: &View, agent: &str) -> Vec<LaneRec> {
        v.lanes
            .iter()
            .filter(|l| l.agent == agent)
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
        let Some(v) = self.view(live, &x.room_id) else {
            return error(RoomError::PermDenied.code(), Some(crid));
        };
        if !project_is_folder(x.project.as_deref(), v.folder.as_ref()) {
            return error("ai.project_unknown", Some(crid));
        }
        if self.member(&v.group_id, &x.agent_id).is_none() {
            return error("agent.not_invited", Some(crid));
        }
        for l in Self::lanes_of(&v, &x.agent_id) {
            if let Some(h) = self.rooms.get(&l.id)
                && h.phase().is_running()
            {
                let _ = h.stop();
            }
        }
        self.emit_agent(live, &x.room_id, &x.agent_id);
        self.group_reply(live, &x.room_id, device, crid)
    }

    /// `message.key {roomId:<room>, agentId, project?, key}`: one key to that agent's running
    /// lane in the room (the lease as for any input; the room's `exec`, checked by the caller).
    /// `project`, if given, must be the room's folder name.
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
        let Some(v) = self.view(live, &k.room_id) else {
            return error(RoomError::PermDenied.code(), c);
        };
        if !project_is_folder(k.project.as_deref(), v.folder.as_ref()) {
            return error("ai.project_unknown", c);
        }
        if self.member(&v.group_id, agent).is_none() {
            return error("agent.not_invited", c);
        }
        // Fail closed while a group event is not recorded (B9).
        if self.seq_state_blocked(&v.group_id) {
            return error("history.unavailable", c);
        }
        let lane = v.lanes.iter().find(|l| {
            l.agent == agent
                && self
                    .rooms
                    .get(&l.id)
                    .is_some_and(|h| h.phase() == Phase::Active)
        });
        let Some(h) = lane.and_then(|l| self.rooms.get(&l.id)) else {
            return error(AiError::IllegalState.code(), c);
        };
        match h.send_key(device, &k.key) {
            Ok(()) => self.group_reply(live, &k.room_id, device, crid),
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
        let Some(v) = self.view(live, &x.room_id) else {
            return error(RoomError::PermDenied.code(), Some(crid));
        };
        if !project_is_folder(x.project.as_deref(), v.folder.as_ref()) {
            return error("ai.project_unknown", Some(crid));
        }
        let lanes = Self::lanes_of(&v, &x.agent_id);
        let mut released = Vec::new();
        let mut steps = Vec::new();
        {
            let mut st = self.group.st();
            for l in &lanes {
                // The lane answering now is skipped: its reply so far goes on as partial.
                if let Some(holder) = st.order.waiting_for(&l.id).map(str::to_owned) {
                    steps.extend(st.finish_turn(&holder, Some("next")));
                }
                released.extend(st.order.next_for(&l.id, mono()));
            }
        }
        for s in steps {
            self.emit_step(live, s);
        }
        for w in released {
            let lane = w.lane.clone();
            self.deliver(live, w);
            self.emit_lane(live, &lane);
        }
        self.talk_flush(live);
        self.emit_agent(live, &x.room_id, &x.agent_id);
        self.group_reply(live, &x.room_id, device, crid)
    }

    /// `participant.next{groupMessageId}` ("바로 전달", 2026-12-17, `ai.sendnow.v1`): the owner's
    /// message `gmid` that waits in its folder for `agent` is written to that agent's lane now,
    /// mid-turn too (the CLI takes it at its next step). Only that message, once: it leaves the
    /// queue ([`FolderOrder::take_now`]). To a lane that holds the folder (busy with an earlier
    /// message) it joins the open turn, which goes on holding the folder until the lane settles
    /// (its write counts as one more open turn of the lane's estimate); to a lane that waits
    /// for another agent, that agent's turn is ended as for `participant.next` (`skipped{next}`)
    /// and this lane holds the folder. From the take until the write's `sent`/`failed` the
    /// lane's turn neither ends nor lets its folder go (`GroupSt::injecting`). A relay step
    /// written so ends the lane's open step (`skipped{next}`) and starts its own. Refused, with
    /// the message left waiting, while the lane shows a prompt or card
    /// (`ai.interaction_pending`), answers another agent's ask (`ai.agent_answering`), another
    /// principal holds its lease (a device, or a task run: `lease.not_held`), or any delivery
    /// check would refuse it now. At the write the lane refuses it, as a task run's input, if
    /// any prompt candidate is on the screen then (`message.delivery{failed,
    /// interaction_pending}`).
    fn participant_send_now(
        &self,
        live: &Arc<Live>,
        device: &str,
        x: &ParticipantNext,
        gmid: &str,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(v) = self.view(live, &x.room_id) else {
            return error(RoomError::PermDenied.code(), c);
        };
        if !project_is_folder(x.project.as_deref(), v.folder.as_ref()) {
            return error("ai.project_unknown", c);
        }
        if self.member(&v.group_id, &x.agent_id).is_none() {
            return error("agent.not_invited", c);
        }
        // The emergency lock first (its scrub fails what waits soon after).
        if self.rooms.emergency() {
            return error(AiError::EmergencyLocked.code(), c);
        }
        // The owner's own message only: never a step an agent caused (same group message id).
        let group = v.group_id.clone();
        let ours = |w: &Waiting<Delivery>| {
            w.group_message_id == gmid
                && w.item.group_id == group
                && w.item.by.is_none()
                && w.item.ask.is_none()
        };
        // Where it waits, and who sent it (its writes are that device's, as at any delivery).
        let found: Vec<(String, String)> = {
            let st = self.group.st();
            Self::lanes_of(&v, &x.agent_id)
                .iter()
                .filter_map(|l| {
                    st.order
                        .find_waiting(&l.id, ours)
                        .map(|(w, _)| (l.id.clone(), w.item.device.clone()))
                })
                .collect()
        };
        if found.is_empty() {
            return error("ai.not_waiting", c);
        }
        // Every check now, so that a refusal leaves it waiting (the write checks again).
        for (lane, sender) in &found {
            if let Some(why) = self.delivery_refused(live, &group, sender, &x.agent_id) {
                return error(send_now_code(why), c);
            }
            let Some(h) = self.rooms.get(lane).filter(|h| h.phase() == Phase::Active) else {
                return error(AiError::IllegalState.code(), c);
            };
            if h.emergency() {
                return error(AiError::EmergencyLocked.code(), c);
            }
            if h.input_locked() {
                return error(AiError::InputLocked.code(), c);
            }
            // SEC-PROC-12: never typed into a prompt that is shown (its card or the screen).
            if h.prompt_shown() {
                return error("ai.interaction_pending", c);
            }
            // A task run (a system principal) or another device holds the lane's input.
            if h.lease_holder().is_some_and(|holder| holder != *sender) {
                return error(AiError::LeaseNotHeld { holder: String::new() }.code(), c);
            }
        }
        let mut taken = Vec::new();
        let mut steps = Vec::new();
        let mut refused = None;
        {
            let mut st = self.group.st();
            for (lane, _) in &found {
                // A card came in between.
                if st.cards.values().any(|(l, _)| l == lane) {
                    refused = Some("ai.interaction_pending");
                    break;
                }
                // It answers another agent's ask (design §6.2): a write now would end that
                // step with nothing sent back. Refused; the message keeps waiting.
                if st.on_turn.get(lane).is_some_and(|t| t.asked_by.is_some()) {
                    refused = Some("ai.agent_answering");
                    break;
                }
            }
            if refused.is_none() {
                for (lane, _) in &found {
                    let Some(holder) = st
                        .order
                        .find_waiting(lane, ours)
                        .map(|(_, h)| h.map(str::to_owned))
                    else {
                        continue;
                    };
                    // Another agent answers now: its turn ends as for `participant.next`.
                    if let Some(h) = holder.filter(|h| h != lane) {
                        steps.extend(st.finish_turn(&h, Some("next")));
                    }
                    if let Some(w) = st.order.take_now(lane, ours, mono()) {
                        // Under the same lock as the take: the lane's turn neither ends nor
                        // lets the folder go until this write is `sent` or `failed`.
                        *st.injecting.entry(lane.clone()).or_default() += 1;
                        taken.push(w);
                    }
                }
            }
        }
        if let Some(code) = refused {
            return error(code, c);
        }
        if taken.is_empty() {
            // It went (released, superseded) in between.
            return error("ai.not_waiting", c);
        }
        #[cfg(test)]
        {
            let hook = self.group.st().send_now_hook.take();
            if let Some(h) = hook {
                h();
            }
        }
        for s in steps {
            self.emit_step(live, s);
        }
        for w in taken {
            self.deliver_as(live, w, true);
        }
        self.talk_flush(live);
        // Who waits for whom changed (the lane that let go, those behind it).
        for a in v.agents.keys() {
            self.emit_agent(live, &x.room_id, a);
        }
        self.group_reply(live, &x.room_id, device, crid)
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
        self.emit_agent(live, &x.room_id, &x.agent_id);
        self.group_reply(live, &x.room_id, device, crid)
    }

    /// `ai.projects.list`: the room's own folder name, its only project (owner decision
    /// 2026-12-10); empty for a room of an older store.
    fn projects_list(&self, live: &Live, x: ProjectsList, crid: &str) -> ServerEvent {
        let c = Some(crid);
        let Some(v) = self.view(live, &x.room_id) else {
            return error(RoomError::PermDenied.code(), c);
        };
        let projects: Vec<String> = v.folder.iter().map(|f| f.name.clone()).collect();
        ai_event(
            "ai.projects.list.result",
            &x.room_id,
            c,
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": x.room_id,
                "projects": projects,
                "truncated": false,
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

/// `browser.view.open`/`.close` per device per minute (`orch_wire::browser_view`).
#[derive(Debug, Default)]
pub(super) struct ViewBudget(Mutex<IconLimit>);

impl ViewBudget {
    fn allow(&self, device: &str, now: Instant) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow_up_to(device, now, orch_wire::VIEW_COMMANDS_PER_MINUTE)
    }
}
