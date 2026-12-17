//! The agent browser's live view in the AI group (design `agent-browser.md` step 6, PROTOCOL
//! §13.10): the rooms' [`ViewPort`] of `crate::browser::live`, and the phone's
//! `browser.view.*` commands.
//!
//! * **Rights**: `room.read` and the chat room's `view` (a lane's rights are its room's), read
//!   again for every frame and state sent; the feature `browser_live_view` in effect.
//! * **Opt-in**: `browser.state` only to a device that asked (`activity.watch{…, browser:true}`,
//!   only sent by a phone that saw `browser.view.v1`), frames only to the device that opened the
//!   view. An old phone never gets either.
//! * The phone names the agent (`agentId`), never a lane: the view shows the room's browser
//!   context (one per room, shared by its agents) once that agent used it.
//! * Its own budget (not the room frame budget): `open`/`close` [`VIEW_COMMANDS_PER_MINUTE`]
//!   per device; `ack` is limited by the hub and not remembered for duplicates.
//! * **Remote control** (`browser.control.start|end|input`, capability `browser.control.v1`):
//!   the same rights as the view (owner decision 2026-12-17: no permission of its own), on the
//!   context the device's open view shows. `start`/`end` share the view budget; `input` has the
//!   hub's limit, gets no answer and is not remembered for duplicates; its text is never logged.
//!   Start and end are audited (`browserRemoteControl`, ids only).

use std::sync::{Arc, Weak};
use std::time::Instant;

use bridge_protocol::messages::{
    BrowserControlInput, BrowserViewAck, BrowserViewRef, MAX_CONTROL_TEXT_CHARS,
};
use bridge_storage::{AuditEvent, AuditNote};
use zeroize::Zeroizing;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::features::Feature;
use bridge_security::registry::{DeviceRecord, perm};

use super::*;
use crate::browser::engine::{ControlInput, ControlKey};
use crate::browser::live::{
    CONTROL_CAPABILITY, CONTROL_EVENT, FRAME_EVENT, STATE_EVENT, VIEW_CAPABILITY, ViewPort,
    control_payload,
};

/// `browser.view.open` and `.close` per device per minute.
pub(crate) const VIEW_COMMANDS_PER_MINUTE: usize = 60;

/// The chat room of a lane (the agent browser keeps one context per chat room).
pub(crate) fn group_of_lane(live: &Weak<Live>, lane: &str) -> Option<String> {
    let l = live.upgrade()?;
    let g = l.rooms.lock()?;
    g.ai_rooms.get(lane)?.record.group_id.clone()
}

/// The rooms' side of the hub.
pub(crate) struct GroupViewPort {
    pub(crate) live: Weak<Live>,
}

impl ViewPort for GroupViewPort {
    fn enabled(&self) -> bool {
        self.live.upgrade().is_some_and(|l| {
            !l.backend.emergency_locked() && l.orch_wire().is_some_and(|w| w.live_view_on())
        })
    }

    fn may_view(&self, device: &str, group: &str) -> bool {
        let Some((l, ai)) = ctx(&self.live) else {
            return false;
        };
        l.backend.device_active(device)
            && l.backend.device_has(device, perm::ROOM_READ)
            && ai.group_allows(&l, group, device, RoomPermission::View)
    }

    fn state_watchers(&self, group: &str) -> Vec<String> {
        let Some((_, ai)) = ctx(&self.live) else {
            return Vec::new();
        };
        ai.activity_browser_watchers(group)
            .into_iter()
            .filter(|d| self.may_view(d, group))
            .collect()
    }

    fn send(&self, device: &str, kind: &'static str, group: &str, payload: Value) -> bool {
        let Some(l) = self.live.upgrade() else {
            return false;
        };
        debug_assert!(kind == STATE_EVENT || kind == FRAME_EVENT || kind == CONTROL_EVENT);
        l.outbox
            .try_send_volatile(device, &ai_event(kind, group, None, payload))
    }

    fn online(&self, device: &str) -> bool {
        self.live
            .upgrade()
            .is_some_and(|l| l.outbox.has_socket(device))
    }

    /// `browserRemoteControl room= agent= change=started|ended [reason=]`, the device's id:
    /// ids and fixed words only, never an input.
    fn control_changed(&self, device: &str, group: &str, agent: &str, started: bool, reason: &str) {
        let Some((l, ai)) = ctx(&self.live) else {
            return;
        };
        let Some(store) = l.orch_wire().and_then(|w| w.site_store.clone()) else {
            return;
        };
        let mut detail = format!(
            "room={group} agent={agent} change={}",
            if started { "started" } else { "ended" }
        );
        if !started {
            detail.push_str(&format!(" reason={reason}"));
        }
        let event = AuditEvent::BrowserRemoteControl;
        let n = AuditNote {
            at: time::OffsetDateTime::now_utc(),
            event,
            device_id: Some(device.to_owned()),
            detail: bridge_storage::check_event_detail(event, Some(&detail)).then_some(detail),
        };
        ai.runtime.spawn(async move {
            store.audit(n).await;
        });
    }
}

/// The desktop VM's live view (`crate::desktop`): the rooms' rights and outbox as for the
/// browser, its own switch (`desktop_live_view`), and no `browser.state` to watchers (only to a
/// device with its view open, so an old phone never gets the pseudo agent).
pub(crate) struct DesktopViewPort {
    pub(crate) live: Weak<Live>,
}

impl DesktopViewPort {
    fn rooms(&self) -> GroupViewPort {
        GroupViewPort {
            live: self.live.clone(),
        }
    }
}

impl ViewPort for DesktopViewPort {
    fn enabled(&self) -> bool {
        self.live.upgrade().is_some_and(|l| {
            !l.backend.emergency_locked() && l.orch_wire().is_some_and(|w| w.desktop_view_on())
        })
    }

    fn may_view(&self, device: &str, group: &str) -> bool {
        self.rooms().may_view(device, group)
    }

    fn state_watchers(&self, _group: &str) -> Vec<String> {
        Vec::new()
    }

    fn send(&self, device: &str, kind: &'static str, group: &str, payload: Value) -> bool {
        self.rooms().send(device, kind, group, payload)
    }

    fn online(&self, device: &str) -> bool {
        self.rooms().online(device)
    }

    fn control_changed(&self, device: &str, group: &str, agent: &str, started: bool, reason: &str) {
        self.rooms()
            .control_changed(device, group, agent, started, reason);
    }
}

/// A `browser.control.input` as the engine takes it; `None`: not well formed (points are
/// fractions 0..=1 of the frame, scroll deltas within ±5 views, text 1..=1000 characters with no
/// control character, the three keys only; no field of another kind).
fn control_input_of(x: BrowserControlInput) -> Option<ControlInput> {
    let frac = |v: Option<f64>| v.filter(|v| v.is_finite() && (0.0..=1.0).contains(v));
    let delta = |v: Option<f64>| v.filter(|v| v.is_finite() && (-5.0..=5.0).contains(v));
    let BrowserControlInput {
        kind,
        x,
        y,
        dx,
        dy,
        text,
        key,
        ..
    } = x;
    let no_point = x.is_none() && y.is_none();
    let no_delta = dx.is_none() && dy.is_none();
    match kind.as_str() {
        "tap" if no_delta && text.is_none() && key.is_none() => Some(ControlInput::Tap {
            x: frac(x)?,
            y: frac(y)?,
        }),
        "scroll" if text.is_none() && key.is_none() => Some(ControlInput::Scroll {
            x: frac(x)?,
            y: frac(y)?,
            dx: delta(dx.or(Some(0.0)))?,
            dy: delta(dy.or(Some(0.0)))?,
        }),
        "text" if no_point && no_delta && key.is_none() => {
            let t = Zeroizing::new(text?);
            let n = t.chars().count();
            let clean = !t.chars().any(char::is_control);
            (n > 0 && n <= MAX_CONTROL_TEXT_CHARS && clean).then_some(ControlInput::Text(t))
        }
        "key" if no_point && no_delta && text.is_none() => match key?.as_str() {
            "Enter" => Some(ControlInput::Key(ControlKey::Enter)),
            "Backspace" => Some(ControlInput::Key(ControlKey::Backspace)),
            "Tab" => Some(ControlInput::Key(ControlKey::Tab)),
            _ => None,
        },
        _ => None,
    }
}

impl OrchWire {
    /// The agent browser, when its build gate is on.
    pub(crate) fn browser(&self) -> Option<&Arc<BrowserManager>> {
        self.browser.as_ref()
    }

    /// `browser_live_view` is in effect.
    pub(crate) fn live_view_on(&self) -> bool {
        #[cfg(test)]
        if self.live_view_forced.load(Ordering::SeqCst) {
            return true;
        }
        self.gate.effective(Feature::BrowserLiveView)
    }

    /// The agent desktop VM, when its build gate is on.
    pub(crate) fn desktop(&self) -> Option<&Arc<crate::desktop::DesktopManager>> {
        self.desktop.as_ref()
    }

    /// `desktop_live_view` is in effect.
    pub(crate) fn desktop_view_on(&self) -> bool {
        #[cfg(test)]
        if self.live_view_forced.load(Ordering::SeqCst) {
            return true;
        }
        self.gate.effective(Feature::DesktopLiveView)
    }

    /// **Tests only**: the live view counts as in effect (`on`) whatever its gates.
    #[cfg(test)]
    pub(crate) fn force_live_view_for_test(&self, on: bool) {
        self.live_view_forced.store(on, Ordering::SeqCst);
    }

    /// `hello.capabilities` of the agent browser: `browser.view.v1` while the live view is in
    /// effect, with `browser.control.v1` (remote control of a viewed page; owner decision
    /// 2026-12-17: whoever may view may control, no switch or permission of its own).
    /// `browser.credential.v1` is not announced any more (owner decision 2026-12-17: a fill needs
    /// no phone approval), so a phone never shows the approval card or list.
    pub(crate) fn browser_capabilities(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        if self.browser.is_some() && self.live_view_on() {
            caps.push(VIEW_CAPABILITY);
            caps.push(CONTROL_CAPABILITY);
        }
        // The desktop VM's view and control use the same events (pseudo agent `desktop-vm`).
        if self.desktop.is_some() && self.desktop_view_on() {
            caps.push(crate::desktop::VIEW_CAPABILITY);
            if !caps.contains(&VIEW_CAPABILITY) {
                caps.push(VIEW_CAPABILITY);
                caps.push(CONTROL_CAPABILITY);
            }
        }
        caps
    }
}

impl AiLive {
    /// See [`OrchWire::browser_capabilities`] (nothing before `enable_orchestration`).
    pub(in crate::rooms::live) fn browser_capabilities(&self) -> Vec<&'static str> {
        self.group
            .orch
            .get()
            .map_or_else(Vec::new, |w| w.browser_capabilities())
    }

    fn view_hub(&self) -> Option<Arc<crate::browser::live::LiveHub>> {
        Some(self.group.orch.get()?.browser()?.live_hub().clone())
    }

    /// The device's last WebSocket closed: its view ends. On a task: called under the outbox's
    /// mutex, and the hub reads the switches and stops screencasts.
    pub(in crate::rooms::live) fn browser_view_device_gone(&self, device: &str) {
        if let Some(h) = self.view_hub() {
            let d = device.to_owned();
            self.runtime.spawn(async move { h.device_gone(&d) });
        }
        if let Some(m) = self.group.orch.get().and_then(|w| w.desktop().cloned()) {
            let d = device.to_owned();
            self.runtime.spawn(async move { m.device_gone(&d) });
        }
    }

    /// After `activity.watch{…, browser:true}`: the current `browser.state` of each agent of
    /// the room that has a browser, to `device` (a viewer of the room, checked by the caller).
    pub(in crate::rooms::live) fn browser_states_to(&self, live: &Live, device: &str, group: &str) {
        let Some(h) = self.view_hub() else {
            return;
        };
        if !self.group.orch.get().is_some_and(|w| w.live_view_on()) {
            return;
        }
        for p in h.states_for(group) {
            live.outbox
                .try_send_volatile(device, &ai_event(STATE_EVENT, group, None, p));
        }
    }

    /// `browser.view.open|close|ack {roomId, agentId[, frameId]}` (PROTOCOL §13.10). Its own
    /// budget (never the room frame budget); `ack` gets no answer.
    pub(in crate::rooms::live) fn browser_view_command(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        frame: bridge_protocol::GroupFrame,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Result<super::super::seq::AiStream, Box<ServerEvent>> {
        let c = Some(crid);
        let refuse = |code: &str| Err(Box::new(error(code, c)));
        let device = rec.device_id.as_str();
        let kind = frame.kind.as_str();
        if !bridge_protocol::messages::BROWSER_VIEW_COMMAND_TYPES.contains(&kind)
            && !bridge_protocol::messages::BROWSER_CONTROL_COMMAND_TYPES.contains(&kind)
        {
            return refuse(RoomError::NotImplemented.code());
        }
        let ack = kind == "browser.view.ack";
        let input = kind == "browser.control.input";
        // Acks and inputs have the hub's own per-second limits.
        if !ack && !input && !self.group.view_budget.allow(device, Instant::now()) {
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
        if !rec.has(perm::ROOM_READ) {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(room) = payload_room.filter(|r| self.is_group_room(live, r)) else {
            return refuse(RoomError::PermDenied.code());
        };
        if !self.group_allows(live, room, device, RoomPermission::View) {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(w) = self.group.orch.get() else {
            return refuse(RoomError::NotImplemented.code());
        };
        // The desktop VM (pseudo agent `desktop-vm`): its own hub, switch and control.
        if frame.payload.get("agentId").and_then(Value::as_str) == Some(crate::desktop::VIEW_AGENT) {
            let Some(m) = w.desktop().cloned() else {
                return refuse(RoomError::NotImplemented.code());
            };
            if !w.desktop_view_on() {
                return refuse("feature.disabled");
            }
            if live.backend.emergency_locked() {
                return refuse("emergency.locked");
            }
            let room = room.to_owned();
            return desktop_view_command(&m, device, &room, kind, frame.payload, c);
        }
        let Some(hub) = w.browser().map(|b| b.live_hub().clone()) else {
            return refuse(RoomError::NotImplemented.code());
        };
        if !w.live_view_on() {
            return refuse("feature.disabled");
        }
        if live.backend.emergency_locked() {
            return refuse("emergency.locked");
        }
        let room = room.to_owned();
        let (tx, rx) = mpsc::channel(1);
        if ack {
            let Ok(x) = serde_json::from_value::<BrowserViewAck>(frame.payload) else {
                return refuse(RoomError::Invalid.code());
            };
            hub.ack(device, &room, &x.agent_id, x.frame_id);
            drop(tx);
            return Ok(super::super::seq::AiStream { events: rx });
        }
        if input {
            // Never logged: the text may be a password.
            let Ok(x) = serde_json::from_value::<BrowserControlInput>(frame.payload) else {
                return refuse(RoomError::Invalid.code());
            };
            if bridge_protocol::validate::check_id(&x.agent_id).is_err() {
                return refuse(RoomError::Invalid.code());
            }
            let agent = x.agent_id.clone();
            let Some(i) = control_input_of(x) else {
                return refuse(RoomError::Invalid.code());
            };
            if let Err(code) = hub.control_input(device, &room, &agent, i) {
                return refuse(code);
            }
            // No answer: the next frames show what it did.
            drop(tx);
            return Ok(super::super::seq::AiStream { events: rx });
        }
        let Ok(x) = serde_json::from_value::<BrowserViewRef>(frame.payload) else {
            return refuse(RoomError::Invalid.code());
        };
        if bridge_protocol::validate::check_id(&x.agent_id).is_err() {
            return refuse(RoomError::Invalid.code());
        }
        // A member of the room only (the agent need not have a browser now).
        if self.member(&room, &x.agent_id).is_none() {
            return refuse("agent.not_invited");
        }
        if kind == "browser.control.start" {
            let Some(m) = w.browser() else {
                return refuse(RoomError::NotImplemented.code());
            };
            if let Err(code) = m.control_start(device, &room, &x.agent_id) {
                return refuse(code);
            }
            let p = control_payload(&room, &x.agent_id, true, None, None);
            let _ = tx.try_send(ai_event(CONTROL_EVENT, &room, c, p));
            return Ok(super::super::seq::AiStream { events: rx });
        }
        if kind == "browser.control.end" {
            let p = hub.control_end(device, &room, &x.agent_id);
            let _ = tx.try_send(ai_event(CONTROL_EVENT, &room, c, p));
            return Ok(super::super::seq::AiStream { events: rx });
        }
        let p = if kind == "browser.view.open" {
            match hub.open(device, &room, &x.agent_id) {
                Some(p) => p,
                None => return refuse("room.limit"),
            }
        } else {
            hub.close(device, &room, &x.agent_id)
        };
        let _ = tx.try_send(ai_event(STATE_EVENT, &room, c, p));
        Ok(super::super::seq::AiStream { events: rx })
    }
}

/// `browser.view.*` and `browser.control.*` on the desktop VM's pseudo agent (the caller checked
/// the room's rights, the switch and the lock). The view shows the room's desktop context, made
/// on the first open.
fn desktop_view_command(
    m: &Arc<crate::desktop::DesktopManager>,
    device: &str,
    room: &str,
    kind: &str,
    payload: Value,
    c: Option<&str>,
) -> Result<super::super::seq::AiStream, Box<ServerEvent>> {
    use crate::desktop::VIEW_AGENT;
    let refuse = |code: &str| Err(Box::new(error(code, c)));
    let hub = m.live_hub().clone();
    let (tx, rx) = mpsc::channel(1);
    match kind {
        "browser.view.ack" => {
            let Ok(x) = serde_json::from_value::<BrowserViewAck>(payload) else {
                return refuse(RoomError::Invalid.code());
            };
            hub.ack(device, room, VIEW_AGENT, x.frame_id);
        }
        "browser.control.input" => {
            // Never logged: the text may be a code the owner types.
            let Ok(x) = serde_json::from_value::<BrowserControlInput>(payload) else {
                return refuse(RoomError::Invalid.code());
            };
            let Some(i) = control_input_of(x) else {
                return refuse(RoomError::Invalid.code());
            };
            if let Err(code) = hub.control_input(device, room, VIEW_AGENT, i) {
                return refuse(code);
            }
        }
        _ => {
            if serde_json::from_value::<BrowserViewRef>(payload).is_err() {
                return refuse(RoomError::Invalid.code());
            }
            let (event, p) = match kind {
                "browser.view.open" => {
                    m.ensure_room(room);
                    match hub.open(device, room, VIEW_AGENT) {
                        Some(p) => (STATE_EVENT, p),
                        None => return refuse("room.limit"),
                    }
                }
                "browser.view.close" => (STATE_EVENT, hub.close(device, room, VIEW_AGENT)),
                "browser.control.start" => {
                    if let Err(code) = m.control_start(device, room) {
                        return refuse(code);
                    }
                    (CONTROL_EVENT, control_payload(room, VIEW_AGENT, true, None, None))
                }
                "browser.control.end" => {
                    (CONTROL_EVENT, hub.control_end(device, room, VIEW_AGENT))
                }
                _ => return refuse(RoomError::NotImplemented.code()),
            };
            let _ = tx.try_send(ai_event(event, room, c, p));
        }
    }
    Ok(super::super::seq::AiStream { events: rx })
}
