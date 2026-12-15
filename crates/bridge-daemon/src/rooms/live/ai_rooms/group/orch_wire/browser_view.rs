//! The agent browser's live view in the AI group (design `agent-browser.md` step 6, PROTOCOL
//! §13.10): the rooms' [`ViewPort`] of `crate::browser::live`, and the phone's
//! `browser.view.*` commands.
//!
//! * **Rights**: `room.read` and the chat room's `view` (a lane's rights are its room's), read
//!   again for every frame and state sent; the feature `browser_live_view` in effect.
//! * **Opt-in**: `browser.state` only to a device that asked (`activity.watch{…, browser:true}`,
//!   only sent by a phone that saw `browser.view.v1`), frames only to the device that opened the
//!   view. An old phone never gets either.
//! * The phone names the agent (`agentId`), never a lane: the view shows that agent's newest
//!   browser context in the room.
//! * Its own budget (not the room frame budget): `open`/`close` [`VIEW_COMMANDS_PER_MINUTE`]
//!   per device; `ack` is limited by the hub and not remembered for duplicates.

use std::sync::{Arc, Weak};
use std::time::Instant;

use bridge_protocol::messages::{BrowserViewAck, BrowserViewRef};
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::features::Feature;
use bridge_security::registry::{DeviceRecord, perm};

use super::*;
use crate::browser::live::{FRAME_EVENT, STATE_EVENT, VIEW_CAPABILITY, ViewPort};

/// `browser.view.open` and `.close` per device per minute.
pub(crate) const VIEW_COMMANDS_PER_MINUTE: usize = 60;

/// Announced while the saved-login fill is in effect (the phone turns its card on with it).
pub(crate) const CREDENTIAL_CAPABILITY: &str = "browser.credential.v1";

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

    fn group_of(&self, lane: &str) -> Option<String> {
        let l = self.live.upgrade()?;
        let g = l.rooms.lock()?;
        g.ai_rooms.get(lane)?.record.group_id.clone()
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
        debug_assert!(kind == STATE_EVENT || kind == FRAME_EVENT);
        l.outbox
            .try_send_volatile(device, &ai_event(kind, group, None, payload))
    }

    fn online(&self, device: &str) -> bool {
        self.live
            .upgrade()
            .is_some_and(|l| l.outbox.has_socket(device))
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

    /// **Tests only**: the live view counts as in effect (`on`) whatever its gates.
    #[cfg(test)]
    pub(crate) fn force_live_view_for_test(&self, on: bool) {
        self.live_view_forced.store(on, Ordering::SeqCst);
    }

    /// `hello.capabilities` of the agent browser: `browser.view.v1` while the live view is in
    /// effect, `browser.credential.v1` while the saved-login fill is.
    pub(crate) fn browser_capabilities(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        if self.browser.is_some() {
            if self.live_view_on() {
                caps.push(VIEW_CAPABILITY);
            }
            if self.gate.effective(Feature::BrowserCredentials) && self.site_store.is_some() {
                caps.push(CREDENTIAL_CAPABILITY);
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
        if !bridge_protocol::messages::BROWSER_VIEW_COMMAND_TYPES.contains(&kind) {
            return refuse(RoomError::NotImplemented.code());
        }
        let ack = kind == "browser.view.ack";
        if !ack && !self.group.view_budget.allow(device, Instant::now()) {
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
