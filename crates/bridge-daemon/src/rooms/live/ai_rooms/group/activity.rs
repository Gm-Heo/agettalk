//! The running work of each lane (`participant.activity`, PROTOCOL §12.3, 2026-12-14): the
//! current turn's tool calls its session log shows (`rooms::ai::reply::tools`), for the phone's
//! status row.
//!
//! * **Opt-in, per device**: only a device that sent `activity.watch{roomId}` for the chat room
//!   gets it (a phone that does not know the event closes its connection on it; the Bridge
//!   announces `ai.activity.v1`, a new phone asks after each `sync.complete`). Forgotten when the
//!   device's last WebSocket closes.
//! * **Same view ACL as the lane's messages**: each send goes to the watchers that are, now,
//!   viewers of the lane (its group's `view`, with `room.read`).
//! * **Memory only, bounded**: the last list per running lane (at most `MAX_ITEMS` calls), gone
//!   when the lane ends; never stored. The whole list goes each time (a dropped one is made good
//!   by the next) through the non-blocking outbox (a slow phone loses it, never slows a lane).
//! * Summaries get the relay's redaction too (live MCP tokens, completion codes).
//!
//! A leaf mutex: nothing else is taken under it, and it may be taken under the outbox's (a
//! device's last WebSocket closing). Sends are made outside it, so each lane's list carries a
//! revision: a sender looks again after sending and sends the newer list if there is one
//! ([`AiLive::activity_send`]), so the last one a device gets is the newest.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};

use super::super::{AiLive, ai_event, rfc3339_ms};
use crate::rooms::ai::reply::tools::{MAX_SUMMARY_CHARS, ToolItem};
use crate::rooms::live::Live;
use bridge_protocol::ServerEvent;
use bridge_rooms::wire;

/// The capability that says the Bridge sends `participant.activity` to a device that asks.
pub(crate) const ACTIVITY_CAPABILITY: &str = "ai.activity.v1";
/// (device, chat room) pairs remembered at once (the oldest are not dropped: a new one past the
/// cap is refused; a device's go when its last WebSocket closes).
const MAX_WATCHES: usize = 1024;
/// A summary after the relay's redaction (which may lengthen it).
const MAX_SENT_SUMMARY_BYTES: usize = 4 * MAX_SUMMARY_CHARS;

#[derive(Default)]
pub(crate) struct ActivitySt {
    /// Lane → (chat room, revision, the last `participant.activity` payload).
    lanes: HashMap<String, (String, u64, Value)>,
    /// (device, chat room) that asked.
    watch: HashSet<(String, String)>,
    /// (device, chat room) that also asked for `browser.state` (`browser:true`).
    browser: HashSet<(String, String)>,
    /// The last revision given (never reused, so a lane that ended and started again differs).
    rev: u64,
    /// **Tests only**: run once between reading a list and sending it.
    #[cfg(test)]
    before_send: Option<Box<dyn FnOnce() + Send>>,
}

impl AiLive {
    fn activity_st(&self) -> std::sync::MutexGuard<'_, ActivitySt> {
        self.group
            .activity
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// A lane's tool calls changed (`AiEvent::ToolActivity`): kept, and sent to the watchers of
    /// its chat room that may view it.
    pub(super) fn activity_note(
        &self,
        live: &Arc<Live>,
        lane: &str,
        group: &str,
        agent: &str,
        items: &[ToolItem],
        earlier: u32,
    ) {
        let list: Vec<Value> = items
            .iter()
            .map(|i| {
                let mut v = json!({
                    "id": i.id,
                    "tool": i.tool,
                    "state": i.state.as_str(),
                    "startedAt": rfc3339_ms(i.started_ms)
                        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned()),
                });
                if let Some(s) = &i.summary {
                    let s = self.relay_redact(s);
                    v["summary"] = json!(cap(&s, MAX_SENT_SUMMARY_BYTES));
                }
                if let Some(ms) = i.ms {
                    v["ms"] = json!(ms);
                }
                v
            })
            .collect();
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": group,
            "agentId": agent,
            "laneId": lane,
            "items": list,
        });
        if earlier > 0 {
            p["earlier"] = json!(earlier);
        }
        let devices: Vec<String> = {
            let mut st = self.activity_st();
            st.rev += 1;
            let rev = st.rev;
            st.lanes.insert(lane.to_owned(), (group.to_owned(), rev, p));
            st.watch
                .iter()
                .filter(|(_, g)| g == group)
                .map(|(d, _)| d.clone())
                .collect()
        };
        if !devices.is_empty() {
            self.activity_send(live, lane, group, &devices);
        }
    }

    /// Sends the lane's newest list to those of `devices` that are viewers of the lane now (its
    /// group's ACL, SEC-TALK-04, as for its messages), and again while a newer one came during
    /// the send (another sender's older copy may have gone out after its newer one).
    fn activity_send(&self, live: &Arc<Live>, lane: &str, group: &str, devices: &[String]) {
        let mut sent = 0;
        loop {
            let (rev, p) = match self.activity_st().lanes.get(lane) {
                Some((_, rev, p)) if *rev != sent => (*rev, p.clone()),
                _ => return,
            };
            #[cfg(test)]
            {
                let hook = self.activity_st().before_send.take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            let ev = ai_event("participant.activity", group, None, p);
            let viewers = self.viewers(live, lane, "");
            for d in devices.iter().filter(|d| viewers.contains(d)) {
                live.outbox.try_send_ai(d, &ev);
            }
            sent = rev;
        }
    }

    /// A lane ended: its list goes (a new start begins with none).
    pub(super) fn activity_lane_ended(&self, lane: &str) {
        self.activity_st().lanes.remove(lane);
    }

    /// The device's last WebSocket closed: what it asked for is forgotten.
    pub(crate) fn activity_device_gone(&self, device: &str) {
        let mut st = self.activity_st();
        st.watch.retain(|(d, _)| d != device);
        st.browser.retain(|(d, _)| d != device);
    }

    /// The devices that asked for `browser.state` of `group` (`activity.watch{…,
    /// browser:true}`; the live view checks their rights before each send).
    pub(in crate::rooms::live) fn activity_browser_watchers(&self, group: &str) -> Vec<String> {
        self.activity_st()
            .browser
            .iter()
            .filter(|(_, g)| g == group)
            .map(|(d, _)| d.clone())
            .collect()
    }

    /// `activity.watch{roomId, browser?}` (the command's checks are done: `room.read`, the
    /// room's `view`): `device` gets the room's lanes' lists from now on, and each current one
    /// at once; with `browser:true` also each agent's `browser.state` (the agent browser's live
    /// view, step 6). Answered with the room's `room.state`.
    pub(super) fn activity_watch(
        &self,
        live: &Arc<Live>,
        device: &str,
        group: &str,
        browser: bool,
        crid: &str,
    ) -> ServerEvent {
        let now: Vec<String> = {
            let mut st = self.activity_st();
            let key = (device.to_owned(), group.to_owned());
            if !st.watch.contains(&key) && st.watch.len() < MAX_WATCHES {
                st.watch.insert(key.clone());
            }
            if browser && !st.browser.contains(&key) && st.browser.len() < MAX_WATCHES {
                st.browser.insert(key);
            }
            st.lanes
                .iter()
                .filter(|(_, (g, _, _))| g == group)
                .map(|(l, _)| l.clone())
                .collect()
        };
        let devices = [device.to_owned()];
        for lane in now {
            self.activity_send(live, &lane, group, &devices);
        }
        if browser {
            self.browser_states_to(live, device, group);
        }
        self.group_reply(live, group, device, crid)
    }

    /// **Tests only**: `hook` runs before the next send, after its list was read.
    #[cfg(test)]
    pub(crate) fn activity_before_send_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        self.activity_st().before_send = Some(Box::new(hook));
    }

    /// **Tests only**: whether `device` watches `group`.
    #[cfg(test)]
    pub(crate) fn activity_watching_for_test(&self, device: &str, group: &str) -> bool {
        self.activity_st()
            .watch
            .contains(&(device.to_owned(), group.to_owned()))
    }
}

/// At most `max` bytes of `s`, on a character boundary.
fn cap(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
