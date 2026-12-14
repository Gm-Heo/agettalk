//! The input queue of one AI room (design §4.2, SEC-PROC-04). Pure.
//!
//! In arrival order, at most [`QUEUE_MAX_ITEMS`] items and [`QUEUE_MAX_BYTES`] in total; more is
//! `room.busy`. Items hold what was asked for, not bytes: text and keys become bytes only when
//! they are written, with the child's terminal modes of that moment (bracketed paste,
//! application cursor).

use std::collections::VecDeque;
use std::sync::Arc;

use super::types::AiError;
use crate::orch::locks::FenceCheck;
use crate::orch::principal::Principal;

pub const QUEUE_MAX_ITEMS: usize = 16;
pub const QUEUE_MAX_BYTES: usize = 256 * 1024;

/// The task a system input belongs to (`ai-talk-orchestration.md` §5): its guard is asked again
/// under the room lock right before the write, and a stale fence (or a cancelled run) fails the
/// item (`stale`) instead of writing it.
#[derive(Clone)]
pub struct TaskWrite {
    pub task_id: String,
    pub guard: Arc<dyn FenceCheck>,
}

impl PartialEq for TaskWrite {
    fn eq(&self, other: &Self) -> bool {
        self.task_id == other.task_id && Arc::ptr_eq(&self.guard, &other.guard)
    }
}

impl Eq for TaskWrite {}

impl std::fmt::Debug for TaskWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskWrite")
            .field("task_id", &self.task_id)
            .finish_non_exhaustive()
    }
}

/// One waiting input. Every item carries the principal that queued it (the lease holder of that
/// moment): when the lease leaves that principal, its waiting items fail (`lease_lost`).
#[derive(Clone, PartialEq, Eq)]
pub enum InputItem {
    UserText {
        principal: Principal,
        message_id: String,
        text: String,
        /// `message.send{secret}`: never shown in `Debug`, and the screen rows that change after
        /// it is written are masked for a while (`actor.rs`, minimal until S8).
        secret: bool,
        /// A task run's input (a system principal's); `None` for a device's message.
        task: Option<TaskWrite>,
    },
    Key {
        principal: Principal,
        name: String,
    },
    /// Bytes of an interaction reply. Never the phone's own bytes: typed text made safe by
    /// the server, or (`answer`) the server-owned bytes of a verified answer to a detected prompt
    /// (S9), written only while that prompt is still the one shown.
    InteractionReply {
        principal: Principal,
        request_id: String,
        bytes: Vec<u8>,
        answer: bool,
    },
}

/// The text of a secret is never printed; nor are reply bytes (they may hold typed text).
impl std::fmt::Debug for InputItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputItem::UserText {
                principal,
                message_id,
                text,
                secret,
                task,
            } => {
                let mut d = f.debug_struct("UserText");
                d.field("principal", principal)
                    .field("message_id", message_id);
                if *secret {
                    d.field("text", &format_args!("<secret, {} bytes>", text.len()));
                } else {
                    d.field("text", text);
                }
                d.field("secret", secret).field("task", task).finish()
            }
            InputItem::Key { principal, name } => f
                .debug_struct("Key")
                .field("principal", principal)
                .field("name", name)
                .finish(),
            InputItem::InteractionReply {
                principal,
                request_id,
                bytes,
                answer,
            } => f
                .debug_struct("InteractionReply")
                .field("principal", principal)
                .field("request_id", request_id)
                .field("bytes", &format_args!("<{} bytes>", bytes.len()))
                .field("answer", answer)
                .finish(),
        }
    }
}

impl InputItem {
    /// What the item counts against [`QUEUE_MAX_BYTES`] (at least 1).
    pub fn cost(&self) -> usize {
        let n = match self {
            InputItem::UserText { text, .. } => text.len(),
            InputItem::Key { name, .. } => name.len(),
            InputItem::InteractionReply { bytes, .. } => bytes.len(),
        };
        n.max(1)
    }

    /// The principal that queued the item.
    pub fn principal(&self) -> &Principal {
        match self {
            InputItem::UserText { principal, .. }
            | InputItem::Key { principal, .. }
            | InputItem::InteractionReply { principal, .. } => principal,
        }
    }

    /// [`Principal::key`] of [`Self::principal`]: what the lease compares (a device id, or a
    /// system key no device id can equal).
    pub fn holder_key(&self) -> &str {
        self.principal().key()
    }
}

#[derive(Debug, Default)]
pub struct InputQueue {
    items: VecDeque<InputItem>,
    bytes: usize,
}

impl InputQueue {
    pub fn push(&mut self, item: InputItem) -> Result<(), AiError> {
        let cost = item.cost();
        if self.items.len() >= QUEUE_MAX_ITEMS || self.bytes + cost > QUEUE_MAX_BYTES {
            return Err(AiError::Busy);
        }
        self.bytes += cost;
        self.items.push_back(item);
        Ok(())
    }

    /// The item [`Self::pop`] would take.
    pub fn front(&self) -> Option<&InputItem> {
        self.items.front()
    }

    /// Whether a message with this id is waiting.
    pub fn has_message(&self, id: &str) -> bool {
        self.items
            .iter()
            .any(|i| matches!(i, InputItem::UserText { message_id, .. } if message_id == id))
    }

    /// Whether an item of `cost` would be taken now ([`Self::push`]).
    pub fn has_room(&self, cost: usize) -> bool {
        self.items.len() < QUEUE_MAX_ITEMS && self.bytes + cost.max(1) <= QUEUE_MAX_BYTES
    }

    /// Whether anything of the principal with this key ([`Principal::key`]) is waiting.
    pub fn has_items_of(&self, key: &str) -> bool {
        self.items.iter().any(|i| i.holder_key() == key)
    }

    /// Whether the answer to this request is waiting.
    pub fn has_answer(&self, id: &str) -> bool {
        self.items.iter().any(|i| {
            matches!(i, InputItem::InteractionReply { request_id, answer: true, .. } if request_id == id)
        })
    }

    pub fn pop(&mut self) -> Option<InputItem> {
        let item = self.items.pop_front()?;
        self.bytes -= item.cost();
        Some(item)
    }

    /// Everything still waiting, in order; the queue is empty afterwards.
    pub fn drain(&mut self) -> Vec<InputItem> {
        self.bytes = 0;
        self.items.drain(..).collect()
    }

    /// The items of the principal with this key ([`Principal::key`]: a device id or a system
    /// key), in order; the others keep their place.
    pub fn drain_device(&mut self, key: &str) -> Vec<InputItem> {
        let mut out = Vec::new();
        let mut keep = VecDeque::with_capacity(self.items.len());
        for item in self.items.drain(..) {
            if item.holder_key() == key {
                out.push(item);
            } else {
                keep.push_back(item);
            }
        }
        self.items = keep;
        self.bytes = self.items.iter().map(InputItem::cost).sum();
        out
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orch::principal::SystemReason;

    fn text(n: usize) -> InputItem {
        InputItem::UserText {
            principal: Principal::device("d"),
            message_id: "m".into(),
            text: "a".repeat(n),
            secret: false,
            task: None,
        }
    }

    fn key(device: &str, name: &str) -> InputItem {
        InputItem::Key {
            principal: Principal::device(device),
            name: name.into(),
        }
    }

    /// SEC-PROC-04 (pure part): 16 items, then `room.busy`; and the byte limit.
    #[test]
    fn sec_proc_04_items_and_bytes_are_bounded() {
        let mut q = InputQueue::default();
        for _ in 0..QUEUE_MAX_ITEMS {
            q.push(key("d", "y")).unwrap();
        }
        assert_eq!(q.push(text(1)), Err(AiError::Busy));
        assert_eq!(q.len(), QUEUE_MAX_ITEMS);
        q.pop().unwrap();
        q.push(text(1)).unwrap();

        let mut q = InputQueue::default();
        q.push(InputItem::InteractionReply {
            principal: Principal::device("d"),
            request_id: "r".into(),
            bytes: vec![b'x'; QUEUE_MAX_BYTES - 10],
            answer: false,
        })
        .unwrap();
        assert_eq!(q.push(text(11)), Err(AiError::Busy));
        q.push(text(10)).unwrap();
        assert_eq!(q.bytes(), QUEUE_MAX_BYTES);
        assert_eq!(q.drain().len(), 2);
        assert_eq!((q.len(), q.bytes()), (0, 0));
    }

    #[test]
    fn order_is_arrival_order() {
        let mut q = InputQueue::default();
        q.push(key("d", "a")).unwrap();
        q.push(text(3)).unwrap();
        assert_eq!(q.pop(), Some(key("d", "a")));
        assert_eq!(q.pop(), Some(text(3)));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn one_device_s_items_leave_and_the_others_keep_their_order() {
        let mut q = InputQueue::default();
        q.push(key("a", "y")).unwrap();
        q.push(key("b", "enter")).unwrap();
        q.push(text(5)).unwrap();
        q.push(key("a", "n")).unwrap();
        let out = q.drain_device("a");
        assert_eq!(out, [key("a", "y"), key("a", "n")]);
        assert_eq!(q.len(), 2);
        assert_eq!(q.bytes(), "enter".len() + 5);
        assert_eq!(q.pop(), Some(key("b", "enter")));
        assert!(q.drain_device("a").is_empty());
    }

    /// A system principal's items leave by its own key only, never by a device's.
    #[test]
    fn system_items_drain_by_their_own_key() {
        let sys = InputItem::Key {
            principal: Principal::System(SystemReason::Delegation),
            name: "enter".into(),
        };
        let mut q = InputQueue::default();
        q.push(key("a", "y")).unwrap();
        q.push(sys.clone()).unwrap();
        assert!(q.drain_device("delegation").is_empty());
        assert!(q.drain_device("a").len() == 1);
        assert_eq!(q.drain_device(SystemReason::Delegation.key()), [sys]);
        assert!(q.is_empty());
    }

    /// A secret's text never shows in `Debug`, nor do reply bytes.
    #[test]
    fn debug_hides_a_secret() {
        let item = InputItem::UserText {
            principal: Principal::device("d"),
            message_id: "m".into(),
            text: "hunter2".into(),
            secret: true,
            task: None,
        };
        let shown = format!("{item:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("7 bytes"), "{shown}");
        let reply = InputItem::InteractionReply {
            principal: Principal::device("d"),
            request_id: "r".into(),
            bytes: b"pw".to_vec(),
            answer: false,
        };
        let shown = format!("{reply:?}");
        assert!(!shown.contains("112") && !shown.contains("pw"), "{shown}");
        assert!(format!("{:?}", text(2)).contains("aa"));
    }
}
