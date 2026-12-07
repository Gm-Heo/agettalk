//! The input queue of one AI room (design §4.2, SEC-PROC-04). Pure.
//!
//! In arrival order, at most [`QUEUE_MAX_ITEMS`] items and [`QUEUE_MAX_BYTES`] in total; more is
//! `room.busy`. Items hold what was asked for, not bytes: text and keys become bytes only when
//! they are written, with the child's terminal modes of that moment (bracketed paste,
//! application cursor).

use std::collections::VecDeque;

use super::types::AiError;

pub const QUEUE_MAX_ITEMS: usize = 16;
pub const QUEUE_MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputItem {
    UserText {
        message_id: String,
        text: String,
    },
    Key {
        name: String,
    },
    /// Server-mapped bytes of an interaction or approval answer (S9). Never from the phone.
    InteractionReply {
        request_id: String,
        bytes: Vec<u8>,
    },
}

impl InputItem {
    /// What the item counts against [`QUEUE_MAX_BYTES`] (at least 1).
    pub fn cost(&self) -> usize {
        let n = match self {
            InputItem::UserText { text, .. } => text.len(),
            InputItem::Key { name } => name.len(),
            InputItem::InteractionReply { bytes, .. } => bytes.len(),
        };
        n.max(1)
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

    fn text(n: usize) -> InputItem {
        InputItem::UserText {
            message_id: "m".into(),
            text: "a".repeat(n),
        }
    }

    /// SEC-PROC-04 (pure part): 16 items, then `room.busy`; and the byte limit.
    #[test]
    fn sec_proc_04_items_and_bytes_are_bounded() {
        let mut q = InputQueue::default();
        for _ in 0..QUEUE_MAX_ITEMS {
            q.push(InputItem::Key { name: "y".into() }).unwrap();
        }
        assert_eq!(q.push(text(1)), Err(AiError::Busy));
        assert_eq!(q.len(), QUEUE_MAX_ITEMS);
        q.pop().unwrap();
        q.push(text(1)).unwrap();

        let mut q = InputQueue::default();
        q.push(InputItem::InteractionReply {
            request_id: "r".into(),
            bytes: vec![b'x'; QUEUE_MAX_BYTES - 10],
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
        q.push(InputItem::Key { name: "a".into() }).unwrap();
        q.push(text(3)).unwrap();
        assert_eq!(q.pop(), Some(InputItem::Key { name: "a".into() }));
        assert_eq!(q.pop(), Some(text(3)));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }
}
