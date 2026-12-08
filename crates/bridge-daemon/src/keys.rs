//! The server key handover as phones see it (PROTOCOL.md §1.4, SEC-KEY-04): the announcement in
//! `hello.serverKeyNext`, and `server.keyAck`. The owner's commands and the writes are in
//! `bridge/key_ops.rs`.

use std::sync::Arc;

use time::OffsetDateTime;

/// The announced next server key, signed by the current one. Made once when it is announced (or
/// at the start), so a `hello` only copies it.
#[derive(Debug, Clone)]
pub(crate) struct ServerKeyNotice {
    /// `sha256:` fingerprint of the next key's SPKI (its future pin).
    pub(crate) fingerprint: String,
    /// `{spkiDer, currentSpkiDer, until, signature}` for `hello.serverKeyNext`.
    pub(crate) payload: serde_json::Value,
    /// Not announced from then on: the switch is no longer allowed.
    pub(crate) activate_by: OffsetDateTime,
}

impl ServerKeyNotice {
    /// The `hello` field, while the switch is still allowed at `now`.
    pub(crate) fn hello_field(&self, now: OffsetDateTime) -> Option<&serde_json::Value> {
        (now < self.activate_by).then_some(&self.payload)
    }
}

/// Notes that a device keeps the next pin. Set once when the network starts.
pub(crate) trait ServerKeyAcks: Send + Sync {
    /// Never waits: the write, if any, runs in a task of its own. Only for the announced key.
    fn ack(&self, device_id: &str, fingerprint: &str);
}

/// The notice in `state`, if a next key is announced now.
pub(crate) fn current_notice(
    slot: &std::sync::RwLock<Option<Arc<ServerKeyNotice>>>,
) -> Option<Arc<ServerKeyNotice>> {
    slot.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}
