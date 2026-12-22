//! The desktop VM's file transfer in the AI group ([`crate::desktop::VmExchange`]): the
//! caller's room folder, found as for `send_image` (the room whose folder is the token's project,
//! the lane that room's lane of the caller's agent, an enabled participant, the lane running in
//! the token's generation) and read or written only in its `vm-exchange` folder through
//! `TalkStore` (`bridge_os::chat_root`), off the runtime's workers. Never another room's.

use std::sync::Arc;

use bridge_storage::ai_group::AiSettings;
use bridge_storage::rooms::ChatFolderRecord;

use super::*;
use crate::desktop::{ExchangeFault, ExchangeFuture, ExchangeSeen, VmExchange};
use crate::rooms::talk::TalkStore;

pub(crate) struct GroupVmExchange {
    pub(crate) live: Weak<Live>,
}

/// What a transfer works on: the store, the AI root and the room's folder.
type Room = (Arc<dyn TalkStore>, AiSettings, ChatFolderRecord);

impl GroupVmExchange {
    async fn room(&self, caller: &Binding) -> Result<Room, ExchangeFault> {
        let (l, ai) = ctx(&self.live).ok_or(ExchangeFault::NoFolder)?;
        if ai.rooms.emergency() {
            return Err(ExchangeFault::NoFolder);
        }
        let gid = room_of_project(&l, &caller.project_id).ok_or(ExchangeFault::NoFolder)?;
        let lane = caller.lane_room_id.as_str();
        let lane_ok = l.rooms.lock().is_some_and(|g| {
            g.ai_rooms.get(lane).is_some_and(|e| {
                e.record.group_id.as_deref() == Some(gid.as_str())
                    && e.record.profile_id == caller.agent_id
            })
        });
        let running = ai.rooms.get(lane).is_some_and(|h| {
            h.phase() == Phase::Active && u64::from(h.generation()) == caller.generation
        });
        if !lane_ok || !running || !ai.member(&gid, &caller.agent_id).is_some_and(|p| p.enabled) {
            return Err(ExchangeFault::NoFolder);
        }
        let store = ai.talk().ok_or(ExchangeFault::NoFolder)?;
        let settings = match store.settings().await {
            Ok(Some(s)) => s,
            _ => return Err(ExchangeFault::NoFolder),
        };
        let folder = ai
            .view(&l, &gid)
            .and_then(|v| v.folder)
            .ok_or(ExchangeFault::NoFolder)?;
        Ok((store, settings, folder))
    }
}

/// `f` with the room, off the runtime's workers.
async fn blocking<T: Send + 'static>(
    room: Room,
    f: impl FnOnce(&dyn TalkStore, &AiSettings, &ChatFolderRecord) -> Result<T, ExchangeFault>
    + Send
    + 'static,
) -> Result<T, ExchangeFault> {
    tokio::task::spawn_blocking(move || {
        let (store, settings, folder) = room;
        f(store.as_ref(), &settings, &folder)
    })
    .await
    .unwrap_or(Err(ExchangeFault::Write))
}

impl VmExchange for GroupVmExchange {
    fn read(
        &self,
        caller: Arc<Binding>,
        name: String,
        offset: u64,
        len: usize,
        max_total: u64,
    ) -> ExchangeFuture<'_, Result<(Vec<u8>, ExchangeSeen), ExchangeFault>> {
        Box::pin(async move {
            let room = self.room(&caller).await?;
            let (data, size, file_id) = blocking(room, move |s, r, f| {
                s.exchange_read(r, f, &name, offset, len, max_total)
            })
            .await?;
            Ok((data, ExchangeSeen { size, file_id }))
        })
    }

    fn check_free(
        &self,
        caller: Arc<Binding>,
        name: String,
    ) -> ExchangeFuture<'_, Result<(), ExchangeFault>> {
        Box::pin(async move {
            let room = self.room(&caller).await?;
            blocking(room, move |s, r, f| s.exchange_free(r, f, &name)).await
        })
    }

    fn place(
        &self,
        caller: Arc<Binding>,
        name: String,
        bytes: Vec<u8>,
    ) -> ExchangeFuture<'_, Result<u64, ExchangeFault>> {
        Box::pin(async move {
            let room = self.room(&caller).await?;
            blocking(room, move |s, r, f| s.exchange_place(r, f, &name, &bytes)).await
        })
    }
}
