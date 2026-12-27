//! 이미지 결과 (image results, design `ai-talk-group.md` §6.3, SEC-TALK-18): MCP `send_image`
//! posts an image file of the caller's room folder to the room, `image.get` gives the phone its
//! bytes, one part at a time.
//!
//! * **Only when asked:** nothing in an agent's output is ever read or sent; `send_image` is the
//!   only way, and only for a file inside the calling lane's own room folder
//!   (`bridge_os::chat_root::read_room_file`: no `..`, links, junctions, UNC, device or stream
//!   paths, hard links; no-follow open; the folder and the file read are the ones at their
//!   canonical paths after the read).
//! * **Images only, by their bytes:** PNG, JPEG, GIF, WebP ([`crate::rooms::talk::image`]),
//!   at most [`MAX_IMAGE_BYTES`] and 8192 pixels a side; JPEG and PNG metadata dropped (JPEG cut at its `EOI`).
//! * **When:** for the owner's current message only, by a lane it was written to: in the lane's
//!   own turn of it, or after that turn ended while it is still the last thing written to the
//!   lane (a CLI goes on by itself when its background command ends). A new owner message ends
//!   that at once. Never a secret's or a CLI command's (they have no talk, [`Exchange`]); at most
//!   [`crate::rooms::talk::exchange::MAX_IMAGES_PER_MESSAGE`] per message, 6 a minute per run
//!   (the MCP limiter),
//!   never under the emergency lock or a history lock, never from an agent the owner limited,
//!   never once the owner stopped the message's talk (`image.stopped`).
//! * **Not sent, not kept:** an image stored whose event then can't go (the lock, a history
//!   lock, a full sequencer queue) is deleted again (best effort).
//! * **Stored before shown:** sealed in `history.db` (its image tables) under a fresh id, then
//!   `message.image` (no bytes: id, type, size, dimensions, caption) goes through the
//!   sequencer like every stored group event. The relay gets the caption only
//!   (`[이름가 이미지를 올림: …]`); other CLIs never get the bytes.
//! * **Gone with the room's history:** a room's deletion and a history clear delete its images
//!   (same transaction as its events), the retention period trims them, and the store keeps at
//!   most 200 images or 200 MiB a room (oldest first).

use std::path::PathBuf;

use bridge_os::chat_root::{RoomFileError, read_room_file, room_relative_path};
use bridge_storage::history::{HistoryError, MAX_IMAGE_BYTES, NewImage};

use super::*;
use crate::mcp::Binding;
use crate::mcp::backend::ImageAck;
use crate::rooms::talk::image;
use crate::rooms::talk::{IMAGE_PARTS_PER_MINUTE, ImageGet};

/// `message.image` (PROTOCOL §12.3).
pub(super) const IMAGE_KIND: &str = "message.image";

/// What `message.image` says of a stored image.
struct Shown {
    mime: &'static str,
    width: u32,
    height: u32,
    bytes: usize,
}

fn file_code(e: RoomFileError) -> &'static str {
    match e {
        RoomFileError::Refused
        | RoomFileError::Outside
        | RoomFileError::Link
        | RoomFileError::NotFile
        | RoomFileError::Changed
        | RoomFileError::HardLinked => "image.path",
        RoomFileError::TooLarge => "image.too_large",
        RoomFileError::Unreadable => "image.unreadable",
    }
}

impl AiLive {
    /// MCP `send_image` of `caller` (a lane of the chat room `gid`, checked by the port): see
    /// the module docs. `Err`: a wire code.
    pub(super) async fn talk_send_image(
        self: &Arc<Self>,
        live: &Arc<Live>,
        caller: &Binding,
        gid: &str,
        path: &str,
        caption: Option<&str>,
    ) -> Result<ImageAck, &'static str> {
        if self.rooms.emergency() {
            return Err("emergency.locked");
        }
        if self.seq_state_blocked(gid) || !self.stored().contains(gid) {
            return Err("history.unavailable");
        }
        let v = self.view(live, gid).ok_or("image.denied")?;
        let lane = caller.lane_room_id.as_str();
        // The caller's own run: its lane runs now, in this generation; its folder is the one
        // the file must be in.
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
            return Err("image.denied");
        };
        let Some(me) = self.member(gid, &caller.agent_id) else {
            return Err("image.denied");
        };
        if manual_limited(&me, now_secs()) {
            return Err("image.limited");
        }
        // Take one of the message's images (given back below if this one fails).
        let gmid = {
            let mut guard = self.group.st();
            let st: &mut GroupSt = &mut guard;
            let caller_turn = match st.on_turn.get(lane) {
                Some(o) => Some(o.gmid.clone()),
                None if st.order.holds(lane) => st.turns.get(lane).cloned(),
                // Its turn ended: a follow-up of the message last written to it.
                None => st.sent_msg.get(lane).cloned(),
            };
            let x = st
                .exchanges
                .get_mut(gid)
                .ok_or("image.no_conversation")?;
            x.take_image(caller_turn.as_deref())?;
            x.gmid.clone()
        };
        let r = self.image_store(gid, &cwd, path).await;
        let (image_id, shown) = match r {
            Ok(x) => x,
            Err(code) => {
                self.image_give_back(gid, &gmid);
                return Err(code);
            }
        };
        // The lock or a history lock may have come while it was read and stored: the stored
        // image is then never shown, and deleted (best effort: under a history lock the delete
        // may fail too; it then goes with the room's history or by its limits).
        if self.rooms.emergency() {
            self.image_unsent(gid, &gmid, &image_id).await;
            return Err("emergency.locked");
        }
        if self.seq_state_blocked(gid) {
            self.image_unsent(gid, &gmid, &image_id).await;
            return Err("history.unavailable");
        }
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": gid,
            "agentId": caller.agent_id,
            "laneId": lane,
            "imageId": image_id,
            "mime": shown.mime,
            "width": shown.width,
            "height": shown.height,
            "bytes": shown.bytes,
            "groupMessageId": gmid,
        });
        if let Some(c) = caption {
            p["caption"] = json!(c);
        }
        // Data, never routed (T66); stored with the room like every agent post.
        // Once handed to the sequencer there is no answer back: if its append then fails, the
        // room's history locks (fail closed, `history.unavailable`) and the image stays stored
        // without its event until the room's clear or deletion, the retention period or the
        // store's limits take it.
        // Its path for the other agents (design `attachments.md` §12 item 6): the checked
        // relative form of what `read_room_file` read, beside the payload, never to the phone.
        let rel = room_relative_path(std::path::Path::new(&cwd), path).ok();
        let item =
            seq::group_item(gid, gid, IMAGE_KIND, p, true, None).with_image_path(rel.clone());
        if self.seq_tx.try_send(SeqIn::Items(vec![item])).is_err() {
            self.image_unsent(gid, &gmid, &image_id).await;
            return Err("room.busy");
        }
        // The other agents get the caption only, with their next turn.
        self.relay_image(gid, &caller.agent_id, caption, rel.as_deref());
        Ok(ImageAck { image_id })
    }

    /// Read `path` of the folder `cwd`, check it, store it sealed: its new id.
    async fn image_store(
        &self,
        gid: &str,
        cwd: &str,
        path: &str,
    ) -> Result<(String, Shown), &'static str> {
        let (folder, path) = (PathBuf::from(cwd), path.to_owned());
        let bytes = tokio::task::spawn_blocking(move || {
            read_room_file(&folder, &path, MAX_IMAGE_BYTES)
        })
        .await
        .map_err(|_| "image.unreadable")?
        .map_err(file_code)?;
        let checked = image::check(bytes).map_err(image::ImageRefusal::code)?;
        let image_id = new_id("img-").ok_or("proto.invalid")?;
        let shown = Shown {
            mime: checked.mime,
            width: checked.width,
            height: checked.height,
            bytes: checked.bytes.len(),
        };
        let img = NewImage {
            room_id: gid.to_owned(),
            image_id: image_id.clone(),
            mime: checked.mime.to_owned(),
            bytes: checked.bytes,
            at: now_secs(),
        };
        match self.log.put_image(img).await {
            Ok(_) => Ok((image_id, shown)),
            // The checks above already passed: a refusal here (an id taken, a malformed id) is
            // ours, not the image's.
            Err(HistoryError::Refused(_)) => Err("proto.invalid"),
            Err(_) => Err("history.unavailable"),
        }
    }

    /// A stored image whose event is not sent: the message's image given back, the stored
    /// bytes deleted (best effort).
    async fn image_unsent(&self, gid: &str, gmid: &str, image_id: &str) {
        self.image_give_back(gid, gmid);
        let _ = self
            .log
            .delete_image(gid.to_owned(), image_id.to_owned())
            .await;
    }

    /// **Tests only**: fill the sequencer's queue with flushes (nobody waits for them) until it
    /// is full; how many went in.
    #[cfg(test)]
    pub(crate) fn fill_seq_for_test(&self) -> usize {
        let mut n = 0;
        loop {
            let (tx, _rx) = tokio::sync::oneshot::channel();
            if self.seq_tx.try_send(SeqIn::Flush(tx)).is_err() {
                return n;
            }
            n += 1;
        }
    }

    fn image_give_back(&self, gid: &str, gmid: &str) {
        if let Some(x) = self
            .group
            .st()
            .exchanges
            .get_mut(gid)
            .filter(|x| x.gmid == gmid)
        {
            x.image_failed();
        }
    }

    /// `image.get{roomId, imageId, part?}` (PROTOCOL §12.2): one part of an image of this room,
    /// for a device that may read it (`room.read`, the room's `view`). Base64 in
    /// `image.get.result`; each part fits a frame.
    pub(super) async fn image_get(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: ImageGet,
        crid: &str,
    ) -> ServerEvent {
        use base64::Engine as _;
        let c = Some(crid);
        if !self
            .group
            .image_gets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow_up_to(device, mono(), IMAGE_PARTS_PER_MINUTE)
        {
            return error(RoomError::RateLimited.code(), c);
        }
        if self.rooms.emergency() {
            return error("emergency.locked", c);
        }
        // The room and the device's right to view it were checked (`group_command`).
        let _ = live;
        let gid = x.room_id.clone();
        // Fail closed while the room's history is locked (B9), as the other commands.
        if self.seq_state_blocked(&gid) {
            return error("history.unavailable", c);
        }
        let part = match self
            .log
            .image_part(gid.clone(), x.image_id.clone(), x.part)
            .await
        {
            Ok(Some(p)) => p,
            Ok(None) | Err(HistoryError::Refused(_)) => return error("image.unknown", c),
            Err(_) => return error("history.unavailable", c),
        };
        ai_event(
            "image.get.result",
            &gid,
            c,
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": gid,
                "imageId": x.image_id,
                "mime": part.mime,
                "bytes": part.bytes,
                "part": part.part,
                "parts": part.parts,
                "data": base64::engine::general_purpose::STANDARD.encode(&part.data),
            }),
        )
    }
}
