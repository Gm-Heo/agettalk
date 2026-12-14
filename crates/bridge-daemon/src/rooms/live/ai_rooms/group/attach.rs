//! 휴대폰 첨부 (phone attachments, design `attachments.md`, SEC-ATT-*): the commands
//! `attach.begin/part/cancel/thumb/get` and `message.send{attachments}` of an AI chat room.
//!
//! * **Upload:** `attach.begin` reserves the declared size in the Bridge's private staging
//!   folder (`<data>/attach-staging/<uploadId>`, emptied at every start) and starts one worker
//!   for the upload. `attach.part` is checked on the connection's read loop (order, size,
//!   owner) and only handed to the worker (`try_send`, [`rules::PART_QUEUE`]); the worker
//!   writes it off the runtime's workers, hashes it, and answers `attach.ack` through the
//!   device's outbox. After the last part: the SHA-256 the phone declared, then the type by
//!   the bytes ([`rules`]; an image's metadata dropped), then `attach.done` (final size and
//!   digest) or `attach.failed` (staging deleted).
//! * **Send:** `message.send{attachments}` (room `exec`, the owner's switch, never with a
//!   secret or a CLI command): the uploads (this device's, this room's, done) are written as
//!   new files in the room folder's `uploads/` (`chat_root::create_room_file`, names the
//!   Bridge makes), indexed in `history.db` (sealed, with the phone's thumbnail), and only then
//!   is the message the group's ordinary `message.send` with the «N 첨부» block. A refused
//!   message removes what it wrote and keeps staging for a retry; an accepted one deletes
//!   staging, and its uploads stay `placed` (a retry refers to the same files).
//! * **Read back:** `attach.thumb` (the stored thumbnail) and `attach.get` (a part of an image
//!   or a text, from the room folder: only the indexed path, only while its size and file ID
//!   are the indexed ones, else `attach.changed`).
//! * **Locks:** the emergency lock refuses everything and deletes every upload not sent; a
//!   history lock refuses the send and the reads (uploads go on). The owner's switch off
//!   refuses uploads and sends and deletes what was not sent; the reads go on.
//! * Budgets per device and minute, apart from the room frame budget (design §3.2).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use base64::Engine as _;
use bridge_protocol::attach::{
    ATTACH_GET_PART_BYTES, ATTACH_NAME_BYTES, ATTACH_PART_BYTES, ATTACH_THUMB_BYTES,
    AttachBegin, AttachCancel, AttachGet, AttachKind, AttachPart, AttachThumbGet,
    MAX_ATTACHMENTS_PER_MESSAGE, TextType, parse_sha256, sha256_text,
};
use bridge_storage::history::{AttachmentRecord, HistoryError, NewAttachment};

use super::*;
use crate::rooms::talk::attach::{self as rules, Detected};
use crate::rooms::talk::{PlacedUpload, UploadFile};

/// Text bytes kept free in a lane's 16 KiB for the «N 첨부» block and its note.
pub(crate) const TEXT_RESERVE: usize = 4 * 1024;

/// A message's attachments, placed and indexed, as `group_message_send` takes them.
pub(crate) struct Attached {
    /// `message.user.attachments` (no bytes).
    pub(super) payload: Vec<Value>,
    /// One line each for the lanes' «N 첨부» block.
    pub(super) lines: Vec<String>,
    /// The transcript's note (`[첨부: …]`).
    pub(super) note: String,
}

/// The attachments' part of the group.
#[derive(Default)]
pub(crate) struct AttachLive {
    st: Mutex<AttachSt>,
    /// The owner turned "휴대폰 첨부" off (default: on, owner decision 2026-12-14).
    off: AtomicBool,
    /// `<data>/attach-staging`, made and emptied when the group was wired; `None`: none
    /// (uploads are refused).
    staging: Mutex<Option<PathBuf>>,
    budgets: Mutex<Budgets>,
    /// **Tests only**: when set, each part waits for a permit before it is written.
    #[cfg(test)]
    gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// **Tests only**: the free space the staging volume reports.
    #[cfg(test)]
    disk_free: Mutex<Option<u64>>,
}

#[derive(Default)]
struct Budgets {
    parts: IconLimit,
    begins: IconLimit,
    thumbs: IconLimit,
    gets: IconLimit,
    cancels: IconLimit,
}

#[derive(Default)]
struct AttachSt {
    uploads: HashMap<String, Upload>,
}

/// What an upload's worker works on (copied at `attach.begin`).
struct Job {
    id: String,
    device: String,
    room: String,
    path: PathBuf,
    declared: u64,
    kind: AttachKind,
    text_type: Option<TextType>,
    sha: [u8; 32],
}

/// What a worker is handed: one checked part.
struct Chunk {
    data: Vec<u8>,
    crid: String,
}

/// The type and the final size and digest of a checked upload.
#[derive(Clone)]
struct Final {
    det: Detected,
    bytes: u64,
    sha: [u8; 32],
}

enum UpState {
    /// Parts come in.
    Receiving,
    /// Every part is written; its worker checks the digest and the type.
    Checking,
    /// Checked, in staging, not sent.
    Ready(Final),
    /// A `message.send` writes it to the room folder now.
    Sending(Final),
    /// Written to the room folder and indexed (staging gone): a retry refers to it again.
    Placed(Box<AttachmentRecord>),
}

struct Upload {
    device: String,
    room: String,
    client_id: String,
    kind: AttachKind,
    /// The phone's name, cleaned for display (`message.user.attachments[].name`).
    name: String,
    stem: String,
    declared: u64,
    sha: [u8; 32],
    thumb: Option<Vec<u8>>,
    duration_ms: Option<u64>,
    /// Written by the worker.
    received: u64,
    /// Handed to the worker (the next part's offset).
    queued: u64,
    state: UpState,
    /// The last change (stall and unsent timeouts).
    last: Instant,
    tx: Option<mpsc::Sender<Chunk>>,
    file: PathBuf,
}

impl Upload {
    fn in_flight(&self) -> bool {
        matches!(self.state, UpState::Receiving | UpState::Checking)
    }

    /// Staging space it holds (declared at `begin`; the checked size after).
    fn reserved(&self) -> u64 {
        match &self.state {
            UpState::Receiving | UpState::Checking => self.declared,
            UpState::Ready(f) | UpState::Sending(f) => f.bytes.max(self.declared),
            UpState::Placed(_) => 0,
        }
    }

    /// Staging bytes it already has on disk (so not free space any more).
    fn written_bytes(&self) -> u64 {
        match &self.state {
            UpState::Receiving | UpState::Checking => self.received,
            UpState::Ready(f) | UpState::Sending(f) => f.bytes,
            UpState::Placed(_) => 0,
        }
    }
}

impl AttachLive {
    fn st(&self) -> std::sync::MutexGuard<'_, AttachSt> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn on(&self) -> bool {
        !self.off.load(Ordering::SeqCst)
    }

    fn staging(&self) -> Option<PathBuf> {
        self.staging.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Set the staging folder (the group's wiring; tests).
    pub(super) fn set_staging(&self, dir: Option<PathBuf>) {
        *self.staging.lock().unwrap_or_else(|p| p.into_inner()) = dir;
    }

    fn allow(&self, kind: &str, device: &str) -> bool {
        let mut b = self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        let now = mono();
        match kind {
            "attach.part" => b.parts.allow_up_to(device, now, rules::PARTS_PER_MINUTE as usize),
            "attach.begin" => b.begins.allow_up_to(device, now, rules::BEGINS_PER_MINUTE as usize),
            "attach.thumb" => b.thumbs.allow_up_to(device, now, rules::THUMBS_PER_MINUTE as usize),
            "attach.get" => b.gets.allow_up_to(device, now, rules::GETS_PER_MINUTE as usize),
            // `attach.cancel`: its own budget, never a begin's.
            _ => b.cancels.allow_up_to(device, now, rules::CANCELS_PER_MINUTE as usize),
        }
    }

    /// **Tests only**: wait for one permit of the gate, when one is set.
    #[cfg(test)]
    async fn test_gate(&self) {
        let gate = self.gate.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(gate) = gate
            && let Ok(p) = gate.acquire().await
        {
            p.forget();
        }
    }

    /// Every upload not sent goes (its staging file deleted: by its worker while one runs).
    /// `Placed` ones are only forgotten when `all`.
    fn purge(&self, all: bool) {
        let gone: Vec<Upload> = {
            let mut st = self.st();
            let ids: Vec<String> = st
                .uploads
                .iter()
                .filter(|(_, u)| all || !matches!(u.state, UpState::Placed(_)))
                .filter(|(_, u)| !matches!(u.state, UpState::Sending(_)))
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter().filter_map(|k| st.uploads.remove(&k)).collect()
        };
        for u in gone {
            drop_upload(u);
        }
    }
}

/// An upload removed from the table: a running worker deletes its file when it sees it gone;
/// a checked one's file is deleted here.
fn drop_upload(u: Upload) {
    if matches!(u.state, UpState::Ready(_)) {
        let _ = std::fs::remove_file(&u.file);
    }
}

fn name_time() -> time::OffsetDateTime {
    // UTC (the `time` crate is built without local offsets here): one clock for every name.
    time::OffsetDateTime::now_utc()
}

/// `clientUploadId`: 1..=128 of `A-Z a-z 0-9 - _ .` (an id, never shown).
fn client_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= rules::MAX_CLIENT_ID_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Standard base64 of at most `max` bytes.
fn b64_decode(s: &str, max: usize) -> Option<Vec<u8>> {
    if s.len() > max.div_ceil(3) * 4 {
        return None;
    }
    let b = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    (b.len() <= max).then_some(b)
}

fn ev(kind: &str, room: &str, crid: Option<&str>, p: Value) -> ServerEvent {
    ai_event(kind, room, crid, p)
}

/// A stream that is already closed with these events.
fn stream_of(events: Vec<ServerEvent>) -> AiStream {
    let (tx, rx) = mpsc::channel(events.len().max(1));
    for e in events {
        let _ = tx.try_send(e);
    }
    AiStream { events: rx }
}

impl Live {
    /// `message.send` with `attachments` (PROTOCOL §12.2, design `attachments.md` §3.1): to an
    /// AI chat room only. `None`: AI rooms are not on.
    pub(crate) fn ai_attach_send(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        m: MessageSend,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Option<Result<AiStream, Box<ServerEvent>>> {
        let ai = self.ai.get()?.clone();
        let c = Some(crid);
        let refuse = |code: &str| Some(Err(Box::new(error(code, c))));
        if !self.limiter().may_send_frame(&rec.device_id, Instant::now()) {
            return refuse(RoomError::RateLimited.code());
        }
        if wire::check_unique_keys(raw).is_err() {
            return refuse(RoomError::Invalid.code());
        }
        let room = match (envelope_room, m.room_id.as_deref()) {
            (Some(e), Some(p)) if e != p => return refuse(RoomError::Invalid.code()),
            (Some(r), _) | (None, Some(r)) => r.to_owned(),
            (None, None) => return refuse(RoomError::Invalid.code()),
        };
        if !rec.has(perm::ROOM_WRITE) {
            return refuse(RoomError::PermDenied.code());
        }
        if !ai.group_wired() || !ai.is_group_room(self, &room) {
            return refuse("attach.denied");
        }
        Some(ai.attach_send(self, rec, &room, m, crid))
    }

    /// The owner's "휴대폰 첨부" switch (owner toggles, `phone_attach_off`): off refuses uploads
    /// and sends and deletes what was not sent.
    pub(crate) fn ai_set_phone_attach(&self, on: bool) {
        if let Some(ai) = self.ai.get() {
            ai.group.attach.off.store(!on, Ordering::SeqCst);
            if !on {
                ai.group.attach.purge(false);
            }
        }
    }
}

impl AiLive {
    /// An `attach.*` command (design §3.1). Its own budgets, never the room frame budget
    /// (SEC-ATT-05). `attach.part` is handled here, on the connection's read loop, so its order
    /// is kept; the others on a task.
    pub(super) fn attach_command(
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
        let kind = frame.kind.clone();
        if !bridge_protocol::attach::ATTACH_COMMAND_TYPES.contains(&kind.as_str()) {
            return refuse(RoomError::NotImplemented.code());
        }
        if !self.group.attach.allow(&kind, &device) {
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
        let read = matches!(kind.as_str(), "attach.thumb" | "attach.get");
        let device_perm = if read { perm::ROOM_READ } else { perm::ROOM_WRITE };
        if !rec.has(device_perm) {
            return refuse(RoomError::PermDenied.code());
        }
        // A chat room only: a lane's id, an old 1:1 room are `perm.denied` (design §3.1).
        let Some(room) = payload_room.filter(|r| self.is_group_room(live, r)) else {
            return refuse(RoomError::PermDenied.code());
        };
        let acl = if read {
            RoomPermission::View
        } else {
            RoomPermission::Exec
        };
        if !self.group_allows(live, room, &device, acl) {
            return refuse(RoomError::PermDenied.code());
        }
        if self.rooms.emergency() {
            self.group.attach.purge(false);
            return refuse("emergency.locked");
        }
        if !read && !self.group.attach.on() {
            return refuse("attach.disabled");
        }
        if kind == "attach.part" {
            return match serde_json::from_value::<AttachPart>(frame.payload) {
                Ok(x) => self.attach_part(&device, x, crid).map_err(Box::new),
                Err(_) => refuse(RoomError::Invalid.code()),
            };
        }
        let (tx, rx) = mpsc::channel(2);
        let (ai, live, crid) = (self.clone(), live.clone(), crid.to_owned());
        let p = frame.payload;
        self.runtime.spawn(async move {
            let c = Some(crid.as_str());
            let invalid = || vec![error(RoomError::Invalid.code(), c)];
            let out = match kind.as_str() {
                "attach.begin" => match serde_json::from_value::<AttachBegin>(p) {
                    Ok(x) => ai.attach_begin(&live, &device, x, &crid).await,
                    Err(_) => invalid(),
                },
                "attach.cancel" => match serde_json::from_value::<AttachCancel>(p) {
                    Ok(x) => vec![ai.attach_cancel(&device, &x, &crid)],
                    Err(_) => invalid(),
                },
                "attach.thumb" => match serde_json::from_value::<AttachThumbGet>(p) {
                    Ok(x) => vec![ai.attach_thumb(x, &crid).await],
                    Err(_) => invalid(),
                },
                _ => match serde_json::from_value::<AttachGet>(p) {
                    Ok(x) => vec![ai.attach_get(&live, x, &crid).await],
                    Err(_) => invalid(),
                },
            };
            for e in out {
                let _ = tx.send(e).await;
            }
        });
        Ok(AiStream { events: rx })
    }

    async fn attach_begin(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        x: AttachBegin,
        crid: &str,
    ) -> Vec<ServerEvent> {
        let c = Some(crid);
        let refuse = |code: &str| vec![error(code, c)];
        if x.name.len() > ATTACH_NAME_BYTES || !client_id_ok(&x.client_upload_id) {
            return refuse(RoomError::Invalid.code());
        }
        let Some(sha) = parse_sha256(&x.sha256) else {
            return refuse(RoomError::Invalid.code());
        };
        // `textType` only with text, `durationMs` only with a video.
        if (x.text_type.is_some() && x.kind != AttachKind::Text)
            || (x.duration_ms.is_some() && x.kind != AttachKind::Video)
        {
            return refuse(RoomError::Invalid.code());
        }
        let thumb = match &x.thumb {
            None => None,
            Some(t) => match b64_decode(&t.data, ATTACH_THUMB_BYTES) {
                Some(b) if b.len() >= 3 && b[..3] == [0xff, 0xd8, 0xff] => Some(b),
                _ => return refuse(RoomError::Invalid.code()),
            },
        };
        if x.bytes == 0 {
            return refuse(RoomError::Invalid.code());
        }
        if x.bytes > rules::max_bytes(x.kind) {
            return refuse("attach.too_large");
        }
        let room = x.room_id.clone();
        let ready = |id: &str, received: u64| {
            ev(
                "attach.ready",
                &room,
                c,
                json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room,
                    "uploadId": id,
                    "partBytes": ATTACH_PART_BYTES,
                    "received": received,
                }),
            )
        };
        // The same upload again (a resume after a drop): where it is.
        {
            let st = self.group.attach.st();
            if let Some((id, u)) = st
                .uploads
                .iter()
                .find(|(_, u)| u.device == device && u.client_id == x.client_upload_id)
            {
                if u.kind != x.kind || u.declared != x.bytes || u.sha != sha || u.room != room {
                    return refuse(RoomError::Invalid.code());
                }
                return match &u.state {
                    UpState::Receiving | UpState::Checking => vec![ready(id, u.received)],
                    UpState::Ready(f) => vec![
                        ready(id, u.declared),
                        done_event(&room, id, f, c),
                    ],
                    UpState::Sending(_) | UpState::Placed(_) => refuse("attach.unknown"),
                };
            }
        }
        let Some(dir) = self.group.attach.staging() else {
            return refuse("attach.write");
        };
        let Some(id) = new_id("att-") else {
            return refuse(RoomError::Internal.code());
        };
        // Room on the staging volume, then the file (new, private, never followed).
        let file = dir.join(&id);
        // The staging space other uploads still hold and have not written yet counts as used.
        let held: u64 = self
            .group
            .attach
            .st()
            .uploads
            .values()
            .map(|u| u.reserved().saturating_sub(u.written_bytes()))
            .sum();
        let (f2, need) = (file.clone(), x.bytes.saturating_add(held));
        #[cfg(test)]
        let free_given = *self.group.attach.disk_free.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(not(test))]
        let free_given: Option<u64> = None;
        let made = tokio::task::spawn_blocking(move || -> Result<std::fs::File, &'static str> {
            let free = match free_given {
                Some(f) => f,
                None => bridge_os::chat_root::free_space(&dir).map_err(|_| "attach.disk")?,
            };
            if free.saturating_sub(need) < rules::MIN_FREE_BYTES {
                return Err("attach.disk");
            }
            // `create_new` (O_CREAT|O_EXCL, CREATE_NEW) never follows a link at the name.
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(&f2).map_err(|_| "attach.write")
        })
        .await;
        let handle = match made {
            Ok(Ok(h)) => h,
            Ok(Err(code)) => return refuse(code),
            Err(_) => return refuse("attach.write"),
        };
        let (tx, rx) = mpsc::channel(rules::PART_QUEUE);
        let refused = {
            let mut st = self.group.attach.st();
            // At the cap, the device's oldest placed upload is forgotten (its file stays in the
            // room folder, only a retry of that old message can no longer refer to it), so a
            // phone sending one message after another never runs into the cap.
            let mine_count = st.uploads.values().filter(|u| u.device == device).count();
            if mine_count >= rules::MAX_UPLOADS_PER_DEVICE
                && let Some(oldest) = st
                    .uploads
                    .iter()
                    .filter(|(_, u)| u.device == device && matches!(u.state, UpState::Placed(_)))
                    .min_by_key(|(_, u)| u.last)
                    .map(|(k, _)| k.clone())
            {
                st.uploads.remove(&oldest);
            }
            let mine = st.uploads.values().filter(|u| u.device == device);
            let mine_flight = mine.clone().filter(|u| u.in_flight()).count();
            let mine_all = mine.count();
            let flight = st.uploads.values().filter(|u| u.in_flight()).count();
            let reserved: u64 = st.uploads.values().map(Upload::reserved).sum();
            let twice = st
                .uploads
                .values()
                .any(|u| u.device == device && u.client_id == x.client_upload_id);
            if twice
                || mine_flight >= rules::MAX_RECEIVING_PER_DEVICE
                || flight >= rules::MAX_RECEIVING
                || mine_all >= rules::MAX_UPLOADS_PER_DEVICE
                || reserved.saturating_add(x.bytes) > rules::MAX_STAGING_BYTES
            {
                true
            } else if !self.group.attach.on() || self.rooms.emergency() {
                true
            } else {
                let mut name = rules::display_name(&x.name);
                if name.is_empty() {
                    name = "file".to_owned();
                }
                st.uploads.insert(
                    id.clone(),
                    Upload {
                        device: device.to_owned(),
                        room: room.clone(),
                        client_id: x.client_upload_id.clone(),
                        kind: x.kind,
                        name,
                        stem: rules::stem(&x.name),
                        declared: x.bytes,
                        sha,
                        thumb,
                        duration_ms: x.duration_ms,
                        received: 0,
                        queued: 0,
                        state: UpState::Receiving,
                        last: mono(),
                        tx: Some(tx),
                        file: file.clone(),
                    },
                );
                false
            }
        };
        if refused {
            drop(handle);
            let _ = std::fs::remove_file(&file);
            if self.rooms.emergency() {
                return refuse("emergency.locked");
            }
            if !self.group.attach.on() {
                return refuse("attach.disabled");
            }
            return refuse("attach.busy");
        }
        let job = Job {
            id: id.clone(),
            device: device.to_owned(),
            room: room.clone(),
            path: file,
            declared: x.bytes,
            kind: x.kind,
            text_type: x.text_type,
            sha,
        };
        let (ai, live) = (self.clone(), live.clone());
        self.runtime.spawn(async move {
            ai.upload_worker(&live, job, handle, rx).await;
        });
        vec![ready(&id, 0)]
    }

    /// `attach.part` (on the read loop): checked, then handed to the upload's worker. The
    /// answer (`attach.ack`, then `attach.done`/`attach.failed`) comes from the worker; a part
    /// already taken is acknowledged at once and not written again.
    fn attach_part(
        &self,
        device: &str,
        x: AttachPart,
        crid: &str,
    ) -> Result<AiStream, ServerEvent> {
        let c = Some(crid);
        let Some(data) = b64_decode(&x.data, ATTACH_PART_BYTES).filter(|d| !d.is_empty()) else {
            return Err(error(RoomError::Invalid.code(), c));
        };
        let len = data.len() as u64;
        let mut st = self.group.attach.st();
        let Some(u) = st
            .uploads
            .get_mut(&x.upload_id)
            .filter(|u| u.device == device && u.room == x.room_id)
        else {
            return Err(error("attach.unknown", c));
        };
        let ack = |received: u64| {
            ev(
                "attach.ack",
                &x.room_id,
                c,
                json!({"v": wire::EVENT_VERSION, "uploadId": x.upload_id, "received": received}),
            )
        };
        let offset_error = |received: u64| {
            let mut e = error("attach.offset", c);
            e.payload["received"] = json!(received);
            e
        };
        match &u.state {
            UpState::Receiving => {}
            UpState::Checking | UpState::Ready(_) => {
                return if x.offset.saturating_add(len) <= u.declared {
                    Ok(stream_of(vec![ack(u.received)]))
                } else {
                    Err(offset_error(u.received))
                };
            }
            UpState::Sending(_) | UpState::Placed(_) => return Err(error("attach.unknown", c)),
        }
        // A part sent again (already handed on): only acknowledged.
        if x.offset < u.queued && x.offset.saturating_add(len) <= u.queued {
            return Ok(stream_of(vec![ack(u.received)]));
        }
        if x.offset != u.queued {
            return Err(offset_error(u.queued));
        }
        // Past the declared size, or no worker any more: the upload ends here (its slot and
        // staging reservation freed; the worker, seeing its channel closed, deletes the file).
        let dead = |st: &mut AttachSt, code: &str| {
            if let Some(u) = st.uploads.remove(&x.upload_id) {
                drop(u.tx);
                let _ = std::fs::remove_file(&u.file);
            }
            error(code, c)
        };
        if u.queued.saturating_add(len) > u.declared {
            return Err(dead(&mut st, "attach.too_large"));
        }
        let sent = match u.tx.as_ref() {
            None => Err(None),
            Some(tx) => tx
                .try_send(Chunk {
                    data,
                    crid: crid.to_owned(),
                })
                .map_err(Some),
        };
        match sent {
            Ok(()) => {}
            // The phone sent past its window (design §3.2): never waited for here.
            Err(Some(mpsc::error::TrySendError::Full(_))) => return Err(error("attach.busy", c)),
            Err(Some(mpsc::error::TrySendError::Closed(_)) | None) => {
                return Err(dead(&mut st, "attach.write"));
            }
        }
        let Some(u) = st.uploads.get_mut(&x.upload_id) else {
            return Err(error("attach.unknown", c));
        };
        u.queued += len;
        u.last = mono();
        Ok(stream_of(Vec::new()))
    }

    /// One upload's writer: parts in order to its staging file (off the runtime's workers),
    /// the digest as it goes; after the last one the checks. The file is deleted whenever the
    /// upload does not end `Ready` (cancelled, swept, purged, failed).
    async fn upload_worker(
        self: Arc<Self>,
        live: &Arc<Live>,
        job: Job,
        file: std::fs::File,
        mut rx: mpsc::Receiver<Chunk>,
    ) {
        let Job {
            id,
            device,
            room,
            path,
            declared,
            kind,
            text_type,
            sha,
        } = job;
        let mut held = Some((file, <sha2::Sha256 as sha2::Digest>::new()));
        let mut written: u64 = 0;
        let mut last_crid = String::new();
        let outcome: Option<(std::fs::File, [u8; 32])> = loop {
            let Some(Chunk { data, crid }) = rx.recv().await else {
                break None;
            };
            // Tests only: a held writer (a slow disk), so the part window can be filled.
            #[cfg(test)]
            self.group.attach.test_gate().await;
            let Some((mut f, mut ctx)) = held.take() else {
                break None;
            };
            let n = data.len() as u64;
            let r = tokio::task::spawn_blocking(move || {
                use std::io::Write as _;
                let ok = f.write_all(&data).is_ok();
                sha2::Digest::update(&mut ctx, &data);
                (ok, f, ctx)
            })
            .await;
            let Ok((true, f, ctx)) = r else {
                self.upload_failed(live, &id, &device, &room, "attach.write", &crid);
                break None;
            };
            written += n;
            last_crid = crid;
            let gone = {
                let mut st = self.group.attach.st();
                match st.uploads.get_mut(&id) {
                    Some(u) => {
                        u.received = written;
                        u.last = mono();
                        if written == declared {
                            u.state = UpState::Checking;
                            u.tx = None;
                        }
                        false
                    }
                    None => true,
                }
            };
            if gone {
                break None;
            }
            live.outbox.try_send_ai(
                &device,
                &ev(
                    "attach.ack",
                    &room,
                    Some(&last_crid),
                    json!({"v": wire::EVENT_VERSION, "uploadId": id, "received": written}),
                ),
            );
            if written == declared {
                let mut out = [0u8; 32];
                out.copy_from_slice(&sha2::Digest::finalize(ctx));
                break Some((f, out));
            }
            held = Some((f, ctx));
        };
        let Some((f, digest)) = outcome else {
            // Not finished: the file goes (the upload was cancelled, swept or failed).
            drop(held);
            let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
            return;
        };
        // Tests only: held in `Checking` (a slow check), so a cancel can come meanwhile.
        #[cfg(test)]
        self.group.attach.test_gate().await;
        let p = path.clone();
        let checked = tokio::task::spawn_blocking(move || {
            let _ = f.sync_all();
            drop(f);
            if digest != sha {
                return Err("attach.hash");
            }
            finish_file(&p, kind, text_type, declared, sha)
        })
        .await
        .unwrap_or(Err("attach.write"));
        match checked {
            Ok(fin) => {
                let kept = {
                    let mut st = self.group.attach.st();
                    match st.uploads.get_mut(&id) {
                        Some(u) if matches!(u.state, UpState::Checking) => {
                            u.state = UpState::Ready(fin.clone());
                            u.last = mono();
                            true
                        }
                        _ => false,
                    }
                };
                if kept {
                    live.outbox
                        .try_send_ai(&device, &done_event(&room, &id, &fin, Some(&last_crid)));
                } else {
                    let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
                }
            }
            Err(code) => {
                let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(path)).await;
                self.upload_failed(live, &id, &device, &room, code, &last_crid);
            }
        }
    }

    /// The upload ends with `code` (`attach.failed`; it is forgotten: a new one starts over).
    fn upload_failed(
        &self,
        live: &Arc<Live>,
        id: &str,
        device: &str,
        room: &str,
        code: &str,
        crid: &str,
    ) {
        let removed = self.group.attach.st().uploads.remove(id);
        if removed.is_some() {
            live.outbox.try_send_ai(
                device,
                &ev(
                    "attach.failed",
                    room,
                    Some(crid),
                    json!({"v": wire::EVENT_VERSION, "uploadId": id, "code": code}),
                ),
            );
        }
    }

    fn attach_cancel(&self, device: &str, x: &AttachCancel, crid: &str) -> ServerEvent {
        let c = Some(crid);
        let removed = {
            let mut st = self.group.attach.st();
            match st
                .uploads
                .get(&x.upload_id)
                .filter(|u| u.device == device && u.room == x.room_id)
                .map(|u| &u.state)
            {
                None | Some(UpState::Placed(_)) => return error("attach.unknown", c),
                Some(UpState::Sending(_)) => return error("attach.busy", c),
                Some(_) => st.uploads.remove(&x.upload_id),
            }
        };
        if let Some(u) = removed {
            drop_upload(u);
        }
        ev(
            "attach.cancelled",
            &x.room_id,
            c,
            json!({"v": wire::EVENT_VERSION, "uploadId": x.upload_id}),
        )
    }

    async fn attach_thumb(&self, x: AttachThumbGet, crid: &str) -> ServerEvent {
        let c = Some(crid);
        if self.seq_state_blocked(&x.room_id) {
            return error("history.unavailable", c);
        }
        match self
            .log
            .attachment_thumb(x.room_id.clone(), x.attachment_id.clone())
            .await
        {
            Ok(Some(data)) => ev(
                "attach.thumb.result",
                &x.room_id,
                c,
                json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": x.room_id,
                    "attachmentId": x.attachment_id,
                    "data": base64::engine::general_purpose::STANDARD.encode(&data),
                }),
            ),
            Ok(None) | Err(HistoryError::Refused(_)) => error("attach.unknown", c),
            Err(_) => error("history.unavailable", c),
        }
    }

    /// `attach.get`: one part of an indexed image or text, read from the room folder by its
    /// indexed path (`read_room_file_part`); refused when its size or file ID changed.
    async fn attach_get(&self, live: &Arc<Live>, x: AttachGet, crid: &str) -> ServerEvent {
        let c = Some(crid);
        if self.seq_state_blocked(&x.room_id) {
            return error("history.unavailable", c);
        }
        let rec = match self
            .log
            .attachment(x.room_id.clone(), x.attachment_id.clone())
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) | Err(HistoryError::Refused(_)) => return error("attach.unknown", c),
            Err(_) => return error("history.unavailable", c),
        };
        let max_total = match rec.kind.as_str() {
            "image" => rules::MAX_IMAGE_BYTES,
            "text" => rules::MAX_TEXT_GET_BYTES,
            _ => return error("attach.type", c),
        };
        if rec.bytes > max_total {
            return error("attach.too_large", c);
        }
        let part_len = ATTACH_GET_PART_BYTES as u64;
        let parts = rec.bytes.div_ceil(part_len).max(1);
        if u64::from(x.part) >= parts {
            return error(RoomError::Invalid.code(), c);
        }
        let Some(store) = self.talk() else {
            return error("attach.folder", c);
        };
        let settings = match store.settings().await {
            Ok(Some(s)) => s,
            _ => return error("attach.folder", c),
        };
        let Some(folder) = self.view(live, &x.room_id).and_then(|v| v.folder) else {
            return error("attach.folder", c);
        };
        let offset = u64::from(x.part) * part_len;
        let len = usize::try_from(part_len.min(rec.bytes - offset)).unwrap_or(0);
        let rel = rec.rel_path.clone();
        let read = tokio::task::spawn_blocking(move || {
            store.read_upload(&settings, &folder, &rel, offset, len, max_total)
        })
        .await
        .unwrap_or(Err("attach.changed"));
        let data = match read {
            Ok((data, size, id)) if size == rec.bytes && id == rec.file_id && data.len() == len => {
                data
            }
            Ok(_) => return error("attach.changed", c),
            Err(code) => return error(code, c),
        };
        ev(
            "attach.get.result",
            &x.room_id,
            c,
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": x.room_id,
                "attachmentId": x.attachment_id,
                "mime": rec.mime,
                "bytes": rec.bytes,
                "part": x.part,
                "parts": parts,
                "data": base64::engine::general_purpose::STANDARD.encode(&data),
            }),
        )
    }

    /// `message.send{attachments}` in a chat room: the checks that need no wait, then (on a
    /// task) the write to the room folder, the index, and the group's `message.send`.
    pub(super) fn attach_send(
        self: &Arc<Self>,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        room: &str,
        m: MessageSend,
        crid: &str,
    ) -> Result<AiStream, Box<ServerEvent>> {
        let c = Some(crid);
        let refuse = |code: &str| Err(Box::new(error(code, c)));
        let device = rec.device_id.clone();
        if !self.group_allows(live, room, &device, RoomPermission::Exec) {
            return refuse(RoomError::PermDenied.code());
        }
        if self.rooms.emergency() {
            self.group.attach.purge(false);
            return refuse(AiError::EmergencyLocked.code());
        }
        if !self.group.attach.on() {
            return refuse("attach.disabled");
        }
        // Never with a secret (not stored, while the files stay) nor a CLI command (written as
        // it is): design §2.1, SEC-ATT-07.
        if m.secret {
            return refuse("attach.with_secret");
        }
        if let Ok(p) = parse_routing(&m.text)
            && relay::is_command(&p.body)
        {
            return refuse("attach.with_command");
        }
        if m.text.len() > bridge_pty::input::MAX_TEXT_BYTES - TEXT_RESERVE {
            return refuse(AiError::TooLarge.code());
        }
        if self.seq_state_blocked(room) {
            return refuse("history.unavailable");
        }
        let ids = m.attachments.clone().unwrap_or_default();
        if ids.is_empty() || ids.len() > MAX_ATTACHMENTS_PER_MESSAGE {
            return refuse("attach.too_many");
        }
        let mut seen = std::collections::HashSet::new();
        if !ids.iter().all(|i| seen.insert(i.as_str())) {
            return refuse(RoomError::Invalid.code());
        }
        // Take them: each this device's, this room's, done (checked) or placed.
        {
            let mut st = self.group.attach.st();
            let mut total: u64 = 0;
            for id in &ids {
                let Some(u) = st
                    .uploads
                    .get(id)
                    .filter(|u| u.device == device && u.room == room)
                else {
                    return refuse("attach.unknown");
                };
                total += match &u.state {
                    UpState::Ready(f) => f.bytes,
                    UpState::Placed(r) => r.bytes,
                    _ => return refuse("attach.not_ready"),
                };
            }
            if total > rules::MAX_MESSAGE_BYTES {
                return refuse("attach.too_many");
            }
            for id in &ids {
                if let Some(u) = st.uploads.get_mut(id) {
                    let s = std::mem::replace(&mut u.state, UpState::Receiving);
                    u.state = match s {
                        UpState::Ready(f) => UpState::Sending(f),
                        other => other,
                    };
                }
            }
        }
        let (tx, rx) = mpsc::channel(1);
        let (ai, live, rec, room, crid) = (
            self.clone(),
            live.clone(),
            rec.clone(),
            room.to_owned(),
            crid.to_owned(),
        );
        self.runtime.spawn(async move {
            let e = ai.attach_send_run(&live, &rec, &room, m, ids, &crid).await;
            let _ = tx.send(e).await;
        });
        Ok(AiStream { events: rx })
    }

    async fn attach_send_run(
        self: &Arc<Self>,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        room: &str,
        m: MessageSend,
        ids: Vec<String>,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        // What this send writes (`Sending`), in the message's order, with what it has.
        struct Item {
            id: String,
            fin: Option<Final>,
            placed: Option<AttachmentRecord>,
            file: PathBuf,
            stem: String,
            name: String,
            thumb: Option<Vec<u8>>,
            duration_ms: Option<u64>,
        }
        let items: Vec<Item> = {
            let st = self.group.attach.st();
            ids.iter()
                .filter_map(|id| {
                    let u = st.uploads.get(id)?;
                    let (fin, placed) = match &u.state {
                        UpState::Sending(f) => (Some(f.clone()), None),
                        UpState::Placed(r) => (None, Some((**r).clone())),
                        _ => return None,
                    };
                    Some(Item {
                        id: id.clone(),
                        fin,
                        placed,
                        file: u.file.clone(),
                        stem: u.stem.clone(),
                        name: u.name.clone(),
                        thumb: u.thumb.clone(),
                        duration_ms: u.duration_ms,
                    })
                })
                .collect()
        };
        let new_ids: Vec<String> = items
            .iter()
            .filter(|i| i.fin.is_some())
            .map(|i| i.id.clone())
            .collect();
        // Anything gone meanwhile (the lock, the switch): the whole message is refused.
        if items.len() != ids.len() {
            self.attach_unsend(&new_ids, &[], None).await;
            return error("attach.unknown", c);
        }
        let (Some(store), Some(folder)) = (
            self.talk(),
            self.view(live, room).and_then(|v| v.folder),
        ) else {
            self.attach_unsend(&new_ids, &[], None).await;
            return error("attach.folder", c);
        };
        let settings = match store.settings().await {
            Ok(Some(s)) => s,
            _ => {
                self.attach_unsend(&new_ids, &[], None).await;
                return error("attach.folder", c);
            }
        };
        let prefix = rules::time_prefix(name_time());
        let files: Vec<UploadFile> = items
            .iter()
            .filter_map(|i| {
                let f = i.fin.as_ref()?;
                Some(UploadFile {
                    staging: i.file.clone(),
                    prefix: prefix.clone(),
                    stem: i.stem.clone(),
                    ext: f.det.ext,
                    bytes: f.bytes,
                })
            })
            .collect();
        let placed: Vec<PlacedUpload> = if files.is_empty() {
            Vec::new()
        } else {
            let (s2, set2, fo2) = (store.clone(), settings.clone(), folder.clone());
            match tokio::task::spawn_blocking(move || s2.place_uploads(&set2, &fo2, &files)).await
            {
                Ok(Ok(p)) => p,
                Ok(Err(code)) => {
                    self.attach_unsend(&new_ids, &[], None).await;
                    return error(code, c);
                }
                Err(_) => {
                    self.attach_unsend(&new_ids, &[], None).await;
                    return error("attach.write", c);
                }
            }
        };
        // The index rows of what was written now (sealed, with the thumbnail).
        let at = now_secs();
        let mut records: Vec<AttachmentRecord> = Vec::new();
        let mut placed_iter = placed.iter();
        let mut all: Vec<AttachmentRecord> = Vec::new();
        for i in &items {
            let r = match (&i.fin, &i.placed) {
                (_, Some(r)) => r.clone(),
                (Some(f), None) => {
                    let Some(p) = placed_iter.next() else {
                        self.attach_unsend(&new_ids, &placed, Some((&store, &settings, &folder)))
                            .await;
                        return error("attach.write", c);
                    };
                    let r = AttachmentRecord {
                        room_id: room.to_owned(),
                        attachment_id: i.id.clone(),
                        device_id: device.to_owned(),
                        kind: f.det.kind.as_str().to_owned(),
                        mime: f.det.mime.to_owned(),
                        rel_path: p.rel_path.clone(),
                        display_name: i.name.clone(),
                        bytes: p.bytes,
                        sha256: sha256_text(&f.sha),
                        file_id: p.file_id,
                        width: f.det.width,
                        height: f.det.height,
                        duration_ms: i.duration_ms,
                        thumb: i.thumb.is_some(),
                        at,
                    };
                    records.push(r.clone());
                    r
                }
                (None, None) => unreachable!("an item is either new or placed"),
            };
            all.push(r);
        }
        let mut put: Vec<String> = Vec::new();
        for (r, i) in records.iter().zip(items.iter().filter(|i| i.fin.is_some())) {
            let row = NewAttachment {
                record: r.clone(),
                thumb: i.thumb.clone(),
            };
            if let Err(e) = self.log.put_attachment(row).await {
                self.attach_rows_delete(room, &put).await;
                self.attach_unsend(&new_ids, &placed, Some((&store, &settings, &folder)))
                    .await;
                return match e {
                    HistoryError::Refused(_) => error(RoomError::Invalid.code(), c),
                    _ => error("history.unavailable", c),
                };
            }
            put.push(r.attachment_id.clone());
        }
        let attached = Attached {
            payload: all.iter().map(user_entry).collect(),
            lines: all
                .iter()
                .map(|r| {
                    rules::block_line(
                        &r.rel_path,
                        &r.kind,
                        &r.mime,
                        r.bytes,
                        r.width.zip(r.height),
                        r.duration_ms,
                    )
                })
                .collect(),
            note: rules::transcript_note(
                &all.iter()
                    .map(|r| (r.rel_path.clone(), r.kind.clone()))
                    .collect::<Vec<_>>(),
            ),
        };
        // The switch or the emergency lock came while the files were written: nothing goes.
        if !self.group.attach.on() || self.rooms.emergency() {
            let code = if self.rooms.emergency() {
                AiError::EmergencyLocked.code()
            } else {
                "attach.disabled"
            };
            self.attach_rows_delete(room, &put).await;
            self.attach_unsend(&new_ids, &placed, Some((&store, &settings, &folder)))
                .await;
            return error(code, c);
        }
        let e = self.group_message_send(live, rec, room, m, crid, Some(attached));
        if e.kind != "message.accepted" {
            // Refused (a route error, a lock, a full queue): nothing of it stays.
            self.attach_rows_delete(room, &put).await;
            self.attach_unsend(&new_ids, &placed, Some((&store, &settings, &folder)))
                .await;
            return e;
        }
        // Sent: staging goes, the uploads stay placed (a retry refers to the same files).
        let mut gone_files = Vec::new();
        {
            let mut st = self.group.attach.st();
            for r in &records {
                if let Some(u) = st.uploads.get_mut(&r.attachment_id) {
                    u.state = UpState::Placed(Box::new(r.clone()));
                    u.last = mono();
                    u.thumb = None;
                    gone_files.push(u.file.clone());
                }
            }
        }
        let _ = tokio::task::spawn_blocking(move || {
            for f in gone_files {
                let _ = std::fs::remove_file(f);
            }
        })
        .await;
        for r in &records {
            let detail = format!(
                "room={} kind={} bytes={} sha256={}",
                r.room_id,
                r.kind,
                r.bytes,
                r.sha256.trim_start_matches("sha256:")
            );
            let note = AuditNote {
                at: OffsetDateTime::now_utc(),
                event: AuditEvent::AttachPlaced,
                device_id: Some(device.to_owned()),
                detail: Some(detail),
            };
            if store.record_audit(note).await.is_err() {
                tracing::warn!("an attachment's audit entry could not be written");
            }
        }
        e
    }

    /// A send that did not happen: what it wrote to the room folder is removed (each only
    /// while it is still that file), and its uploads are `Ready` again (staging kept); one
    /// gone meanwhile has its staging file deleted.
    async fn attach_unsend(
        &self,
        ids: &[String],
        placed: &[PlacedUpload],
        at: Option<(&Arc<dyn TalkStore>, &AiSettings, &ChatFolderRecord)>,
    ) {
        if let Some((store, settings, folder)) = at
            && !placed.is_empty()
        {
            let (s, set, fo, p) = (
                store.clone(),
                settings.clone(),
                folder.clone(),
                placed.to_vec(),
            );
            let _ = tokio::task::spawn_blocking(move || s.remove_uploads(&set, &fo, &p)).await;
        }
        let mut orphans = Vec::new();
        {
            let mut st = self.group.attach.st();
            let still = self.group.attach.on() && !self.rooms.emergency();
            for id in ids {
                let Some(u) = st.uploads.get_mut(id) else {
                    continue;
                };
                let s = std::mem::replace(&mut u.state, UpState::Receiving);
                match s {
                    UpState::Sending(f) if still => {
                        u.state = UpState::Ready(f);
                        u.last = mono();
                    }
                    UpState::Sending(_) => {
                        // The lock or the switch came meanwhile: it goes now.
                        if let Some(u) = st.uploads.remove(id) {
                            orphans.push(u.file);
                        }
                    }
                    other => u.state = other,
                }
            }
        }
        for f in orphans {
            let _ = std::fs::remove_file(f);
        }
    }

    async fn attach_rows_delete(&self, room: &str, ids: &[String]) {
        for id in ids {
            let _ = self
                .log
                .delete_attachment(room.to_owned(), id.clone())
                .await;
        }
    }

    /// The group's tick: stalled and unsent uploads go, placed ones are forgotten after a day;
    /// under the emergency lock every upload not sent goes.
    pub(super) fn attach_tick(&self) {
        if self.rooms.emergency() {
            self.group.attach.purge(false);
        }
        let now = mono();
        let stall = Duration::from_secs(rules::STALL_SECS);
        let unsent = Duration::from_secs(rules::UNSENT_SECS);
        let gone: Vec<Upload> = {
            let mut st = self.group.attach.st();
            let ids: Vec<String> = st
                .uploads
                .iter()
                .filter(|(_, u)| {
                    let age = now.saturating_duration_since(u.last);
                    match u.state {
                        UpState::Receiving => age >= stall,
                        UpState::Ready(_) | UpState::Placed(_) => age >= unsent,
                        UpState::Checking | UpState::Sending(_) => false,
                    }
                })
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter().filter_map(|k| st.uploads.remove(&k)).collect()
        };
        for u in gone {
            drop_upload(u);
        }
    }

    /// **Tests only**: the staging folder.
    #[cfg(test)]
    pub(crate) fn set_attach_staging_for_test(&self, dir: Option<PathBuf>) {
        self.group.attach.set_staging(dir);
    }

    /// **Tests only**: hold every upload's writer until `permits` are added to the returned
    /// semaphore.
    #[cfg(test)]
    pub(crate) fn hold_attach_writes_for_test(&self) -> Arc<tokio::sync::Semaphore> {
        let s = Arc::new(tokio::sync::Semaphore::new(0));
        *self.group.attach.gate.lock().unwrap_or_else(|p| p.into_inner()) = Some(s.clone());
        s
    }

    /// **Tests only**: uploads the table has now.
    #[cfg(test)]
    pub(crate) fn attach_uploads_for_test(&self) -> usize {
        self.group.attach.st().uploads.len()
    }

    /// **Tests only**: the per-minute budgets start again (many uploads in one test).
    #[cfg(test)]
    pub(crate) fn reset_attach_budgets_for_test(&self) {
        *self.group.attach.budgets.lock().unwrap_or_else(|p| p.into_inner()) = Budgets::default();
    }

    /// **Tests only**: the free space the staging volume reports (`None`: the real one).
    #[cfg(test)]
    pub(crate) fn set_attach_disk_free_for_test(&self, free: Option<u64>) {
        *self.group.attach.disk_free.lock().unwrap_or_else(|p| p.into_inner()) = free;
    }

    /// **Tests only**: a checked upload's size as if it were `bytes`.
    #[cfg(test)]
    pub(crate) fn set_attach_bytes_for_test(&self, id: &str, bytes: u64) {
        if let Some(u) = self.group.attach.st().uploads.get_mut(id)
            && let UpState::Ready(f) = &mut u.state
        {
            f.bytes = bytes;
        }
    }
}

/// `message.user.attachments[]` of an indexed attachment (no bytes).
fn user_entry(r: &AttachmentRecord) -> Value {
    let mut v = json!({
        "id": r.attachment_id,
        "kind": r.kind,
        "mime": r.mime,
        "name": r.display_name,
        "path": r.rel_path,
        "bytes": r.bytes,
        "thumb": r.thumb,
    });
    if let Some(w) = r.width {
        v["width"] = json!(w);
    }
    if let Some(h) = r.height {
        v["height"] = json!(h);
    }
    if r.kind == "video"
        && let Some(d) = r.duration_ms
    {
        v["durationMs"] = json!(d);
    }
    v
}

fn done_event(room: &str, id: &str, f: &Final, crid: Option<&str>) -> ServerEvent {
    let mut p = json!({
        "v": wire::EVENT_VERSION,
        "uploadId": id,
        "kind": f.det.kind.as_str(),
        "mime": f.det.mime,
        "bytes": f.bytes,
        "sha256": sha256_text(&f.sha),
    });
    if let Some(w) = f.det.width {
        p["width"] = json!(w);
    }
    if let Some(h) = f.det.height {
        p["height"] = json!(h);
    }
    ev("attach.done", room, crid, p)
}

/// The checks after the digest (blocking): the type by the bytes; an image whose metadata
/// went is written again, with its new size and digest.
fn finish_file(
    path: &Path,
    kind: AttachKind,
    text_type: Option<TextType>,
    declared: u64,
    sha: [u8; 32],
) -> Result<Final, &'static str> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let size = std::fs::metadata(path).map_err(|_| "attach.write")?.len();
    if size != declared {
        return Err("attach.write");
    }
    match kind {
        AttachKind::Image | AttachKind::Text => {
            let bytes = std::fs::read(path).map_err(|_| "attach.write")?;
            if kind == AttachKind::Text {
                let det = rules::check_text(&bytes, text_type)?;
                return Ok(Final {
                    det,
                    bytes: size,
                    sha,
                });
            }
            let (det, kept) = rules::check_image(bytes)?;
            if kept.len() as u64 != size {
                std::fs::write(path, &kept).map_err(|_| "attach.write")?;
            }
            Ok(Final {
                det,
                bytes: kept.len() as u64,
                sha: bridge_security::rng::sha256(&kept),
            })
        }
        AttachKind::Pdf | AttachKind::Video => {
            let mut f = std::fs::File::open(path).map_err(|_| "attach.write")?;
            let mut head = [0u8; 16];
            let n = f.read(&mut head).map_err(|_| "attach.write")?;
            let det = if kind == AttachKind::Pdf {
                let from = size.saturating_sub(1024);
                f.seek(SeekFrom::Start(from)).map_err(|_| "attach.write")?;
                let mut tail = Vec::new();
                f.read_to_end(&mut tail).map_err(|_| "attach.write")?;
                rules::check_pdf(&head[..n], &tail, size)?
            } else {
                rules::check_video(&head[..n], size)?
            };
            // Unchanged: the declared digest is the file's (checked before).
            drop(f);
            Ok(Final {
                det,
                bytes: size,
                sha,
            })
        }
    }
}
