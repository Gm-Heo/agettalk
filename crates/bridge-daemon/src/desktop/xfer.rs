//! `desktop_file_transfer` (design `agent-desktop-vm.md` §7, owner decision 2026-12-18): files
//! between the calling room's folder and the VM.
//!
//! * **Host side**: only `vm-exchange/<name>` of the calling lane's room folder, and only the
//!   Bridge touches it ([`VmExchange`], wired by the rooms over `bridge_os::chat_root`): `name`
//!   is one plain name (`mcp::desktop_tools::exchange_name_ok`, checked again by the host's
//!   read and write), no link, junction or other reparse point anywhere on the way and never
//!   followed, a hard link refused; a pulled file is always **new** (never overwritten) and
//!   gets a `Zone.Identifier` (Internet) mark. At most [`MAX_TRANSFER_BYTES`].
//! * **Guest side**: bytes only (`xfer.put`/`xfer.get`, `MAX_CHUNK` per request); the guest
//!   never gets a host path.
//! * **Within the MCP call's time**: chunks go on while the call has time left; then the agent
//!   is told how far it got and calls again with the same arguments, which goes on from there
//!   (kept [`XFER_KEEP`] for the same agent, one transfer at a time). A chunk that fails drops
//!   the transfer (the next call starts again from byte 0). A pulled file is buffered in memory
//!   and written once it is whole; a pushed file must stay the same file (size and file ID).

use std::future::Future;
use std::pin::Pin;

use bridge_storage::exec_profiles::FileIdRecord;
use bridge_vm::guest_proto::{self as gp, GuestRequest, GuestResponse};

use super::guest::guest_error;
use super::*;
use crate::mcp::desktop_tools::{Direction, Transfer};

/// The folder of a room folder that `desktop_file_transfer` uses.
pub const VM_EXCHANGE_DIR: &str = "vm-exchange";
/// The largest file `desktop_file_transfer` copies (a pulled one is held in memory until whole).
pub const MAX_TRANSFER_BYTES: u64 = 32 * 1024 * 1024;
/// A transfer cut by its call's time is kept this long for the next same call.
const XFER_KEEP: Duration = Duration::from_secs(5 * 60);

pub type ExchangeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A host file as a read saw it: a later read must see the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExchangeSeen {
    pub size: u64,
    pub file_id: FileIdRecord,
}

/// Why the room's `vm-exchange` file could not be read or written. Never a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeFault {
    /// The caller has no room folder now (not a live lane of a room, a room without its own
    /// folder, the AI root not set or not usable).
    NoFolder,
    /// No such file.
    NotFound,
    /// The name is taken (a pull never overwrites).
    Exists,
    /// The name, the `vm-exchange` folder or the file is refused: a link, junction or other
    /// reparse point, a hard link, not a regular file, a name the rules refuse.
    Refused,
    /// Over [`MAX_TRANSFER_BYTES`].
    TooLarge,
    /// The file or a folder on the way changed between the looks.
    Changed,
    /// Not enough free space on the room folder's volume.
    Disk,
    /// It could not be written (what was written was removed).
    Write,
}

/// The rooms' side of `desktop_file_transfer`: `vm-exchange/<name>` in the room folder of the
/// caller's lane, checked for every call (blocking work off the runtime's workers).
pub trait VmExchange: Send + Sync {
    /// At most `len` bytes from `offset` of the file, and what it is (at most `max_total` bytes
    /// in all).
    fn read(
        &self,
        caller: Arc<Binding>,
        name: String,
        offset: u64,
        len: usize,
        max_total: u64,
    ) -> ExchangeFuture<'_, Result<(Vec<u8>, ExchangeSeen), ExchangeFault>>;
    /// Nothing has that name yet (no file, folder or link).
    fn check_free(
        &self,
        caller: Arc<Binding>,
        name: String,
    ) -> ExchangeFuture<'_, Result<(), ExchangeFault>>;
    /// A **new** file with `bytes`, marked as downloaded from the Internet; its size.
    fn place(
        &self,
        caller: Arc<Binding>,
        name: String,
        bytes: Vec<u8>,
    ) -> ExchangeFuture<'_, Result<u64, ExchangeFault>>;
}

/// A transfer under way (see the module docs).
pub(super) struct Xfer {
    /// (lane, agent) of the caller.
    pub(super) holder: (String, String),
    key: (Direction, String, String),
    /// Bytes done.
    offset: u64,
    /// The file's size (known after the first chunk).
    size: u64,
    /// Chunks done.
    chunks: u32,
    /// A push: the host file as first read.
    seen: Option<ExchangeSeen>,
    /// A pull: the bytes so far.
    buf: Vec<u8>,
    at: Instant,
}

/// How a run of chunks ended.
enum Step {
    Done(ToolOutcome),
    /// Out of time: kept for the next call.
    More,
    Failed(ToolOutcome),
}

fn fault(f: ExchangeFault, name: &str) -> ToolOutcome {
    let n = format!("{VM_EXCHANGE_DIR}/{name}");
    match f {
        ExchangeFault::NoFolder => err(
            "desktop.xfer_no_folder",
            "your room has no folder the Bridge can use now (file transfer needs a room with its \
             own folder and your lane running)",
        ),
        ExchangeFault::NotFound => err(
            "desktop.not_found",
            &format!("{n} is not in your room folder: save the file there first"),
        ),
        ExchangeFault::Exists => err(
            "desktop.exists",
            &format!("{n} already exists: choose another name (files are never overwritten)"),
        ),
        ExchangeFault::Refused => err(
            "desktop.xfer_refused",
            &format!(
                "{n} is refused: the name, the {VM_EXCHANGE_DIR} folder or the file is a link, \
                 junction, hard link or not a plain file"
            ),
        ),
        ExchangeFault::TooLarge => err(
            "desktop.too_large",
            &format!(
                "the file is larger than {} MiB",
                MAX_TRANSFER_BYTES / (1024 * 1024)
            ),
        ),
        ExchangeFault::Changed => changed(),
        ExchangeFault::Disk => err(
            "desktop.disk_full",
            "not enough free space for it on the PC",
        ),
        ExchangeFault::Write => err(
            "desktop.failed",
            &format!("{n} could not be written; nothing was kept"),
        ),
    }
}

fn changed() -> ToolOutcome {
    err(
        "desktop.xfer_changed",
        "the file changed during the transfer; nothing more was copied: call again to start over",
    )
}

/// Clears the "a transfer runs" mark when the call ends or its future is dropped.
struct Running<'a>(&'a DesktopManager);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.lock().xfer_running = false;
    }
}

impl DesktopManager {
    pub(super) async fn transfer(&self, caller: &Binding, t: Transfer) -> ToolOutcome {
        let Some(ex) = self.exchange.get().cloned() else {
            return err(
                "desktop.xfer_unavailable",
                "file transfer is not available on this Bridge",
            );
        };
        let holder = match self.admit(caller) {
            Ok(h) => h,
            Err(o) => return o,
        };
        let key = (t.direction, t.name.clone(), t.vm_path.clone());
        let mut x = {
            let mut s = self.lock();
            if s.xfer_running {
                return err(
                    "desktop.busy",
                    "a file transfer is under way; wait for it to end",
                );
            }
            s.xfer_running = true;
            // Any other transfer (or one kept too long) is dropped.
            match s.xfer.take() {
                Some(x) if x.holder == holder && x.key == key && x.at.elapsed() < XFER_KEEP => x,
                _ => Xfer {
                    holder: holder.clone(),
                    key,
                    offset: 0,
                    size: 0,
                    chunks: 0,
                    seen: None,
                    buf: Vec::new(),
                    at: Instant::now(),
                },
            }
        };
        let _running = Running(self);
        let caller = Arc::new(caller.clone());
        // The call's own time, less a margin for the answer.
        let end = Instant::now() + self.call_timeout.saturating_sub(self.call_timeout / 8);
        let step = match t.direction {
            Direction::ToVm => self.push(ex.as_ref(), &caller, &t, &mut x, end).await,
            Direction::FromVm => self.pull(ex.as_ref(), &caller, &t, &mut x, end).await,
        };
        let _ = self.take_lease(&holder, Instant::now());
        match step {
            Step::Done(o) | Step::Failed(o) => o,
            Step::More => {
                let (done, size) = (x.offset, x.size);
                x.at = Instant::now();
                // Not kept under the emergency lock.
                if !self.is_locked() {
                    self.lock().xfer = Some(x);
                }
                ToolOutcome::ok(
                    format!(
                        "copied {done} of {size} bytes so far: call desktop_file_transfer again \
                         with the same arguments to continue"
                    ),
                    Some(json!({"done": false, "bytes": done, "size": size})),
                )
            }
        }
    }

    /// Whether another chunk may start before `end`, and its limit.
    fn chunk_time(&self, end: Instant) -> Option<Duration> {
        let left = end.saturating_duration_since(Instant::now());
        (left >= self.call_timeout / 4).then(|| left.min(self.call_timeout))
    }

    /// Room folder → VM.
    async fn push(
        &self,
        ex: &dyn VmExchange,
        caller: &Arc<Binding>,
        t: &Transfer,
        x: &mut Xfer,
        end: Instant,
    ) -> Step {
        loop {
            if x.chunks > 0 && x.offset >= x.size {
                return Step::Done(ToolOutcome::ok(
                    format!(
                        "copied {} bytes from {VM_EXCHANGE_DIR}/{} to {} in the VM",
                        x.size, t.name, t.vm_path
                    ),
                    Some(json!({"done": true, "bytes": x.size, "size": x.size})),
                ));
            }
            let Some(limit) = self.chunk_time(end) else {
                return Step::More;
            };
            let read = ex
                .read(
                    caller.clone(),
                    t.name.clone(),
                    x.offset,
                    gp::MAX_CHUNK,
                    MAX_TRANSFER_BYTES,
                )
                .await;
            let (data, seen) = match read {
                Ok(v) => v,
                Err(f) => return Step::Failed(fault(f, &t.name)),
            };
            match x.seen {
                None => {
                    x.seen = Some(seen);
                    x.size = seen.size;
                }
                Some(first) if first != seen => return Step::Failed(changed()),
                Some(_) => {}
            }
            let want = (x.size - x.offset.min(x.size)).min(gp::MAX_CHUNK as u64);
            if data.len() as u64 != want {
                return Step::Failed(changed());
            }
            let req = GuestRequest::XferPut {
                path: t.vm_path.clone(),
                offset: x.offset,
                data: base64::engine::general_purpose::STANDARD.encode(&data),
            };
            match self.guest_ask(&req, limit).await {
                Ok(GuestResponse::Wrote { size }) if size == x.offset + want => {
                    x.offset = size;
                    x.chunks += 1;
                }
                Ok(GuestResponse::Error { code, message }) => {
                    return Step::Failed(guest_error(code, &message));
                }
                Ok(_) => {
                    return Step::Failed(err(
                        "desktop.failed",
                        "the program inside the VM answered something else; call again to \
                         start over",
                    ));
                }
                Err(f) => return Step::Failed(self.guest_failed(f).await),
            }
        }
    }

    /// VM → a new file in the room folder.
    async fn pull(
        &self,
        ex: &dyn VmExchange,
        caller: &Arc<Binding>,
        t: &Transfer,
        x: &mut Xfer,
        end: Instant,
    ) -> Step {
        if x.chunks == 0
            && let Err(f) = ex.check_free(caller.clone(), t.name.clone()).await
        {
            return Step::Failed(fault(f, &t.name));
        }
        loop {
            if x.chunks > 0 && x.offset >= x.size {
                let bytes = std::mem::take(&mut x.buf);
                return match ex.place(caller.clone(), t.name.clone(), bytes).await {
                    Ok(n) => Step::Done(ToolOutcome::ok(
                        format!(
                            "copied {n} bytes from {} in the VM to {VM_EXCHANGE_DIR}/{} in your \
                             room folder (marked as downloaded from the Internet)",
                            t.vm_path, t.name
                        ),
                        Some(json!({"done": true, "bytes": n, "size": n})),
                    )),
                    Err(f) => Step::Failed(fault(f, &t.name)),
                };
            }
            let Some(limit) = self.chunk_time(end) else {
                return Step::More;
            };
            let req = GuestRequest::XferGet {
                path: t.vm_path.clone(),
                offset: x.offset,
                limit: gp::MAX_CHUNK as u32,
            };
            let c = match self.guest_ask(&req, limit).await {
                Ok(GuestResponse::Chunk(c)) => c,
                Ok(GuestResponse::Error { code, message }) => {
                    return Step::Failed(guest_error(code, &message));
                }
                Ok(_) => {
                    return Step::Failed(err(
                        "desktop.failed",
                        "the program inside the VM answered something else; call again to \
                         start over",
                    ));
                }
                Err(f) => return Step::Failed(self.guest_failed(f).await),
            };
            if c.size > MAX_TRANSFER_BYTES {
                return Step::Failed(fault(ExchangeFault::TooLarge, &t.name));
            }
            if x.chunks == 0 {
                x.size = c.size;
            } else if c.size != x.size {
                return Step::Failed(changed());
            }
            // `decode_response` held the chunk to `MAX_CHUNK`; it must also fit the file.
            let Ok(data) = base64::engine::general_purpose::STANDARD.decode(&c.data) else {
                return Step::Failed(changed());
            };
            let next = x.offset + data.len() as u64;
            if next > x.size || (data.is_empty() && x.offset < x.size) {
                return Step::Failed(changed());
            }
            x.buf.extend_from_slice(&data);
            x.offset = next;
            x.chunks += 1;
        }
    }
}
