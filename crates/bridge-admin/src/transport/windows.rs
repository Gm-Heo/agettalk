//! Windows named pipes. See the parent module for the order of checks and the limits.
//!
//! # Name and data directory
//! The name comes from the user SID and the data directory's volume serial and file ID, so
//! different spellings of one directory, and junctions to it, give the same name.
//!
//! The server keeps the directory open **without** delete sharing until every instance is
//! closed. While the daemon runs, Windows therefore refuses to rename, delete or replace that
//! directory, and the name can't come to mean another one. A junction in the path can still be
//! pointed elsewhere. Clients then calculate another name and report that the daemon is
//! unreachable (or find the daemon of that other directory). They never reach the wrong
//! directory's daemon through a stale name, as long as they make a new [`AdminTarget`] for
//! every connection. Clients never hold the directory open. Open the store before binding, so
//! that both use the same directory.
//!
//! # No mio on the server
//! The server's instances are plain overlapped handles. **They belong to no completion port, no
//! Tokio runtime and no reactor**; only the client uses Tokio's pipe. Handing a checked
//! connection to Tokio, as before, can't be combined with cleanup on another thread. Read in
//! mio 1.2.5 and Tokio 1.54.1:
//! - mio's `NamedPipe::disconnect` calls `DisconnectNamedPipe` **while it holds the pipe's
//!   mutex**. mio's completion handlers (`read_done`, `write_done`, `event_done`) take the same
//!   mutex on the thread that runs Tokio's I/O driver. A disconnect that is stuck on *any*
//!   thread would therefore stop the I/O of the whole runtime, LockNow included. mio always
//!   has a read pending, so such a completion is to be expected.
//! - Calling `DisconnectNamedPipe` without mio leaves the old client's bytes in mio's buffer.
//!   mio clears it only after its own disconnect succeeds, and a second one fails.
//! - A handle can't move to a new mio object: it stays with its first completion port.
//! - Dropping Tokio's pipe changes the registration and the reactor of *its* runtime, which
//!   may have ended by then.
//!
//! Without mio, nothing here depends on a runtime's threads or lifetime, and nothing is ever
//! read ahead, before or after the peer check. In exchange, an accepted connection also
//! depends on the I/O thread, not only new ones.
//!
//! # Instances
//! All [`PIPE_INSTANCES`] exist before [`AdminListener::bind`] returns. Each is always owned by
//! exactly one of these:
//! - the **listener** ([`Waiting`]: a pending connect);
//! - a **connection** ([`Lease`]), except during the peer check;
//! - **its own worker** or that worker's one place for a task ([`Task`]): during the peer check
//!   and cleanup, and while it waits for the I/O thread's answer. This is the only way back to
//!   the listener;
//! - the answer to a peer check that has passed ([`CheckState::Passed`]), until its requester
//!   takes it or is dropped.
//!
//! They are never closed or recreated while the listener or any connection exists, so no slot
//! becomes free. [`Instance`] has no destructor that closes its pipe: only [`Instance::close`]
//! does. If one is dropped in any other way, such as in a panic, its slot stays taken.
//!
//! A used instance is disconnected, which discards its unread bytes both ways, and then
//! listens again. It can't be used before that has finished. If disconnecting fails, or a
//! connect **certainly didn't start** ([`NotStarted`]) or **certainly ended** with an error, its
//! worker keeps the instance and tries again later ([`retry_delay`]). Until then it isn't
//! listening, so no client can get in, and it is still open, so its slot isn't free.
//!
//! If the I/O thread took a start but hasn't answered within [`START_WAIT`], the instance waits
//! for that answer with its worker ([`Phase::Unanswered`]). Nobody else can use it meanwhile.
//! Once the answer is there, the operation is ended and confirmed like any other, and then the
//! instance is disconnected and listens again. See "Who owns an operation" at [`DirectOp`].
//!
//! If an operation's end **can't be confirmed** (the I/O thread ended without answering, or
//! cancelling it isn't confirmed in time), the instance is *broken*. It stays open but is never
//! used again: Windows may still write to the operation's memory, and take the next client's
//! bytes. There is no way back, even if the operation is later seen to end.
//!
//! # Threads
//! There are exactly `PIPE_INSTANCES + 1`, created by `bind`, with [`THREAD_STACK`] each. None
//! is ever replaced: replacing stuck threads would have no limit.
//! - [`IoThread`] starts every operation and waits for their events. That is all it does. It
//!   never cancels or waits for one, never disconnects, and never closes a pipe or the
//!   directory (only the events of operations that have gone). So it doesn't matter which
//!   thread calls `accept`, reads or drops a connection, or whether that thread exits. Every operation that can exist has its own place there ([`Starts`]), so no instance
//!   can use up another one's.
//! - **One [`Worker`] for each instance** does everything else on it that can block, one step at
//!   a time and in order: the peer check, cancel, wait for the end, disconnect, listen again
//!   (through the I/O thread), close. Waiting for a start or for an end is limited to 2 s each.
//!   After that, a start without an answer is waited for without blocking: the worker is idle
//!   and the I/O thread tells it ([`Workers::late`]). The check, the disconnect and closing
//!   have no limit, because nothing can stop a Windows call. While one is stuck, **that
//!   instance stays with its worker**: nobody can use, clean up or close it. If the call
//!   returns, the worker goes on. Other instances have other workers.
//! - **Tokio threads** only fill in places that never block, look at events, and use short
//!   mutexes that are never held during a Windows call that can block, or while a worker waits.
//!   Waiting for a peer check is an ordinary future with the first frame's deadline. Dropping a
//!   connection, a check or the listener only hands things over. So polling and dropping never
//!   wait. [`AdminListener::bind`] is the only call that waits (see its docs).
//!
//! **What this can't separate:** all instances share the I/O thread. If Windows doesn't return
//! from *starting* one operation, nothing else can start. A kernel lock that several instances
//! share can block several workers, or the I/O thread. [`HealthMonitor`] shows both, but nothing
//! here can repair them.
//!
//! **A worker that dies** (only a bug, a panic, can cause that) takes its instance with it, even
//! if it is listening or in use. `accept` drops a listening one unused. Nobody can disconnect
//! it, so one client can still get in there. It is never served, until it gives up or the
//! process ends. A connection that has passed its check can go on until it is dropped.
//!
//! **Shutdown order:** the listener is dropped, and nothing listens any more → every connection
//! is dropped → each worker cleans up its instance (or ends its pause, or gets the answer that
//! it waits for) and keeps it → once **all** workers have theirs, each closes its own (an
//! operation that can't be confirmed keeps its own open) → the last one closes the directory →
//! the I/O thread ends. Nobody waits for that, so right after the last drop, the name can still
//! be taken for a moment. If a worker is stuck, or waits for an answer from a stuck I/O thread,
//! **nothing is closed** until it goes on, and never if it died. The name and the directory stay
//! taken until the process ends, and the other threads wait without doing anything. Dropping
//! still doesn't wait. Closing a handle runs only on the workers, never on a Tokio thread.
//!
//! # Whose token is it?
//! `ImpersonateNamedPipeClient` uses the context of the last data *read* from the pipe. With
//! dynamic tracking (a client's choice), writes can have different contexts. So if anything is
//! read after the frame, the check can see the identity of **another process** that shares the
//! client's handle. Measured on Windows 11 26200:
//! - A read that is merely *pending* is enough. Cancelling it doesn't help: in 3 of 4000
//!   races, the read ended as cancelled and the byte stayed in the pipe, but the context had
//!   already changed.
//! - A write with no read pending changed nothing (0 of 500). Neither did racing a writer
//!   against exact-size reads (0 of 4000).
//!
//! So the first frame is read with reads that never ask for more than the frame needs, and
//! none may be pending during the check. [`Lease`] counts the bytes. If the frame code ever
//! reads more than the frame, or an operation is unfinished or unconfirmed, the client is
//! refused. (mio always keeps a read pending. The tests keep a control that shows why that
//! isn't safe before the check.)
//!
//! **Nothing else can start before the check has ended, because of who owns the instance:**
//! 1. Until the last read of the frame ends, that read is the only operation. Nothing can be
//!    written before the check, and the instance isn't with its worker, so nothing can cancel
//!    or disconnect.
//! 2. The requester sees the end of that read, and then moves the whole instance to its worker,
//!    without an `.await` in between. The [`Lease`] is then empty and can't start anything.
//! 3. The worker checks. It does one thing at a time, so it can't clean up meanwhile.
//! 4. After the check has returned, and so has reverted, the instance goes back to the
//!    requester. If it wasn't accepted or nobody wants it, the worker disconnects it.
//!
//! If the requester gives up at its deadline, that changes nothing in this order. So the token
//! can't belong to an earlier or later client. The requester looks at the clock again when it
//! takes the result, so nothing is accepted after the deadline. It keeps the frame, which is
//! wiped as soon as it gives up, also while the check is stuck.
//!
//! **Limits:** with static tracking (the default), the token belongs to whoever *opened* the
//! handle, not to whoever writes to it. With dynamic tracking, it belongs to whoever wrote the
//! **last bytes that were read**, and the rest of the frame can come from someone else.
//! Measured: a frame whose header comes from a low-integrity writer and whose body comes from a
//! medium one is accepted. The low-integrity writer needs a shared handle, and the medium
//! writer has to finish the frame. That writer could have sent the whole frame itself, so this
//! gives nobody new access, but **the check doesn't prove who wrote the whole frame**. Checking
//! after each read wouldn't prove it either, because one read can return several writes. A
//! process that shares its handle shares its access. Frames after the first aren't checked.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io;
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::pin::Pin;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant as StdInstant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::time::{Instant, sleep, timeout_at};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_INVALID_PARAMETER, ERROR_IO_INCOMPLETE,
    ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_NO_SYSTEM_RESOURCES, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom, BCryptHash,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    LABEL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, RevertToSelf, SE_DACL_PRESENT, SE_DACL_PROTECTED, SE_SACL_PRESENT,
    SE_SELF_RELATIVE, SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_QUERY, TokenImpersonation,
    TokenImpersonationLevel, TokenSessionId, TokenType,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_ID_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx, PIPE_ACCESS_DUPLEX, ReadFile,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, INFINITE, OpenThreadToken, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};
use zeroize::Zeroizing;

use super::{
    AcceptError, BindError, Conn, ConnError, ConnectError, FirstRequest, FramedIo, Health, Lane,
    PIPE_INSTANCES, PeerError, PeerInfo, PeerRefusal, SLOW_AFTER, STUCK_AFTER, TargetError,
    ThreadHealth, UntrustedReason, WorkerHealth,
};
use crate::frame::{Direction, FIRST_FRAME_TIMEOUT, Frame, ReadDeadline};
use crate::process_token::win as token;
use crate::process_token::{AllowedProcess, FactError, INTEGRITY_MEDIUM, Sid};

/// Pause between attempts while every instance is busy.
const BUSY_RETRY: Duration = Duration::from_millis(20);
/// Length prefix of a frame.
const HEADER_BYTES: usize = 4;

fn last_error() -> u32 {
    // SAFETY: no preconditions; reads the calling thread's last error.
    unsafe { GetLastError() }
}

/// The Windows error code, or 0 if the error didn't come from Windows.
fn os_code(e: &io::Error) -> u32 {
    e.raw_os_error().unwrap_or(0) as u32
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// Name
// ---------------------------------------------------------------------------

/// Calculates the pipe name. The result depends only on the arguments. The hash comes from
/// Windows (CNG) because this crate has no SHA-256 dependency.
///
/// Input: `"agettalk-admin-pipe-v1\0" || LP(user SID) || volume serial (u64 LE) || file ID`,
/// where `LP(x)` is the length as a big-endian u32 followed by `x`, as in PROTOCOL.md.
fn pipe_name(user: &str, volume: u64, file_id: &[u8; 16]) -> Result<String, TargetError> {
    let user_len = u32::try_from(user.len()).map_err(|_| TargetError::Hash(0))?;
    let mut input = b"agettalk-admin-pipe-v1\0".to_vec();
    input.extend(user_len.to_be_bytes());
    input.extend(user.as_bytes());
    input.extend(volume.to_le_bytes());
    input.extend(file_id);
    let input_len = u32::try_from(input.len()).map_err(|_| TargetError::Hash(0))?;

    let mut hash = [0u8; 32];
    // SAFETY: the algorithm is a constant pseudo-handle (Windows 10 and later). There is no
    // key. `input` is `input_len` readable bytes and `hash` is 32 writable bytes, the exact
    // size of a SHA-256 hash.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            null(),
            0,
            input.as_ptr(),
            input_len,
            hash.as_mut_ptr(),
            hash.len() as u32,
        )
    };
    if status != 0 {
        return Err(TargetError::Hash(status as u32));
    }
    let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(r"\\.\pipe\agettalk-admin-{hex}"))
}

/// Opens an existing directory. It is never created. The handle isn't inheritable.
fn open_dir(dir: &Path, pin: bool) -> Result<File, TargetError> {
    let mut options = OpenOptions::new();
    options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    if pin {
        // Windows ignores the share mode of handles that can only read attributes. Asking to
        // list the directory makes the missing FILE_SHARE_DELETE count.
        options
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    } else {
        options
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    let file = options
        .open(dir)
        .map_err(|e| TargetError::Directory(os_code(&e)))?;
    match file.metadata() {
        Ok(m) if m.is_dir() => Ok(file),
        Ok(_) => Err(TargetError::Directory(0)),
        Err(e) => Err(TargetError::Directory(os_code(&e))),
    }
}

fn name_for(dir: &File, user: &Sid) -> Result<String, TargetError> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `dir` is open for the call. `info` is a writable, aligned `FILE_ID_INFO` of the
    // given size, which is what `FileIdInfo` fills.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            dir.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(TargetError::DirectoryId(last_error()));
    }
    name_from_id(&info, user)
}

/// A volume serial number of 0 is allowed. Microsoft documents no value as invalid, and it is
/// only one part of the name. Refusing 0 wouldn't make names unique either: copied volumes can
/// share any serial number, and then file IDs can match too.
fn name_from_id(info: &FILE_ID_INFO, user: &Sid) -> Result<String, TargetError> {
    let id = info.FileId.Identifier;
    // Placeholder values that some file systems return instead of an ID.
    if id == [0; 16] || id == [0xff; 16] {
        return Err(TargetError::DirectoryId(0));
    }
    pipe_name(&user.to_string(), info.VolumeSerialNumber, &id)
}

/// Where a client connects: the pipe name for one data directory, and the owner it must have.
///
/// Make a new one for every connection (see the module docs).
#[derive(Debug, Clone)]
pub struct AdminTarget {
    name: String,
    user: Sid,
}

impl AdminTarget {
    /// Opens `dir` briefly to calculate the name. `dir` must exist and is never created.
    pub fn for_existing_dir(dir: &Path, process: &AllowedProcess) -> Result<Self, TargetError> {
        let name = name_for(&open_dir(dir, false)?, process.user())?;
        Ok(AdminTarget {
            name,
            user: process.user().clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// Security descriptor
// ---------------------------------------------------------------------------

/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE`.
const USER_MASK: u32 = 0x0012_019f;
/// `GA` in the descriptor becomes `FILE_ALL_ACCESS` once Windows stores it.
const DENY_MASK: u32 = 0x001f_01ff;
const ACE_ALLOW: u8 = 0;
const ACE_DENY: u8 = 1;
const ACE_LABEL: u8 = 17;
/// `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP`.
const LABEL_MASK: u32 = 3;

/// The descriptor from design section 2.2.
fn pipe_sddl(user: &Sid) -> String {
    format!("O:{user}D:P(D;;GA;;;NU)(A;;0x0012019f;;;{user})S:(ML;;NWNR;;;ME)")
}

/// Memory that Windows allocated with `LocalAlloc`. Freed on drop.
struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Windows call that says to free it with `LocalFree`,
        // only this value owns it, and `LocalFree` ignores null.
        unsafe { LocalFree(self.0) };
    }
}

fn build_descriptor(sddl: &str) -> Result<LocalMemory, BindError> {
    let sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated UTF-16 that outlives the call, `sd` is writable, and the
    // size output is optional.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(BindError::Descriptor(last_error()));
    }
    Ok(LocalMemory(sd))
}

#[derive(Debug, PartialEq, Eq)]
struct Ace {
    kind: u8,
    flags: u8,
    mask: u32,
    sid: Sid,
}

/// A security descriptor that was read back. Parsed from a copy, with every offset checked.
#[derive(Debug)]
struct Descriptor {
    control: u16,
    owner: Option<Sid>,
    sacl: Option<Vec<Ace>>,
    dacl: Option<Vec<Ace>>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

impl Descriptor {
    /// Parses a self-relative descriptor. `None` if anything is malformed, or if it has an ACE
    /// of a kind not used here.
    fn parse(b: &[u8]) -> Option<Self> {
        if *b.first()? != 1 {
            return None;
        }
        let control = u16_at(b, 2)?;
        if control & SE_SELF_RELATIVE == 0 {
            return None;
        }
        // Outer `None`: malformed. Inner `None`: that part is missing.
        let part = |at: usize| -> Option<Option<&[u8]>> {
            match u32_at(b, at)? as usize {
                0 => Some(None),
                offset => Some(Some(b.get(offset..)?)),
            }
        };
        let owner = match part(4)? {
            Some(bytes) => Some(Sid::parse_prefix(bytes)?),
            None => None,
        };
        let acl = |at: usize, present: u16| -> Option<Option<Vec<Ace>>> {
            match part(at)? {
                Some(bytes) if control & present != 0 => Some(Some(Self::parse_acl(bytes)?)),
                _ => Some(None),
            }
        };
        Some(Descriptor {
            control,
            owner,
            sacl: acl(12, SE_SACL_PRESENT)?,
            dacl: acl(16, SE_DACL_PRESENT)?,
        })
    }

    fn parse_acl(b: &[u8]) -> Option<Vec<Ace>> {
        let acl = b.get(..usize::from(u16_at(b, 2)?))?;
        let count = u16_at(acl, 4)?;
        let mut rest = acl.get(8..)?;
        let mut aces = Vec::new();
        for _ in 0..count {
            let size = usize::from(u16_at(rest, 2)?);
            let ace = rest.get(..size)?;
            let (&kind, &flags) = (ace.first()?, ace.get(1)?);
            // The other kinds are laid out differently.
            if !matches!(kind, ACE_ALLOW | ACE_DENY | ACE_LABEL) {
                return None;
            }
            let sid = Sid::parse_prefix(ace.get(8..)?)?;
            if 8 + sid.as_bytes().len() != size {
                return None;
            }
            aces.push(Ace {
                kind,
                flags,
                mask: u32_at(ace, 4)?,
                sid,
            });
            rest = &rest[size..];
        }
        Some(aces)
    }
}

/// Reads parts of the descriptor of an open pipe handle.
/// `Err` is the Windows error code, or 0 if the descriptor is malformed.
fn read_descriptor(
    pipe: BorrowedHandle<'_>,
    parts: OBJECT_SECURITY_INFORMATION,
) -> Result<Descriptor, u32> {
    let mut raw: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `pipe` is open for the call. Only the whole descriptor is requested, so the
    // other outputs may be null. `raw` is writable.
    let code = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            parts,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut raw,
        )
    };
    if code != 0 {
        return Err(code);
    }
    let sd = LocalMemory(raw);
    if sd.0.is_null() {
        return Err(0);
    }
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: `sd` is the valid descriptor that Windows just returned, and both outputs are
    // writable.
    if unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) } == 0 {
        return Err(last_error());
    }
    // Only a self-relative descriptor is one block of memory that can be copied.
    if control & SE_SELF_RELATIVE == 0 {
        return Err(0);
    }
    // SAFETY: `sd` is a valid, self-relative descriptor, so it is this many consecutive bytes.
    // The slice is copied before `sd` is freed.
    let bytes = unsafe {
        let len = GetSecurityDescriptorLength(sd.0) as usize;
        std::slice::from_raw_parts(sd.0.cast::<u8>(), len).to_vec()
    };
    Descriptor::parse(&bytes).ok_or(0)
}

/// Requires exactly the owner and DACL from [`pipe_sddl`].
fn check_owner_and_dacl(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<(), BindError> {
    let sd = read_descriptor(pipe, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
        .map_err(BindError::Descriptor)?;
    let network = Sid::new(5, &[2]).ok_or(BindError::WrongDescriptor)?;
    let expected = [
        Ace {
            kind: ACE_DENY,
            flags: 0,
            mask: DENY_MASK,
            sid: network,
        },
        Ace {
            kind: ACE_ALLOW,
            flags: 0,
            mask: USER_MASK,
            sid: user.clone(),
        },
    ];
    if sd.owner.as_ref() == Some(user)
        && sd.control & SE_DACL_PROTECTED != 0
        && sd.dacl.as_deref() == Some(expected.as_slice())
    {
        Ok(())
    } else {
        Err(BindError::WrongDescriptor)
    }
}

/// Requires exactly the integrity label from [`pipe_sddl`].
fn check_label(pipe: BorrowedHandle<'_>) -> Result<(), BindError> {
    let sd = read_descriptor(pipe, LABEL_SECURITY_INFORMATION).map_err(BindError::Descriptor)?;
    let medium = Sid::new(16, &[INTEGRITY_MEDIUM]).ok_or(BindError::WrongLabel)?;
    let expected = [Ace {
        kind: ACE_LABEL,
        flags: 0,
        mask: LABEL_MASK,
        sid: medium,
    }];
    if sd.sacl.as_deref() == Some(expected.as_slice()) {
        Ok(())
    } else {
        Err(BindError::WrongLabel)
    }
}

// ---------------------------------------------------------------------------
// Server: instances
// ---------------------------------------------------------------------------

/// Size of each instance's buffers, in each direction (Tokio's default). Windows only uses
/// memory for what is in them.
const PIPE_BUFFER: u32 = 64 * 1024;

/// Creates one instance: duplex, bytes, overlapped, not inheritable, and no remote clients.
/// Every instance must use the same settings, apart from `first`.
fn create_instance(name: &str, descriptor: &LocalMemory, first: bool) -> io::Result<OwnedHandle> {
    let name = wide(name);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    // SAFETY: `name` is NUL-terminated UTF-16. `attributes` is a valid `SECURITY_ATTRIBUTES`
    // pointing to a valid descriptor. All of them outlive the call, which copies what it needs.
    let raw = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_INSTANCES as u32,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            &attributes,
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `raw` is an open handle that only we own.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Creates all instances. On an error, the ones already created are closed.
fn create_instances(name: &str, sddl: &str) -> Result<Vec<OwnedHandle>, BindError> {
    let descriptor = build_descriptor(sddl)?;
    let mut instances = Vec::with_capacity(PIPE_INSTANCES);
    for index in 0..PIPE_INSTANCES {
        match create_instance(name, &descriptor, index == 0) {
            Ok(pipe) => {
                #[cfg(test)]
                tests::instance_created(name);
                // A client may already have connected, before the descriptor has been checked.
                // This cuts it off. No client can connect until the instance listens.
                system_disconnect(pipe.as_handle())
                    .map_err(|code| BindError::Instance { index, code })?;
                instances.push(pipe);
            }
            Err(e) => {
                let code = os_code(&e);
                return Err(match code {
                    ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY => BindError::NameInUse(code),
                    _ => BindError::Instance { index, code },
                });
            }
        }
    }
    Ok(instances)
}

/// One pipe instance. **Dropping it doesn't close the pipe**, so its slot can't become free by
/// accident, such as in a panic. Only [`close`](Self::close) does.
struct Instance {
    index: usize,
    /// Shared only with this instance's operations.
    pipe: Arc<OwnedHandle>,
    /// One of its operations may still be running, so it must never be used again. Never reset.
    unconfirmed: Arc<AtomicBool>,
    /// Failed attempts to listen or disconnect since the last client. See [`retry_delay`].
    failures: u32,
    may_close: bool,
}

impl Instance {
    fn new(index: usize, pipe: OwnedHandle) -> Self {
        Instance {
            index,
            pipe: Arc::new(pipe),
            unconfirmed: Arc::default(),
            failures: 0,
            may_close: false,
        }
    }

    fn is_unconfirmed(&self) -> bool {
        self.unconfirmed.load(Ordering::SeqCst)
    }

    /// Closes the pipe. If an operation's memory was leaked, that keeps the pipe open. Closing
    /// can block, so only its worker calls this.
    fn close(mut self) {
        self.may_close = true;
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.may_close {
            std::mem::forget(self.pipe.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Server: thread health
// ---------------------------------------------------------------------------

/// How a thread shows that it isn't stuck. Asking and answering are single atomic writes, so
/// neither blocks, and neither uses a queue that its work needs. Only the thread that owns the
/// one [`Beat`] can answer.
struct Pulse {
    start: StdInstant,
    /// The number of questions so far. A new one is asked only once the last is answered.
    asked: AtomicU64,
    /// The last question that was answered.
    answered: AtomicU64,
    /// When the last question was asked. Only locked by those who ask, never by the thread.
    asked_at: Mutex<StdInstant>,
    /// When the current step began, in milliseconds since `start`, or [`IDLE`].
    busy_since: AtomicU64,
    dead: AtomicBool,
}

/// Waiting for work.
const IDLE: u64 = u64::MAX;

impl Pulse {
    /// The thread counts as busy from now until its first beat.
    fn new() -> (Arc<Self>, Beat) {
        let start = StdInstant::now();
        let pulse = Arc::new(Pulse {
            start,
            asked: AtomicU64::new(0),
            answered: AtomicU64::new(0),
            asked_at: Mutex::new(start),
            busy_since: AtomicU64::new(0),
            dead: AtomicBool::new(false),
        });
        (pulse.clone(), Beat(pulse))
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    /// Asks a question, or joins the last one if it has no answer yet. Wake the thread
    /// afterwards. An answer to the returned question means that the thread was running after
    /// this call began.
    fn ask(&self) -> u64 {
        let mut asked_at = self.asked_at.lock().unwrap_or_else(PoisonError::into_inner);
        let last = self.asked.load(Ordering::SeqCst);
        if self.answered.load(Ordering::SeqCst) < last {
            return last;
        }
        *asked_at = StdInstant::now();
        self.asked.store(last + 1, Ordering::SeqCst);
        last + 1
    }

    fn has_answered(&self, question: u64) -> bool {
        self.answered.load(Ordering::SeqCst) >= question
    }

    /// The same for a worker. Being in a step is normal for it, until that takes too long.
    fn worker(&self, question: u64) -> WorkerHealth {
        let idle = self.busy_since.load(Ordering::SeqCst) == IDLE;
        judge_worker(self.health(question), idle)
    }

    /// The result for a question that [`ask`](Self::ask) returned.
    fn health(&self, question: u64) -> ThreadHealth {
        if self.is_dead() {
            return ThreadHealth::Dead;
        }
        if self.has_answered(question) {
            return ThreadHealth::Responsive;
        }
        let asked_at = *self.asked_at.lock().unwrap_or_else(PoisonError::into_inner);
        // A thread that got stuck long before anyone asked has been stuck for that long.
        let busy = match self.busy_since.load(Ordering::SeqCst) {
            IDLE => Duration::ZERO,
            since => self
                .start
                .elapsed()
                .saturating_sub(Duration::from_millis(since)),
        };
        judge_wait(asked_at.elapsed().max(busy))
    }
}

/// How an unanswered question is judged. This is the only place that tells slow from stuck.
fn judge_wait(waited: Duration) -> ThreadHealth {
    if waited >= STUCK_AFTER {
        ThreadHealth::Stuck(waited)
    } else {
        ThreadHealth::Slow(waited)
    }
}

/// The same for a worker. `idle` only counts if it has answered.
fn judge_worker(health: ThreadHealth, idle: bool) -> WorkerHealth {
    match health {
        ThreadHealth::Dead => WorkerHealth::Dead,
        ThreadHealth::Stuck(waited) => WorkerHealth::Stuck(waited),
        ThreadHealth::Slow(waited) if waited >= SLOW_AFTER => WorkerHealth::Slow(waited),
        ThreadHealth::Slow(_) => WorkerHealth::Working,
        ThreadHealth::Responsive if idle => WorkerHealth::Idle,
        ThreadHealth::Responsive => WorkerHealth::Working,
    }
}

/// The only way to answer for a thread. It belongs to that thread and can't be cloned. The
/// thread is dead as soon as this is dropped, however it ends.
struct Beat(Arc<Pulse>);

impl Beat {
    /// A new step begins. Also answers.
    fn step(&self) {
        let now = self.0.start.elapsed().as_millis();
        self.beat(u64::try_from(now).unwrap_or(IDLE - 1));
    }

    /// The thread is about to wait for work. Also answers.
    fn idle(&self) {
        self.beat(IDLE);
    }

    fn beat(&self, busy_since: u64) {
        self.0.busy_since.store(busy_since, Ordering::SeqCst);
        let asked = self.0.asked.load(Ordering::SeqCst);
        self.0.answered.store(asked, Ordering::SeqCst);
    }

    fn die(&self) {
        self.0.dead.store(true, Ordering::SeqCst);
    }
}

impl Drop for Beat {
    fn drop(&mut self) {
        self.die();
    }
}

// ---------------------------------------------------------------------------
// Server: operations
// ---------------------------------------------------------------------------

/// Longest wait for the I/O thread's answer to a start request. It normally takes microseconds.
/// Only the workers and `bind` wait for it.
const START_WAIT: Duration = Duration::from_secs(2);
/// Longest wait for a cancelled operation to end. It normally takes microseconds. Only the
/// workers wait for it.
const END_WAIT: Duration = Duration::from_secs(2);
/// A connection has at most one read and one write running. An instance that isn't connected
/// has at most a connect. See [`OpKind::place`].
const OPS_PER_INSTANCE: usize = 2;
/// `WaitForMultipleObjects` takes 64 handles. One of them is the thread's own event. Finished
/// operations are removed when there is no room, and an instance with a lost one is never used
/// again, so at most [`OPS_PER_INSTANCE`] of each instance are ever needed.
const MAX_WATCHED: usize = 63;
const _: () = assert!(OPS_PER_INSTANCE * PIPE_INSTANCES <= MAX_WATCHED);
/// Address space reserved for the stack of the I/O thread and of each worker. Windows commits
/// memory only for the part that has been touched (see `measure_threads`). Nothing here recurses
/// or has large values on the stack, but a panic's backtrace and unknown Windows code run on it
/// too. This is a margin, **not a proof** that no stack can overflow. An overflow ends the
/// process, it isn't a panic.
const THREAD_STACK: usize = 1024 * 1024;
const _: () = assert!(super::MAX_CONTROL_CONNECTIONS < PIPE_INSTANCES);

/// What Windows uses until the operation ends. Only reached through a raw pointer until then.
/// It owns or shares the handles too, so if the memory has to be leaked, they stay open.
struct OpState {
    overlapped: OVERLAPPED,
    /// Filled by a read, or written. Wiped when it is freed.
    buf: Zeroizing<Vec<u8>>,
    pipe: Arc<OwnedHandle>,
    /// Manual-reset, and used only for this operation.
    event: Arc<OwnedHandle>,
    /// Lets tests count the states that haven't been freed.
    #[cfg(test)]
    _allocated: Arc<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Connect,
    /// Reads at most as many bytes as the buffer holds.
    Read,
    /// Writes the whole buffer.
    Write,
}

impl OpKind {
    /// Its place among its instance's start requests. An instance can't connect and read at the
    /// same time, so they share one, and a write has the other.
    fn place(self) -> usize {
        match self {
            OpKind::Connect | OpKind::Read => 0,
            OpKind::Write => 1,
        }
    }
}

/// What a new thread runs.
type ThreadBody = Box<dyn FnOnce() + Send>;

/// The Windows calls and limits behind the server. Always [`SYSTEM_CALLS`], except that tests
/// can replace some of them. There is no switch for this outside test code.
#[derive(Clone, Copy)]
struct Calls {
    /// Starts the operation. `Ok(true)`: it has already ended successfully. `Ok(false)`: it is
    /// pending. `Err`: it wasn't started.
    start: unsafe fn(*mut OpState, OpKind) -> Result<bool, u32>,
    /// Whether the event is set, after waiting up to this long.
    wait: fn(BorrowedHandle<'_>, Duration) -> Result<bool, u32>,
    /// The result of an operation that has ended.
    result: unsafe fn(*const OpState) -> Result<usize, u32>,
    /// Asks for the operation to be cancelled. Doesn't wait.
    cancel: unsafe fn(*const OpState),
    /// Cuts off the client, if there is one, and discards unread data. The pipe then doesn't
    /// listen. Can block without a limit.
    disconnect: fn(BorrowedHandle<'_>) -> Result<(), u32>,
    /// The whole peer check, with impersonating and reverting. Can block without a limit.
    check: fn(BorrowedHandle<'_>, &Sid) -> Result<PeerInfo, PeerError>,
    /// Creates a thread with this name. If that fails, what it would have run is dropped.
    spawn: fn(String, ThreadBody) -> io::Result<()>,
    start_wait: Duration,
    /// Called at each [`Step`], with the instance's index. Only tests have this, to stop or
    /// fail a thread at an exact point.
    #[cfg(test)]
    at: fn(Step, usize),
}

const SYSTEM_CALLS: Calls = Calls {
    start: system_start,
    wait: system_wait,
    result: system_result,
    cancel: system_cancel,
    disconnect: system_disconnect,
    check: system_check,
    spawn: system_spawn,
    start_wait: START_WAIT,
    #[cfg(test)]
    at: |_, _| {},
};

/// The points where an operation or an instance changes hands. Only tests can act there.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The I/O thread took a request from its place, and hasn't claimed it.
    Taken,
    /// The I/O thread claimed it, and hasn't called Windows to start it.
    Claimed,
    /// The start call returned, and its answer hasn't been sent.
    Started,
    /// The answer has been sent, and the claim hasn't been changed.
    Sent,
    /// The claim changed from `LATE` to `ANSWERED`, and the worker hasn't been told.
    Telling,
    /// Whoever waited for an answer stopped waiting, and hasn't changed the claim yet.
    GivingUp,
    /// A worker's cleanup has tried to end one operation (it may have none, or be unanswered),
    /// and hasn't gone on to the next one, or decided whether to wait for an answer.
    Ended,
    /// A worker gave up waiting for an answer, and hasn't kept its instance for it yet.
    Parking,
    /// A worker was told about an answer, and hasn't looked at it yet.
    Resuming,
    /// A worker is about to close its pipe.
    ClosingPipe,
    /// The last worker is about to close the directory.
    ClosingDir,
}

/// Nobody ever joins the thread.
fn system_spawn(name: String, body: ThreadBody) -> io::Result<()> {
    let builder = std::thread::Builder::new().name(name);
    builder.stack_size(THREAD_STACK).spawn(body).map(drop)
}

/// # Safety
/// `state` must be valid, and not be used by anything else until the operation has ended. Its
/// pipe must be open for overlapped I/O.
unsafe fn system_start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    // SAFETY: see above. The references to `pipe` and `buf` end before the operation starts.
    let ok = unsafe {
        let pipe: &Arc<OwnedHandle> = &(*state).pipe;
        let handle = pipe.as_raw_handle();
        let buf: &mut Vec<u8> = &mut (*state).buf;
        let len = u32::try_from(buf.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let buf = buf.as_mut_ptr();
        let overlapped = &raw mut (*state).overlapped;
        match kind {
            OpKind::Connect => ConnectNamedPipe(handle, overlapped),
            OpKind::Read => ReadFile(handle, buf, len, null_mut(), overlapped),
            OpKind::Write => WriteFile(handle, buf, len, null_mut(), overlapped),
        }
    };
    if ok != 0 {
        return Ok(true);
    }
    match last_error() {
        ERROR_IO_PENDING => Ok(false),
        code => Err(code),
    }
}

fn system_wait(event: BorrowedHandle<'_>, limit: Duration) -> Result<bool, u32> {
    // Never INFINITE (`u32::MAX`).
    let ms = u32::try_from(limit.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1));
    // SAFETY: `event` is open for the call.
    match unsafe { WaitForSingleObject(event.as_raw_handle(), ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(last_error()),
    }
}

/// # Safety
/// `state` must be valid and its operation must have been started.
unsafe fn system_result(state: *const OpState) -> Result<usize, u32> {
    let mut n = 0u32;
    // SAFETY: see above. Without waiting, this only reads the status. `n` is writable.
    let ok = unsafe {
        let pipe: &Arc<OwnedHandle> = &(*state).pipe;
        let pipe = pipe.as_raw_handle();
        GetOverlappedResult(pipe, &raw const (*state).overlapped, &mut n, 0)
    };
    if ok != 0 {
        Ok(n as usize)
    } else {
        Err(last_error())
    }
}

/// # Safety
/// `state` must be valid and its operation must have been started.
unsafe fn system_cancel(state: *const OpState) {
    // SAFETY: see above. This affects only our operation. If it fails, the operation may
    // already have ended. Only its event decides that.
    unsafe {
        let pipe: &Arc<OwnedHandle> = &(*state).pipe;
        let pipe = pipe.as_raw_handle();
        CancelIoEx(pipe, &raw const (*state).overlapped);
    }
}

fn system_disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
    // SAFETY: `pipe` is open for the call.
    if unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) } != 0 {
        return Ok(());
    }
    match last_error() {
        // Already disconnected, and not listening since: there's nothing left to discard.
        // (Checked by `disconnecting_twice_is_not_an_error`.)
        ERROR_PIPE_NOT_CONNECTED => Ok(()),
        code => Err(code),
    }
}

fn new_event(manual_reset: bool) -> Result<OwnedHandle, u32> {
    // SAFETY: null means default attributes (not inheritable) and no name.
    let event = unsafe { CreateEventW(null(), i32::from(manual_reset), 0, null()) };
    if event.is_null() {
        return Err(last_error());
    }
    // SAFETY: the call succeeded, so `event` is an open handle that only we own.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

fn set_event(event: &OwnedHandle) {
    // SAFETY: the event is open. This can't fail for an open event.
    unsafe { SetEvent(event.as_raw_handle()) };
}

/// Wakes someone else's task. Its panic must not end our thread or leave our work half done.
fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        let _ = catch_unwind(AssertUnwindSafe(|| waker.wake()));
    }
}

/// Who to wake.
#[derive(Default)]
struct WakeSlot(Mutex<Option<Waker>>);

impl WakeSlot {
    /// Returns the old value, so that it is never dropped or woken under the lock.
    fn replace(&self, waker: Option<Waker>) -> Option<Waker> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *slot, waker)
    }

    fn set(&self, cx: &Context<'_>) {
        drop(self.replace(Some(cx.waker().clone())));
    }

    fn wake(&self) {
        wake(self.replace(None));
    }
}

// The claim of a start request. It decides only **whether the I/O thread may start it**, and
// **whether the I/O thread must tell the worker** when it answers. It never decides who owns the
// memory: that is the answer itself (see "Who owns an operation" at `DirectOp`).
//
//   QUEUED ──I/O thread──▶ CLAIMED ──I/O thread answers──▶ ANSWERED
//     │                       │                                ▲
//     └─caller─▶ ABANDONED    └─caller stops waiting─▶ LATE ───┘ (I/O thread answers, and then
//                                                                 tells the instance's worker)

/// Waiting for the I/O thread. Nothing has started.
const QUEUED: u8 = 0;
/// The I/O thread has taken the request, so it may have started.
const CLAIMED: u8 = 1;
/// The caller gave up first, so it will never start.
const ABANDONED: u8 = 2;
/// The I/O thread has finished starting it, and its answer is already in the channel.
const ANSWERED: u8 = 3;
/// The caller stopped waiting after `CLAIMED`. When the I/O thread answers, it tells the
/// instance's worker ([`Workers::late`]), which then takes the answer from the channel.
const LATE: u8 = 4;

/// Changes `claim` only if it is still `from`.
fn change(claim: &AtomicU8, from: u8, to: u8) -> bool {
    claim
        .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// What a caller that stops waiting for an answer may assume.
#[derive(Debug, PartialEq, Eq)]
enum GaveUp {
    /// It will never start, so its memory can be freed.
    NeverStarts,
    /// The answer has arrived. Use it as usual. The memory is the caller's again.
    Answered(Result<bool, u32>),
    /// It may be starting now. The I/O thread still has the memory, and tells the instance's
    /// worker once it has answered.
    Late,
    /// The I/O thread took it and then dropped it without an answer (only a panic or its end
    /// does that). Whether it started will never be known.
    Lost,
}

/// Decides this together with the I/O thread. Never waits.
///
/// Why no answer can be missed: the I/O thread sends the answer **before** it changes the claim
/// from `CLAIMED`. If the change to `LATE` here comes first, the I/O thread finds `LATE` and
/// tells the worker. If the I/O thread's change comes first, the answer is already in the
/// channel, and `try_recv` below finds it. Both may happen (the change to `LATE` and then the
/// answer before `try_recv`). Then the worker is told about an answer that was already taken,
/// which it ignores.
fn give_up(claim: &AtomicU8, answered: &Receiver<Result<bool, u32>>) -> GaveUp {
    if change(claim, QUEUED, ABANDONED) {
        return GaveUp::NeverStarts;
    }
    // Fails if it is `ANSWERED` already, or `LATE` from an earlier call.
    change(claim, CLAIMED, LATE);
    match answered.try_recv() {
        Ok(answer) => GaveUp::Answered(answer),
        Err(TryRecvError::Empty) => GaveUp::Late,
        Err(TryRecvError::Disconnected) => GaveUp::Lost,
    }
}

/// The operation **certainly didn't start, and never will**. Its memory is free again, and its
/// instance can be used again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotStarted {
    /// Another request that wasn't abandoned has its place. Each operation that can exist has
    /// its own, and an abandoned request leaves its place at once, so **only a bug can cause
    /// this**.
    PlaceTaken,
    /// The I/O thread didn't take the request in time, and now never will.
    TooSlow,
    /// Windows had no event for it.
    NoEvent(u32),
    /// Windows refused to start it.
    Refused(u32),
    /// The I/O thread has ended, so nothing can start any more.
    IoThreadDead,
}

impl NotStarted {
    /// A Windows error code that describes it.
    fn code(self) -> u32 {
        match self {
            NotStarted::PlaceTaken => ERROR_NO_SYSTEM_RESOURCES,
            NotStarted::TooSlow | NotStarted::IoThreadDead => ERROR_OPERATION_ABORTED,
            NotStarted::NoEvent(code) | NotStarted::Refused(code) => code,
        }
    }
}

/// The I/O thread took the request but hasn't answered, so **the operation may be running or may
/// still start**. Its memory can't be freed, and its instance can't be used, for now. It has
/// nothing in common with [`NotStarted`] on purpose, so it can't be handled as one by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MayBeRunning {
    /// The answer can still come. Keep the operation, with its instance, at the instance's
    /// worker. The I/O thread tells it ([`Workers::late`]).
    Unanswered,
    /// It never will. The memory is never freed, and the instance is never used again.
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartError {
    /// Try again later.
    NotStarted(NotStarted),
    /// Never again.
    MayBeRunning(MayBeRunning),
}

/// Asks the I/O thread to start one operation. **Whatever happens to it**, whoever polls the
/// operation is woken, either when the operation ends (see [`WatchList`]) or when this is
/// dropped.
struct StartRequest {
    /// Doesn't own it. Only valid after changing `claim` from `QUEUED` to `CLAIMED`, and only
    /// until the answer is sent: from the claim on, the caller doesn't free it before it has
    /// received the answer. **The I/O thread never uses it after sending the answer**, whatever
    /// the claim is then.
    state: *mut OpState,
    kind: OpKind,
    /// Of its instance.
    index: usize,
    claim: Arc<AtomicU8>,
    /// `None` once it is on the [`WatchList`].
    watch: Option<Watched>,
    /// `None` only while dropping.
    answer: Option<SyncSender<Result<bool, u32>>>,
}

// SAFETY: `state` is only used as described there. Everything else is `Send`.
unsafe impl Send for StartRequest {}

impl Drop for StartRequest {
    fn drop(&mut self) {
        // First, so that whoever is woken sees that there is no (further) answer.
        self.answer = None;
        if let Some(watch) = &self.watch {
            watch.waker.wake();
        }
    }
}

/// A pending operation's event, and who to wake when it is set. It owns what it uses, so it
/// doesn't matter if its operation is dropped first.
struct Watched {
    event: Arc<OwnedHandle>,
    waker: Arc<WakeSlot>,
}

/// One instance's requests that the I/O thread hasn't taken. See [`OpKind::place`].
#[derive(Default)]
struct Places {
    requests: [Option<StartRequest>; OPS_PER_INSTANCE],
    /// The I/O thread has ended, so nothing can be added any more.
    closed: bool,
}

/// The requests that the I/O thread hasn't taken. There is **one place for each operation that
/// can exist**, so nothing can be full. No instance, however often it fails, retries or is
/// dropped, can take another one's place.
///
/// An abandoned request is removed at once by whoever abandoned it ([`withdraw`]). This used to
/// be one queue for all instances. An abandoned request stayed in it until the I/O thread
/// reached it. While that thread was paused, retries and dropped connections could fill the
/// queue, and then a *working* connection's read failed, LockNow included.
///
/// Removing a request isn't what makes freeing its memory safe. Only the claim does that. The
/// I/O thread may take an abandoned request just before it is removed. Then it can't claim it,
/// and drops it.
///
/// Each instance has its own lock, held only to move a request. Requests are always dropped
/// after releasing it, because that wakes tasks.
///
/// [`withdraw`]: Self::withdraw
struct Starts {
    places: Vec<Mutex<Places>>,
    /// The last [`IoThread`] is gone, and so is every operation.
    stop: AtomicBool,
}

impl Starts {
    fn new(instances: usize) -> Arc<Self> {
        Arc::new(Starts {
            places: (0..instances).map(|_| Mutex::default()).collect(),
            stop: AtomicBool::new(false),
        })
    }

    fn places(&self, index: usize) -> MutexGuard<'_, Places> {
        let places = self.places[index].lock();
        places.unwrap_or_else(PoisonError::into_inner)
    }

    /// Never waits for the I/O thread. If this fails, it never gets the request.
    fn add(&self, request: StartRequest) -> Result<(), NotStarted> {
        let (refused, reason) = {
            let mut places = self.places(request.index);
            let closed = places.closed;
            let place = &mut places.requests[request.kind.place()];
            if closed {
                (request, NotStarted::IoThreadDead)
            } else if place.is_some() {
                (request, NotStarted::PlaceTaken)
            } else {
                *place = Some(request);
                return Ok(());
            }
        };
        drop(refused);
        Err(reason)
    }

    /// Removes this request, if the I/O thread hasn't taken it. It must be abandoned.
    fn withdraw(&self, index: usize, kind: OpKind, claim: &Arc<AtomicU8>) {
        let mine = |request: &mut StartRequest| Arc::ptr_eq(&request.claim, claim);
        let request = self.places(index).requests[kind.place()].take_if(mine);
        drop(request);
    }

    fn take(&self, index: usize, place: usize) -> Option<StartRequest> {
        self.places(index).requests[place].take()
    }

    /// Refuses everything from now on, and drops what is there, which wakes the tasks.
    fn close(&self) {
        for index in 0..self.places.len() {
            let dropped = {
                let mut places = self.places(index);
                places.closed = true;
                std::mem::take(&mut places.requests)
            };
            drop(dropped);
        }
    }
}

/// The I/O thread's operations. However the thread ends, dropping this marks the thread as
/// dead **first**, then refuses all requests and wakes everyone, so nobody waits forever.
struct WatchList {
    pending: Vec<Watched>,
    beat: Beat,
    starts: Arc<Starts>,
    /// `accept`, which may be waiting without any operation.
    accept: Arc<WakeSlot>,
    /// Each may wait for an answer that won't come now.
    workers: Arc<Workers>,
}

impl WatchList {
    /// Whether one more operation can be watched. If the list is full, this first removes and
    /// wakes the operations that have ended.
    fn has_room(&mut self) -> bool {
        if self.pending.len() >= MAX_WATCHED {
            self.pending.retain(|watched| {
                let ended = system_wait(watched.event.as_handle(), Duration::ZERO) == Ok(true);
                if ended {
                    watched.waker.wake();
                }
                !ended
            });
        }
        self.pending.len() < MAX_WATCHED
    }
}

impl Drop for WatchList {
    fn drop(&mut self) {
        self.beat.die();
        self.starts.close();
        for watched in &self.pending {
            watched.waker.wake();
        }
        self.accept.wake();
        // After every request has been dropped, the one that was being started too (it is in an
        // inner frame), so each worker that waits finds its answer, or that none will come.
        for index in 0..self.workers.pulses.len() {
            self.workers.late(index);
        }
    }
}

/// The only thread that starts [`DirectOp`] operations. It also waits for their events, and
/// does nothing else.
///
/// Windows can cancel a pending operation when the thread that started it exits. Microsoft
/// documents this for I/O that isn't associated with a completion port, as here. (Measured on
/// Windows 11 26200: it also happens on a port if `hEvent` is set, see
/// `windows_thread_tests.rs`.) So no caller's thread, whether a Tokio worker, a blocking thread
/// or any other, may start our operations.
///
/// The listener, its connections, the workers and every operation keep this thread running. It
/// ends when the last of them is gone. Nothing waits for it to end, so dropping this never
/// blocks.
///
/// - **Requests:** see [`Starts`]. The thread goes through all places in turn, one request each,
///   and then looks at finished operations. So nobody can hold up anybody else.
/// - **Starting:** nobody on a Tokio thread waits for the answer, but reads it when polled.
///   Giving up before the thread takes the request is certain ([`NotStarted`]). Afterwards it
///   isn't ([`MayBeRunning`]): then the instance's worker keeps the operation until the answer
///   comes, and is told when it does.
/// - **If it fails or panics:** polling an unfinished operation returns an error, and so does
///   starting one. `accept` returns [`AcceptError::IoThreadDead`]. Only code that kills the
///   thread without unwinding (`TerminateThread`) could avoid that. Then the health check says
///   that it's stuck.
struct IoThread {
    starts: Arc<Starts>,
    /// Auto-reset. Set after every new request or question, and to stop the thread.
    wake: Arc<OwnedHandle>,
    pulse: Arc<Pulse>,
    /// Woken if the thread ends.
    accept: Arc<WakeSlot>,
    /// Operations whose end couldn't be confirmed. Their memory and handles are never freed.
    leaked: AtomicUsize,
    calls: Calls,
    #[cfg(test)]
    allocated: Arc<()>,
    /// Lets tests count the requests that were added.
    #[cfg(test)]
    begun: AtomicUsize,
}

impl IoThread {
    fn spawn(calls: Calls, workers: Arc<Workers>) -> Result<Arc<Self>, u32> {
        let wake = Arc::new(new_event(false)?);
        let (pulse, beat) = Pulse::new();
        let accept = Arc::<WakeSlot>::default();
        let starts = Starts::new(workers.pulses.len());
        let list = WatchList {
            pending: Vec::new(),
            beat,
            starts: starts.clone(),
            accept: accept.clone(),
            workers,
        };
        let event = wake.clone();
        let run = Box::new(move || Self::run(&event, list, calls));
        (calls.spawn)("agettalk-admin-io".to_owned(), run).map_err(|e| os_code(&e))?;
        Ok(Arc::new(IoThread {
            starts,
            wake,
            pulse,
            accept,
            leaked: AtomicUsize::new(0),
            calls,
            #[cfg(test)]
            allocated: Arc::default(),
            #[cfg(test)]
            begun: AtomicUsize::new(0),
        }))
    }

    fn run(wake: &OwnedHandle, mut list: WatchList, calls: Calls) {
        let starts = list.starts.clone();
        loop {
            list.beat.step();
            for index in 0..starts.places.len() {
                for place in 0..OPS_PER_INSTANCE {
                    if let Some(request) = starts.take(index, place) {
                        list.beat.step();
                        #[cfg(test)]
                        (calls.at)(Step::Taken, index);
                        Self::start(request, &mut list, calls);
                    }
                }
            }
            if starts.stop.load(Ordering::SeqCst) {
                return;
            }
            // A request whose place was already passed has set `wake`, or is about to, and so
            // has everything else that arrives from here on. Windows returns the first handle
            // that is set, and `wake` is last, so new requests can't hold up finished operations.
            let pending = list.pending.iter().map(|w| w.event.as_raw_handle());
            let handles: Vec<HANDLE> = pending.chain([wake.as_raw_handle()]).collect();
            list.beat.idle();
            // SAFETY: there are at most 64 handles (see `MAX_WATCHED`), and `wake` and `list`
            // keep them all open during the call.
            let woke = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };
            list.beat.step();
            match woke.wrapping_sub(WAIT_OBJECT_0) as usize {
                i if i < list.pending.len() => list.pending.swap_remove(i).waker.wake(),
                i if i == list.pending.len() => {}
                // The wait failed. Ending the thread makes that visible (see `WatchList`).
                _ => return,
            }
        }
    }

    fn start(mut request: StartRequest, list: &mut WatchList, calls: Calls) {
        if !change(&request.claim, QUEUED, CLAIMED) {
            return;
        }
        #[cfg(test)]
        (calls.at)(Step::Claimed, request.index);
        let started = if list.has_room() {
            // SAFETY: the request is claimed, so `state` stays valid, and the caller doesn't
            // use it until it has received the answer (see `StartRequest::state`).
            unsafe { (calls.start)(request.state, request.kind) }
        } else {
            Err(ERROR_NO_SYSTEM_RESOURCES)
        };
        #[cfg(test)]
        (calls.at)(Step::Started, request.index);
        if started == Ok(false) {
            list.pending.extend(request.watch.take());
        }
        // The answer goes in first, so it is there once the claim says so. **From here on,
        // `state` belongs to whoever receives the answer**, and this thread never uses it again.
        if let Some(answer) = &request.answer {
            let _ = answer.try_send(started);
        }
        #[cfg(test)]
        (calls.at)(Step::Sent, request.index);
        if change(&request.claim, CLAIMED, ANSWERED) {
            return;
        }
        // `LATE`: the instance's worker stopped waiting, and waits to be told. Whatever the
        // answer was: it has to end the operation, disconnect, and listen again.
        change(&request.claim, LATE, ANSWERED);
        #[cfg(test)]
        (calls.at)(Step::Telling, request.index);
        list.workers.late(request.index);
    }
}

impl Drop for IoThread {
    fn drop(&mut self) {
        self.starts.stop.store(true, Ordering::SeqCst);
        set_event(&self.wake);
    }
}

/// A start request without an answer so far.
struct Starting {
    claim: Arc<AtomicU8>,
    answered: Receiver<Result<bool, u32>>,
}

/// One overlapped operation. [`IoThread`] starts it.
///
/// The low bit of `hEvent` keeps a completion packet off a completion port (documented under
/// `GetQueuedCompletionStatus`). Our pipes have no port, so this is only a second safeguard.
///
/// # When its memory is freed
/// Only once the operation certainly never starts ([`NotStarted`]), or once Windows has confirmed
/// its end, in one of these ways:
/// - the call that started it succeeded at once;
/// - its event is set. Windows does that when a pending operation completes (documented under
///   `GetOverlappedResult`), and nothing else uses this event. Waiting for it also makes
///   Windows' writes visible. `OVERLAPPED.Internal` is never read here.
///
/// An error from `GetOverlappedResult` or from the wait proves nothing, and neither does
/// anything that `CancelIoEx` returns. If the end can't be confirmed, the memory and handles are
/// leaked and counted, and the instance is marked, so that it is never used again.
///
/// # Who owns an operation
/// Its memory (`state`) belongs to this value, except while the I/O thread starts it:
///
/// | claim | who may use `state` | who may free it, or use the instance |
/// |---|---|---|
/// | `QUEUED` | nobody (Windows hasn't seen it) | this value, after changing it to `ABANDONED` |
/// | `ABANDONED` | nobody, ever | this value. The I/O thread drops the request unstarted |
/// | `CLAIMED` | the I/O thread | nobody |
/// | `LATE` (caller stopped waiting) | the I/O thread, until it sends the answer | nobody |
/// | `ANSWERED`, answer still in the channel | Windows, if it is pending | nobody |
/// | answer received | Windows, if it is pending | this value, once the end is confirmed |
///
/// So the answer passes `state` back, exactly once: an `mpsc` message is received only once,
/// and the I/O thread doesn't touch `state` after sending it (see [`IoThread::start`]). Only
/// [`check`](Self::check), [`wait_until_started`](Self::wait_until_started) and [`give_up`]
/// receive it; [`is_unanswered`](Self::is_unanswered) only looks. The
/// claim only decides whether the I/O thread may start it, and whether it must tell the
/// instance's worker. If the request is dropped without an answer (the I/O thread panicked or
/// ended), the answer never comes: the memory is leaked, and the instance is never used again.
///
/// A worker that stops waiting for an answer keeps the operation and the instance together
/// ([`Phase::Unanswered`]). Nothing else can use the instance. It goes on when it is told, with
/// the same rules as any other end: cancel, wait for the event, read the result.
///
/// # Blocking
/// [`begin`](Self::begin), [`poll`](Self::poll) and dropping **never wait**. Only
/// [`wait_until_started`](Self::wait_until_started) (up to [`START_WAIT`]) and
/// [`end`](Self::end) (up to `START_WAIT` + [`END_WAIT`]) do. Only the workers and `bind` call
/// those. Dropping an unfinished operation without `end` leaks it, so always give it to its
/// instance's worker instead.
struct DirectOp {
    index: usize,
    kind: OpKind,
    /// From `Box::into_raw`. Windows or the I/O thread may use it until `result` is set.
    state: *mut OpState,
    /// `Some` until its answer is known.
    starting: Option<Starting>,
    /// The number of bytes, or a Windows error code. Set only once the end is confirmed, or
    /// once it certainly never starts.
    result: Option<Result<usize, u32>>,
    /// Why it certainly didn't start.
    not_started: Option<NotStarted>,
    /// The call that started it succeeded at once, so it has already ended.
    ended_at_once: bool,
    /// Its claim is `LATE`: nobody waits for the answer any more, but it can still come, and
    /// then the instance's worker is told.
    late: bool,
    /// The I/O thread took it and dropped it without an answer, so nothing about it will ever be
    /// known. Final.
    lost: Option<MayBeRunning>,
    /// Why the end couldn't be checked. Polling returns this, so it never hangs.
    fault: Option<u32>,
    waker: Arc<WakeSlot>,
    /// Shared with the [`Instance`]. Set if the end can't be confirmed.
    unconfirmed: Arc<AtomicBool>,
    /// Keeps the thread running for as long as the operation exists.
    io: Arc<IoThread>,
}

// SAFETY: it owns everything that it points to, and can only be changed through `&mut`. The
// I/O thread uses `state` only as described in `StartRequest`.
unsafe impl Send for DirectOp {}

impl DirectOp {
    /// Queues the start of an operation and returns at once. If it later turns out not to have
    /// started, polling returns that error.
    fn begin(
        io: &Arc<IoThread>,
        instance: &Instance,
        kind: OpKind,
        buf: Vec<u8>,
    ) -> Result<Self, NotStarted> {
        let buf = Zeroizing::new(buf);
        let event = Arc::new(new_event(true).map_err(NotStarted::NoEvent)?);
        let state = Box::into_raw(Box::new(OpState {
            overlapped: OVERLAPPED {
                hEvent: event.as_raw_handle().map_addr(|a| a | 1),
                ..OVERLAPPED::default()
            },
            buf,
            pipe: instance.pipe.clone(),
            event: event.clone(),
            #[cfg(test)]
            _allocated: io.allocated.clone(),
        }));
        let claim = Arc::new(AtomicU8::new(QUEUED));
        let (answer, answered) = sync_channel(1);
        // From here on, dropping `op` frees or leaks `state`. Until the request is sent, nothing
        // can claim it, so that frees it.
        let op = DirectOp {
            index: instance.index,
            kind,
            state,
            starting: Some(Starting {
                claim: claim.clone(),
                answered,
            }),
            result: None,
            not_started: None,
            ended_at_once: false,
            late: false,
            lost: None,
            fault: None,
            waker: Arc::default(),
            unconfirmed: instance.unconfirmed.clone(),
            io: io.clone(),
        };
        let request = StartRequest {
            state,
            kind,
            index: instance.index,
            claim,
            watch: Some(Watched {
                event,
                waker: op.waker.clone(),
            }),
            answer: Some(answer),
        };
        io.starts.add(request)?;
        #[cfg(test)]
        io.begun.fetch_add(1, Ordering::SeqCst);
        set_event(&io.wake);
        Ok(op)
    }

    /// The answer has been received, so `state` is ours again.
    fn answer(&mut self, answer: Result<bool, u32>) {
        self.starting = None;
        self.late = false;
        match answer {
            Ok(ended_at_once) => self.ended_at_once = ended_at_once,
            Err(code) => {
                self.not_started = Some(NotStarted::Refused(code));
                self.result = Some(Err(code));
            }
        }
    }

    /// Stops waiting for the answer. Never waits. If it may still come, `starting` stays, and
    /// [`check`](Self::check) takes it later.
    fn give_up_start(&mut self) {
        let Some(starting) = &self.starting else {
            return;
        };
        #[cfg(test)]
        (self.io.calls.at)(Step::GivingUp, self.index);
        match give_up(&starting.claim, &starting.answered) {
            GaveUp::Answered(answer) => self.answer(answer),
            GaveUp::NeverStarts => {
                let claim = starting.claim.clone();
                self.never_starts(&claim);
            }
            GaveUp::Late => self.late = true,
            GaveUp::Lost => {
                self.starting = None;
                self.late = false;
                self.lost = Some(MayBeRunning::Lost);
                self.fault = Some(ERROR_OPERATION_ABORTED);
                self.unconfirmed.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Its start was given up after the I/O thread took it, and the answer hasn't been received.
    /// Until it is, the memory and the instance can't be used. Never waits.
    ///
    /// **Only looks: it never takes the answer**, even if it is already in the channel. Whoever
    /// decides to keep or drop an operation by this must not receive its answer in between, or
    /// it would drop a started operation that it hasn't ended (see [`Worker::clean`]). Once the
    /// answer is there, the I/O thread has told the instance's worker, or is about to, so the
    /// worker comes back for it. Call [`check`](Self::check) to take it.
    fn is_unanswered(&self) -> bool {
        self.late && self.starting.is_some()
    }

    /// Its request has just been abandoned, before the I/O thread claimed it. Frees its place, so
    /// that the instance's next operation can have it.
    fn never_starts(&mut self, claim: &Arc<AtomicU8>) {
        self.io.starts.withdraw(self.index, self.kind, claim);
        let reason = if self.io.pulse.is_dead() {
            NotStarted::IoThreadDead
        } else {
            NotStarted::TooSlow
        };
        self.starting = None;
        self.not_started = Some(reason);
        self.result = Some(Err(reason.code()));
    }

    /// Saves the answer, or the result if the operation is confirmed to have ended. Never waits.
    fn check(&mut self) {
        if let Some(starting) = &self.starting {
            match starting.answered.try_recv() {
                Ok(answer) => self.answer(answer),
                Err(TryRecvError::Empty) => return,
                // The I/O thread dropped the request, or ended.
                Err(TryRecvError::Disconnected) => self.give_up_start(),
            }
        }
        // Without the answer, `state` isn't ours to look at.
        if self.starting.is_some() || self.result.is_some() || self.lost.is_some() {
            return;
        }
        // SAFETY: the answer has been received, so the I/O thread no longer uses `state`, which
        // is valid. Windows doesn't write to `event`, which is never changed.
        let event = unsafe { &(*self.state).event };
        let ended = if self.ended_at_once {
            Ok(true)
        } else {
            (self.io.calls.wait)(event.as_handle(), Duration::ZERO)
        };
        match ended {
            Ok(false) => {}
            Err(code) => self.fault = Some(code),
            // SAFETY: the answer says that it started, so the I/O thread no longer uses `state`,
            // which is valid. Its event is set, so this only reads the final status.
            Ok(true) => match unsafe { (self.io.calls.result)(self.state) } {
                // This contradicts the event, so the end isn't confirmed.
                Err(ERROR_IO_INCOMPLETE) => self.fault = Some(ERROR_IO_INCOMPLETE),
                result => self.result = Some(result),
            },
        }
    }

    /// Never waits. If this returns an error while `result` is `None`, the operation may still
    /// be running: give it to its instance's worker.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, u32>> {
        // The waker goes in first. If the operation or the I/O thread ends after that, the
        // waker is found. If either ended before, these checks see that.
        self.waker.set(cx);
        let dead = self.io.pulse.is_dead();
        self.check();
        match (self.result, self.fault) {
            (Some(result), _) => Poll::Ready(result),
            (None, Some(code)) => Poll::Ready(Err(code)),
            // Without its thread, nobody would wake us.
            (None, None) if dead => Poll::Ready(Err(ERROR_OPERATION_ABORTED)),
            (None, None) => Poll::Pending,
        }
    }

    /// The bytes that were read. Empty unless the operation ended successfully.
    fn data(&self) -> &[u8] {
        match self.result {
            // SAFETY: `result` is only set once the answer was received and the end confirmed,
            // so only we use `state`, and the returned reference borrows `self`.
            Some(Ok(n)) => unsafe { &(*self.state).buf }.get(..n).unwrap_or(&[]),
            _ => &[],
        }
    }

    /// **Waits** up to `limit` for the I/O thread's answer, unless it was given up before. Then
    /// it only looks.
    fn wait_until_started(&mut self, limit: Duration) -> Result<(), StartError> {
        match &self.starting {
            Some(_) if self.late => self.check(),
            Some(starting) => match starting.answered.recv_timeout(limit) {
                Ok(answer) => self.answer(answer),
                // Too slow, or the thread has ended.
                Err(_) => self.give_up_start(),
            },
            None => {}
        }
        match (self.lost, self.not_started, self.starting.is_some()) {
            (Some(lost), _, _) => Err(StartError::MayBeRunning(lost)),
            (None, _, true) => Err(StartError::MayBeRunning(MayBeRunning::Unanswered)),
            (None, Some(reason), false) => Err(StartError::NotStarted(reason)),
            (None, None, false) => Ok(()),
        }
    }

    /// Cancels the operation if it is pending, and **waits** until that is certain, within the
    /// time limits. If it hasn't been taken by the I/O thread yet, it never starts, and nobody
    /// waits. `step` is called before each wait. `true` only if it is confirmed that the
    /// operation has ended, or that it never starts.
    ///
    /// If the I/O thread doesn't answer within the start limit, this returns `false` with nothing
    /// cancelled, and [`is_unanswered`](Self::is_unanswered) says so. Call this again once the
    /// worker has been told about the answer. Then it doesn't wait for the start again.
    fn end(&mut self, step: impl Fn()) -> bool {
        self.check();
        if let Some(starting) = &self.starting {
            // One atomic change, and nothing else yet. If the I/O thread has just taken the
            // request, its answer normally follows at once. Giving up here instead of waiting
            // for it would make the instance wait to be told.
            if change(&starting.claim, QUEUED, ABANDONED) {
                let claim = starting.claim.clone();
                self.never_starts(&claim);
            } else {
                if !self.late {
                    step();
                }
                let _ = self.wait_until_started(self.io.calls.start_wait);
                self.check();
            }
        }
        if self.starting.is_some() {
            return false;
        }
        if self.result.is_none() && self.lost.is_none() {
            step();
            // SAFETY: the answer has been received and says that it started, so the I/O thread
            // no longer uses `state`, which is valid. `cancel` only names this operation's own
            // OVERLAPPED. Windows doesn't write to `event`.
            let event = unsafe {
                (self.io.calls.cancel)(self.state);
                &(*self.state).event
            };
            // If this fails or times out, so does the check.
            let _ = (self.io.calls.wait)(event.as_handle(), END_WAIT);
            self.check();
        }
        self.result.is_some()
    }
}

impl Drop for DirectOp {
    /// Never waits.
    fn drop(&mut self) {
        // From here on, nobody needs to be woken.
        drop(self.waker.replace(None));
        self.check();
        self.give_up_start();
        self.check();
        if self.result.is_some() {
            // SAFETY: `state` came from `Box::into_raw`. `result` is only set once the answer has
            // been received (or it certainly never starts), so the I/O thread doesn't use it,
            // and only once Windows has confirmed the end. Nothing uses `state` after this.
            drop(unsafe { Box::from_raw(self.state) });
        } else {
            // Windows or the I/O thread may still use the memory and handles, so losing them is
            // the only safe choice. If it is late, the I/O thread may answer and tell the
            // instance's worker, which no longer has it, so nothing happens then.
            self.unconfirmed.store(true, Ordering::SeqCst);
            self.io.leaked.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// An instance that is waiting for a client.
struct Waiting {
    connect: DirectOp,
    instance: Instance,
}

/// Why an instance isn't listening after [`Waiting::start`].
enum CannotListen {
    /// Certainly not. The instance comes back, and may be tried again.
    NotStarted(Instance, NotStarted),
    /// It may be listening, or start to. The connect comes back with its instance: give both to
    /// the instance's worker, which keeps them until the end is known.
    MayBeRunning(Box<Waiting>, MayBeRunning),
}

impl Waiting {
    /// **Waits** up to the start limit. The instance must be disconnected.
    fn start(io: &Arc<IoThread>, instance: Instance) -> Result<Self, CannotListen> {
        let mut connect = match DirectOp::begin(io, &instance, OpKind::Connect, Vec::new()) {
            Ok(connect) => connect,
            Err(reason) => return Err(CannotListen::NotStarted(instance, reason)),
        };
        match connect.wait_until_started(io.calls.start_wait) {
            Ok(()) => Ok(Waiting { connect, instance }),
            // A client was faster than `ConnectNamedPipe`.
            Err(StartError::NotStarted(NotStarted::Refused(code)))
                if Self::connected(Err(code)).is_ok() =>
            {
                Ok(Waiting { connect, instance })
            }
            // It certainly didn't start, so this frees its memory.
            Err(StartError::NotStarted(reason)) => Err(CannotListen::NotStarted(instance, reason)),
            Err(StartError::MayBeRunning(why)) => Err(CannotListen::MayBeRunning(
                Box::new(Waiting { connect, instance }),
                why,
            )),
        }
    }

    fn connected(result: Result<usize, u32>) -> Result<(), u32> {
        match result {
            // A client that connected before we listened, and may have closed again. Its
            // end of stream then shows up as usual.
            Ok(_) | Err(ERROR_PIPE_CONNECTED | ERROR_NO_DATA) => Ok(()),
            Err(code) => Err(code),
        }
    }

    /// Never waits. `Ok` only if the connect has ended.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), u32>> {
        self.connect.poll(cx).map(|result| {
            // An error without a result isn't a client.
            match self.connect.result {
                Some(_) => Self::connected(result),
                None => Err(result.err().unwrap_or(ERROR_OPERATION_ABORTED)),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Server: workers
// ---------------------------------------------------------------------------

/// The first pause before an instance is tried again. It doubles after every further failure.
const RETRY_FIRST: Duration = Duration::from_millis(50);
/// The longest pause. The attempts never stop while the listener exists, and the health check
/// shows them all that time.
const RETRY_MAX: Duration = Duration::from_secs(5);

/// The pause after this many failures in a row. Never zero.
fn retry_delay(failures: u32) -> Duration {
    let factor = 1u32.checked_shl(failures.saturating_sub(1));
    factor.map_or(RETRY_MAX, |f| RETRY_FIRST.saturating_mul(f).min(RETRY_MAX))
}

/// Where an instance is. Only for [`Health`] and to tell whether any can ever be used again.
/// The instance's owner decides what can happen to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Listening,
    /// Includes the peer check, unless its requester has given up.
    InUse,
    Cleaning,
    Retrying,
    /// Its worker waits to be told about the answer to a start that the I/O thread took but
    /// didn't answer in time. It isn't lost, but can't be used until then.
    Unanswered,
    Broken,
    Closed,
}

/// An instance on its way back, with the operations that must end first.
struct Job {
    instance: Instance,
    ops: [Option<DirectOp>; OPS_PER_INSTANCE],
    /// Its connect failed with this error, so pause before listening again. Otherwise a fault
    /// that comes back at once would make this loop without a pause.
    failed: Option<u32>,
}

/// An instance whose first frame has been read. It has no operations. **It belongs to its worker
/// until the check has ended**, so nobody else can start anything on it, and cleaning it up
/// can only come later. The frame itself stays with the requester.
struct CheckTask {
    instance: Instance,
    user: Sid,
    reply: CheckReply,
}

/// What a worker can be given. Always with its own instance.
enum Task {
    Clean(Job),
    Check(CheckTask),
}

impl Task {
    fn index(&self) -> usize {
        match self {
            Task::Clean(job) => job.instance.index,
            Task::Check(check) => check.instance.index,
        }
    }
}

/// How far a peer check is.
enum CheckState {
    /// Waiting for the worker, or running. The worker has the instance.
    Running,
    /// Passed. The instance is here until the requester takes it.
    Passed(Instance, PeerInfo),
    /// Not passed. The worker keeps the instance and cleans it up.
    Failed(PeerError),
    /// The requester has its answer or has given up. Every later answer is thrown away.
    Over,
}

/// One peer check, shared by its requester and the worker. There is a new one for each check, so
/// an old requester can never affect a later one.
struct CheckSlot {
    /// **Never** call into Windows or drop or wake anything under this lock. Only
    /// [`Checking`]'s drop takes the [`Desk`] lock too, after this one. Nobody does the opposite.
    state: Mutex<CheckState>,
    waker: WakeSlot,
}

impl CheckSlot {
    fn state(&self) -> MutexGuard<'_, CheckState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The worker's side. If it is dropped without an answer (the task was refused, or the worker
/// panicked), the requester is told so at once.
struct CheckReply(Arc<CheckSlot>);

impl CheckReply {
    /// Whether anybody still waits for the answer.
    fn is_wanted(&self) -> bool {
        matches!(*self.0.state(), CheckState::Running)
    }

    /// Hands the instance to the requester. If that has given up, the instance comes back.
    fn passed(self, instance: Instance, peer: PeerInfo) -> Result<(), Instance> {
        {
            let mut state = self.0.state();
            if !matches!(*state, CheckState::Running) {
                return Err(instance);
            }
            *state = CheckState::Passed(instance, peer);
        }
        self.0.waker.wake();
        Ok(())
    }

    /// Only the first answer counts.
    fn failed(&self, error: PeerError) {
        {
            let mut state = self.0.state();
            if !matches!(*state, CheckState::Running) {
                return;
            }
            *state = CheckState::Failed(error);
        }
        self.0.waker.wake();
    }
}

impl Drop for CheckReply {
    fn drop(&mut self) {
        self.failed(PeerError::WorkerGone);
    }
}

/// The requester's side. Polling and dropping it never wait.
///
/// Dropping it before the answer only gives up the result. The instance stays with its worker,
/// which cleans it up once the check has really ended, or never, if it doesn't end. Dropping
/// it after a check that passed gives the instance back to the worker for cleanup.
struct Checking {
    slot: Arc<CheckSlot>,
    index: usize,
    workers: Arc<Workers>,
}

impl Future for Checking {
    type Output = Result<(Instance, PeerInfo), PeerError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // The waker goes in first, so an answer after this check finds it.
        self.slot.waker.set(cx);
        let mut state = self.slot.state();
        if matches!(*state, CheckState::Running) {
            return Poll::Pending;
        }
        Poll::Ready(match std::mem::replace(&mut *state, CheckState::Over) {
            CheckState::Passed(instance, peer) => Ok((instance, peer)),
            CheckState::Failed(error) => Err(error),
            // Polled again after its answer.
            CheckState::Running | CheckState::Over => Err(PeerError::Closed),
        })
    }
}

impl Drop for Checking {
    fn drop(&mut self) {
        drop(self.slot.waker.replace(None));
        let before = {
            let mut state = self.slot.state();
            let before = std::mem::replace(&mut *state, CheckState::Over);
            if matches!(before, CheckState::Running) {
                // With `state` locked, so the worker can't have gone on to the next phase.
                let mut desk = self.workers.desk();
                let phase = &mut desk.phases[self.index];
                if *phase == Phase::InUse {
                    *phase = Phase::Cleaning;
                }
            }
            before
        };
        if let CheckState::Passed(instance, _) = before {
            self.workers.clean(Job {
                instance,
                ops: [None, None],
                failed: None,
            });
        }
    }
}

/// What one worker is asked to do. There is one for each instance, so no instance can use up
/// another one's place.
#[derive(Default)]
struct Seat {
    /// An instance has one owner, so there is never more than one.
    task: Option<Task>,
    /// The I/O thread answered a start that nobody waited for any more. See [`Workers::late`].
    late: bool,
}

/// What the workers share with the listener and its connections.
///
/// **Never** call into Windows, drop an operation, instance or waker, or wake a task under its
/// lock. Nothing that holds it can block, and a worker that waits for work doesn't hold it, so
/// everyone gets it at once. (Notifying a [`Condvar`] never waits, so that is allowed.)
struct Desk {
    /// Of each instance.
    seats: Vec<Seat>,
    /// Listening again. `accept` collects them.
    returned: Vec<Waiting>,
    /// Of each instance.
    phases: Vec<Phase>,
    /// Wakes `accept` when an instance returns or breaks.
    accept: Option<Waker>,
    /// The error of the last attempt that failed.
    last_error: Option<u32>,
    /// Worker threads that were created, or are being created, and haven't ended.
    running: usize,
    /// A worker ended in some other way than normally.
    crashed: bool,
    /// Binding failed before any instance was handed out. All workers end at once.
    cancelled: bool,
    /// The listener is gone, so nothing may listen any more.
    closed: bool,
    /// Workers that have their instance for good, now that the listener is gone.
    parked: usize,
    /// All of them have. Each worker now closes its own instance.
    leaving: bool,
    /// Workers that have closed their instance.
    gone: usize,
    /// Closed by the last worker, after every instance.
    dir: PinnedDir,
    /// Every instance and the directory have been closed.
    finished: bool,
}

struct Workers {
    desk: Mutex<Desk>,
    /// Wakes one worker. One for each instance.
    work: Vec<Condvar>,
    /// `finished` was set, or a worker ended.
    done: Condvar,
    /// Of each worker.
    pulses: Vec<Arc<Pulse>>,
}

impl Workers {
    /// Each [`Beat`] belongs to one worker. Once it is dropped, every task for that worker's
    /// instance is refused.
    fn new(instances: usize) -> (Arc<Self>, Vec<Beat>) {
        let (pulses, beats) = (0..instances).map(|_| Pulse::new()).unzip();
        let workers = Workers {
            desk: Mutex::new(Desk {
                seats: (0..instances).map(|_| Seat::default()).collect(),
                returned: Vec::with_capacity(instances),
                phases: vec![Phase::Listening; instances],
                accept: None,
                last_error: None,
                running: 0,
                crashed: false,
                cancelled: false,
                closed: false,
                parked: 0,
                leaving: false,
                gone: 0,
                dir: PinnedDir(None),
                finished: false,
            }),
            work: (0..instances).map(|_| Condvar::new()).collect(),
            done: Condvar::new(),
            pulses,
        };
        (Arc::new(workers), beats)
    }

    fn desk(&self) -> MutexGuard<'_, Desk> {
        // Every change is a few simple moves, so a panic can't leave it half done.
        self.desk.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this instance's worker has ended. Then nothing can check or clean it up again.
    fn is_dead(&self, index: usize) -> bool {
        self.pulses[index].is_dead()
    }

    /// Gives an instance back to its worker. **Never waits**, wherever it is called.
    fn clean(&self, job: Job) {
        self.give(Task::Clean(job), Phase::Cleaning);
    }

    /// Asks the instance's worker for the peer check. Never waits. If the task is refused, the
    /// answer says so.
    fn check(self: &Arc<Self>, instance: Instance, user: Sid) -> Checking {
        let slot = Arc::new(CheckSlot {
            state: Mutex::new(CheckState::Running),
            waker: WakeSlot::default(),
        });
        let checking = Checking {
            slot: slot.clone(),
            index: instance.index,
            workers: self.clone(),
        };
        let task = CheckTask {
            instance,
            user,
            reply: CheckReply(slot),
        };
        self.give(Task::Check(task), Phase::InUse);
        checking
    }

    /// If that worker is dead, the instance is broken. (Also if it already has a task. That would
    /// mean that the instance had two owners, so it can't happen.) It can't be disconnected here,
    /// because that can block, and no other worker may take it. So its client stays connected
    /// until it closes, without being served, and its slot stays taken.
    fn give(&self, task: Task, phase: Phase) {
        let index = task.index();
        let (refused, accept) = {
            let mut desk = self.desk();
            // Under the lock: a worker that dies after this finds the task (see `WorkerEnd`).
            if self.is_dead(index) || desk.seats[index].task.is_some() {
                desk.phases[index] = Phase::Broken;
                (Some(task), desk.accept.take())
            } else {
                desk.phases[index] = phase;
                desk.seats[index].task = Some(task);
                self.work[index].notify_one();
                (None, None)
            }
        };
        // Frees, abandons or leaks its operations, leaks its pipe, and answers its check.
        // Doesn't wait.
        drop(refused);
        wake(accept);
    }

    /// The I/O thread has answered a start on this instance that its worker no longer waited
    /// for, or the I/O thread has ended, so no answer will come. Tells the worker, which then
    /// ends the operation, disconnects and listens again (see [`Worker::resume`]). It may have
    /// nothing to do: the answer may have been taken already. Never waits. The flag stays until
    /// the worker looks, so it can't be missed.
    ///
    /// If this instance's worker is dead, nobody does anything. Its instance is lost anyway. Then
    /// an operation that starts late may let one client connect, which is never served.
    fn late(&self, index: usize) {
        let mut desk = self.desk();
        desk.seats[index].late = true;
        self.work[index].notify_one();
    }

    /// Instances that can never take another client. This includes every instance whose worker
    /// is dead, wherever it is now: nobody can check its next client or bring it back. It
    /// doesn't include an [unanswered](Phase::Unanswered) one, which comes back once the I/O
    /// thread answers.
    fn lost(&self, desk: &Desk) -> usize {
        let lost = |(i, phase): &(usize, &Phase)| {
            matches!(phase, Phase::Broken | Phase::Closed) || self.is_dead(*i)
        };
        desk.phases.iter().enumerate().filter(lost).count()
    }

    /// Instances that aren't lost, but wait for the I/O thread's answer.
    fn unanswered(&self, desk: &Desk) -> usize {
        let waits =
            |(i, phase): &(usize, &Phase)| **phase == Phase::Unanswered && !self.is_dead(*i);
        desk.phases.iter().enumerate().filter(waits).count()
    }

    /// Wakes every worker, after something that all of them look at has changed.
    fn notify_all(&self) {
        for work in &self.work {
            work.notify_one();
        }
    }

    /// Before any instance was handed out: ends all workers, and **waits** for that, up to
    /// `limit`.
    fn cancel(&self, limit: Duration) {
        let mut desk = self.desk();
        desk.cancelled = true;
        self.notify_all();
        let running = |desk: &mut Desk| desk.running > 0;
        drop(self.done.wait_timeout_while(desk, limit, running));
    }

    /// **Waits** until everything is closed, up to `limit`. If a worker has crashed, that never
    /// happens, so this doesn't wait for it.
    fn wait_until_finished(&self, limit: Duration) {
        let running = |desk: &mut Desk| !desk.finished && !desk.crashed;
        let waited = self.done.wait_timeout_while(self.desk(), limit, running);
        drop(waited);
    }
}

/// An instance that its worker will try again. Nobody can connect to it.
struct Retry {
    instance: Instance,
    /// If not, its last client may still be connected, so that has to be done first.
    disconnected: bool,
    due: StdInstant,
}

enum Work {
    Task(Task),
    Late,
    Retry(Retry),
    Close,
    Cancel,
}

/// Keeps the data directory open. Like [`Instance`], it isn't closed by accident: while the name
/// is taken, it must keep meaning this directory.
struct PinnedDir(Option<File>);

impl Drop for PinnedDir {
    fn drop(&mut self) {
        std::mem::forget(self.0.take());
    }
}

/// Marks the worker as dead, however it ends. Unless it ended normally, its instance is broken.
/// Then refuses the task that nobody will do any more, and wakes everyone who waits.
struct WorkerEnd {
    index: usize,
    beat: Beat,
    workers: Arc<Workers>,
    normal: bool,
}

impl Drop for WorkerEnd {
    fn drop(&mut self) {
        // First: from here on, every new task is refused.
        self.beat.die();
        let (task, accept) = {
            let mut desk = self.workers.desk();
            desk.running -= 1;
            if !self.normal {
                desk.phases[self.index] = Phase::Broken;
                desk.crashed = true;
            }
            (desk.seats[self.index].task.take(), desk.accept.take())
        };
        drop(task);
        self.workers.done.notify_all();
        wake(accept);
    }
}

/// One instance's worker: a thread that does everything on this instance that can block, one
/// step at a time and in order. It checks the peer and cleans up. It never touches another
/// instance. See "Threads" in the module docs.
///
/// If it panics, it isn't replaced. Whatever it owned stays open, unused, and its instance is
/// lost. All other instances go on. But after the listener is dropped, nothing is closed until
/// the process ends.
struct Worker {
    /// Broken, or (after the listener is gone) closed: never used again. Really closed only at
    /// the end, once every worker has its instance for good.
    kept: Option<Instance>,
    /// Waiting for its next attempt.
    retry: Option<Retry>,
    /// Waiting for the I/O thread's answer to one of its operations ([`Phase::Unanswered`]).
    /// Nothing else is done with the instance meanwhile.
    unanswered: Option<Job>,
    /// Counted in [`Desk::parked`].
    parked: bool,
    io: Arc<IoThread>,
    workers: Arc<Workers>,
    /// Dropped last: the fields above never close anything by themselves.
    end: WorkerEnd,
}

impl Worker {
    /// Creates the worker's thread. It waits for its instance. If the thread can't be created,
    /// it counts as crashed, and the other workers must be [cancelled](Workers::cancel).
    fn spawn(
        index: usize,
        beat: Beat,
        workers: &Arc<Workers>,
        io: &Arc<IoThread>,
    ) -> Result<(), u32> {
        workers.desk().running += 1;
        let worker = Worker {
            kept: None,
            retry: None,
            unanswered: None,
            parked: false,
            io: io.clone(),
            workers: workers.clone(),
            end: WorkerEnd {
                index,
                beat,
                workers: workers.clone(),
                normal: false,
            },
        };
        // If this fails, it drops the closure, and so `worker`.
        let run = Box::new(move || worker.run());
        (io.calls.spawn)(format!("agettalk-admin-{index}"), run).map_err(|e| os_code(&e))
    }

    fn run(mut self) {
        loop {
            match self.next() {
                Work::Task(Task::Clean(job)) => self.clean(job),
                Work::Task(Task::Check(task)) => self.check(task),
                Work::Late => self.resume(),
                Work::Retry(Retry {
                    instance,
                    disconnected,
                    ..
                }) => self.make_ready(instance, disconnected, None),
                Work::Close => {
                    self.close();
                    break;
                }
                Work::Cancel => break,
            }
        }
        self.end.normal = true;
    }

    /// Waits for something to do. Answers questions meanwhile.
    fn next(&mut self) -> Work {
        let index = self.end.index;
        let mut desk = self.workers.desk();
        loop {
            // Under the lock: whoever asks takes the lock before waking us, so either this
            // answers, or the wait below ends.
            self.end.beat.idle();
            if desk.cancelled {
                return Work::Cancel;
            }
            // First, so that an answer is looked at before anything else. (A worker that waits
            // for one hasn't parked, so nobody leaves before it has it.)
            if std::mem::take(&mut desk.seats[index].late) {
                self.end.beat.step();
                return Work::Late;
            }
            if let Some(task) = desk.seats[index].task.take() {
                self.end.beat.step();
                return Work::Task(task);
            }
            let now = StdInstant::now();
            let closed = desk.closed;
            if let Some(retry) = self.retry.take_if(|retry| closed || retry.due <= now) {
                self.end.beat.step();
                return Work::Retry(retry);
            }
            if closed && self.kept.is_some() && !self.parked {
                self.parked = true;
                desk.parked += 1;
                if desk.parked == desk.phases.len() {
                    desk.leaving = true;
                    self.workers.notify_all();
                }
            }
            if desk.leaving {
                self.end.beat.step();
                return Work::Close;
            }
            let work = &self.workers.work[index];
            desk = match &self.retry {
                Some(retry) => {
                    let wait = retry.due.saturating_duration_since(now);
                    let woken = work.wait_timeout(desk, wait);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
                None => work.wait(desk).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }

    /// Closes the instance. The last worker then closes the directory, so the name means this
    /// directory for as long as any instance has it. If closing an instance gets stuck, the
    /// directory stays open too.
    fn close(&mut self) {
        if let Some(instance) = self.kept.take() {
            self.end.beat.step();
            #[cfg(test)]
            (self.io.calls.at)(Step::ClosingPipe, instance.index);
            instance.close();
        }
        let mut dir = {
            let mut desk = self.workers.desk();
            desk.gone += 1;
            if desk.gone < desk.phases.len() {
                return;
            }
            std::mem::replace(&mut desk.dir, PinnedDir(None))
        };
        self.end.beat.step();
        #[cfg(test)]
        (self.io.calls.at)(Step::ClosingDir, self.end.index);
        drop(dir.0.take());
        self.workers.desk().finished = true;
        // `WorkerEnd` wakes whoever waits for this.
    }

    /// Runs the peer check, unless nobody wants it any more. Impersonating and reverting both
    /// happen inside `calls.check`, so on this thread. **Nothing else can start on the instance
    /// meanwhile**, because it is here. Only after the check has returned is the instance either
    /// handed back (if it passed and is still wanted) or cleaned up. If the check never returns,
    /// neither happens.
    fn check(&mut self, task: CheckTask) {
        let CheckTask {
            instance,
            user,
            reply,
        } = task;
        let result = if !reply.is_wanted() {
            Err(PeerError::Closed)
        } else if instance.is_unconfirmed() {
            Err(PeerError::ReadTooFar)
        } else {
            (self.io.calls.check)(instance.pipe.as_handle(), &user)
        };
        let instance = match result {
            Ok(peer) => match reply.passed(instance, peer) {
                Ok(()) => return,
                // Too late: the result is thrown away.
                Err(instance) => instance,
            },
            Err(error) => {
                self.workers.desk().phases[self.end.index] = Phase::Cleaning;
                reply.failed(error);
                instance
            }
        };
        self.make_ready(instance, false, None);
    }

    fn clean(&mut self, job: Job) {
        let Job {
            instance,
            mut ops,
            failed,
        } = job;
        // They must end before the disconnect.
        for op in ops.iter_mut().flatten() {
            op.end(|| self.end.beat.step());
            #[cfg(test)]
            (self.io.calls.at)(Step::Ended, instance.index);
        }
        // Only looks. Ending the second one can take up to `START_WAIT + END_WAIT`, and the first
        // one's answer can arrive meanwhile. Taking it here would make that operation neither
        // unanswered nor ended, so it would be dropped while it runs, and the instance lost.
        // Left in the channel, it is taken once the I/O thread has told us (`resume`).
        if ops.iter().flatten().any(DirectOp::is_unanswered) {
            let job = Job {
                instance,
                ops,
                failed,
            };
            return self.wait_for_answer(job);
        }
        // Frees them, or marks the instance if an end isn't confirmed.
        drop(ops);
        self.make_ready(instance, false, failed);
    }

    /// Keeps the instance and its operations until the I/O thread has answered. If it was a
    /// connection's, its client is cut off now, as it would be without the wait. That proves
    /// nothing and changes no rule: the operations are ended and confirmed, and the instance is
    /// disconnected again, before it is used. A late connect is left alone until then. A client
    /// may connect meanwhile, and is cut off by that last disconnect, never served.
    fn wait_for_answer(&mut self, job: Job) {
        #[cfg(test)]
        (self.io.calls.at)(Step::Parking, job.instance.index);
        if job
            .ops
            .iter()
            .flatten()
            .any(|op| op.kind != OpKind::Connect)
        {
            self.end.beat.step();
            let _ = (self.io.calls.disconnect)(job.instance.pipe.as_handle());
        }
        self.workers.desk().phases[job.instance.index] = Phase::Unanswered;
        self.unanswered = Some(job);
        // If the I/O thread has answered meanwhile, it has told us, and `next` sees that.
    }

    /// Told by the I/O thread ([`Workers::late`]). Goes on with the instance that waits for an
    /// answer, once there is one. Otherwise, the answer was already taken, and this does
    /// nothing.
    fn resume(&mut self) {
        let Some(mut job) = self.unanswered.take() else {
            return;
        };
        #[cfg(test)]
        (self.io.calls.at)(Step::Resuming, job.instance.index);
        // Takes every answer that is there, so each one is received once, here or in `end`.
        // One that comes after this tells us again.
        for op in job.ops.iter_mut().flatten() {
            op.check();
        }
        if job.ops.iter().flatten().any(DirectOp::is_unanswered) {
            self.unanswered = Some(job);
            return;
        }
        self.workers.desk().phases[job.instance.index] = Phase::Cleaning;
        self.clean(job);
    }

    /// Disconnects the instance (unless that is done) and makes it listen again. Its operations
    /// have ended, or it is marked as unconfirmed. If `failed` is set, its last connect failed
    /// with this error, so it pauses before it listens again.
    fn make_ready(&mut self, instance: Instance, disconnected: bool, failed: Option<u32>) {
        let disconnect = if disconnected {
            Ok(())
        } else {
            self.end.beat.step();
            (self.io.calls.disconnect)(instance.pipe.as_handle())
        };
        if instance.is_unconfirmed() {
            return self.keep(instance, Phase::Broken);
        }
        // If the disconnect failed, closing the instance cuts off its client.
        if self.workers.desk().closed {
            return self.keep(instance, Phase::Closed);
        }
        if let Err(code) = disconnect {
            return self.try_later(instance, false, code);
        }
        if let Some(code) = failed {
            return self.try_later(instance, true, code);
        }
        self.end.beat.step();
        match Waiting::start(&self.io, instance) {
            Ok(waiting) => self.give_back(waiting),
            Err(CannotListen::NotStarted(instance, NotStarted::IoThreadDead)) => {
                self.keep(instance, Phase::Broken);
            }
            Err(CannotListen::NotStarted(instance, reason)) => {
                self.try_later(instance, true, reason.code());
            }
            // Not `clean`, which could start again from here. It was disconnected just now.
            Err(CannotListen::MayBeRunning(waiting, MayBeRunning::Unanswered)) => {
                self.wait_for_answer(waiting.into_job(None));
            }
            Err(CannotListen::MayBeRunning(waiting, MayBeRunning::Lost)) => {
                let Waiting { connect, instance } = *waiting;
                // Leaks it, and marks the instance.
                drop(connect);
                self.keep(instance, Phase::Broken);
            }
        }
    }

    /// Never uses it again, but keeps it open, so that its slot stays taken.
    fn keep(&mut self, instance: Instance, phase: Phase) {
        let accept = {
            let mut desk = self.workers.desk();
            desk.phases[instance.index] = phase;
            desk.accept.take()
        };
        self.kept = Some(instance);
        wake(accept);
    }

    /// Keeps it for another attempt after a pause. Meanwhile, it isn't listening.
    fn try_later(&mut self, mut instance: Instance, disconnected: bool, code: u32) {
        instance.failures = instance.failures.saturating_add(1);
        {
            let mut desk = self.workers.desk();
            desk.phases[instance.index] = Phase::Retrying;
            desk.last_error = Some(code);
        }
        let due = StdInstant::now() + retry_delay(instance.failures);
        self.retry = Some(Retry {
            instance,
            disconnected,
            due,
        });
    }

    /// Gives a listening instance back to the listener, if there still is one.
    fn give_back(&mut self, waiting: Waiting) {
        let (too_late, accept) = {
            let mut desk = self.workers.desk();
            if desk.closed {
                (Some(waiting), None)
            } else {
                desk.phases[waiting.instance.index] = Phase::Listening;
                desk.returned.push(waiting);
                (None, desk.accept.take())
            }
        };
        if let Some(waiting) = too_late {
            // This ends with `keep`, because the listener is gone.
            self.clean(waiting.into_job(None));
        }
        wake(accept);
    }
}

impl Waiting {
    fn into_job(self, failed: Option<u32>) -> Job {
        Job {
            instance: self.instance,
            ops: [Some(self.connect), None],
            failed,
        }
    }
}

// ---------------------------------------------------------------------------
// Server: health
// ---------------------------------------------------------------------------

/// What an instance counts as in [`Health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counted {
    Listening,
    InUse,
    Cleaning,
    Retrying,
    Stuck,
    Broken,
    Closed,
}

/// Pure. The worker matters as much as the phase: an instance that is listening can't serve
/// anyone while its worker is stuck or dead. A `Closed` instance whose worker has ended was
/// closed normally, because a worker that ends in any other way makes it `Broken`. An instance
/// that waits for the I/O thread's answer counts as stuck: it can't be used until the I/O
/// thread goes on, but it isn't lost.
fn counts_as(phase: Phase, worker: WorkerHealth) -> Counted {
    match (phase, worker) {
        (Phase::Broken, _) => Counted::Broken,
        (Phase::Closed, WorkerHealth::Dead) => Counted::Closed,
        (_, WorkerHealth::Dead) => Counted::Broken,
        (_, WorkerHealth::Stuck(_)) | (Phase::Unanswered, _) => Counted::Stuck,
        (Phase::Listening, _) => Counted::Listening,
        (Phase::InUse, _) => Counted::InUse,
        (Phase::Cleaning, _) => Counted::Cleaning,
        (Phase::Retrying, _) => Counted::Retrying,
        (Phase::Closed, _) => Counted::Closed,
    }
}

/// Checks the channel's health. Can be cloned and used from any task, also while another task
/// waits in `accept`. It doesn't keep the listener, its threads or its instances alive. After
/// they are gone, every thread is dead.
#[derive(Clone)]
pub struct HealthMonitor {
    workers: Arc<Workers>,
    io_pulse: Arc<Pulse>,
    io_wake: Arc<OwnedHandle>,
}

impl HealthMonitor {
    /// Asks the I/O thread and every worker whether they are running, and waits up to
    /// [`SLOW_AFTER`] for their answers, normally less than a few milliseconds. Nothing here
    /// blocks the calling thread, takes an instance's place for a task or an operation, or
    /// connects to the pipe. Nothing is locked, unlocked or restarted. It is safe to call
    /// often, from several tasks, and to cancel.
    ///
    /// Call it about once a second, in its own task, so that problems are noticed while nobody
    /// connects. [`Health`] says what each result means, and **what it can't see**.
    pub async fn health(&self) -> Health {
        let io = self.io_pulse.ask();
        set_event(&self.io_wake);
        let asked: Vec<_> = self.workers.pulses.iter().map(|p| p.ask()).collect();
        // Taking the lock once makes sure that each worker either saw its question or is
        // already waiting, so this can't be missed.
        drop(self.workers.desk());
        self.workers.notify_all();

        let unanswered = || {
            let workers = self.workers.pulses.iter().zip(&asked);
            let mut all = workers.chain([(&self.io_pulse, &io)]);
            all.any(|(pulse, question)| !pulse.is_dead() && !pulse.has_answered(*question))
        };
        let end = StdInstant::now() + SLOW_AFTER;
        while unanswered() && StdInstant::now() < end {
            sleep(Duration::from_millis(2)).await;
        }
        self.snapshot(io, &asked)
    }

    fn snapshot(&self, io: u64, asked: &[u64]) -> Health {
        let desk = self.workers.desk();
        let pulses = self.workers.pulses.iter().zip(asked);
        let workers: Vec<_> = pulses.map(|(p, question)| p.worker(*question)).collect();
        let counted = desk.phases.iter().zip(&workers);
        let counted: Vec<_> = counted.map(|(p, w)| counts_as(*p, *w)).collect();
        let count = |what| counted.iter().filter(|c| **c == what).count();
        let retrying = desk.phases.contains(&Phase::Retrying);
        Health {
            io_thread: self.io_pulse.health(io),
            listening: count(Counted::Listening),
            in_use: count(Counted::InUse),
            cleaning: count(Counted::Cleaning),
            retrying: count(Counted::Retrying),
            stuck: count(Counted::Stuck),
            broken: count(Counted::Broken),
            closed: count(Counted::Closed),
            last_retry_error: desk.last_error.filter(|_| retrying),
            workers,
        }
    }
}

// ---------------------------------------------------------------------------
// Server: connections
// ---------------------------------------------------------------------------

/// Shared by the listener and its connections.
struct Shared {
    workers: Arc<Workers>,
    /// Runs until the listener, its connections, the workers and all operations are gone.
    io: Arc<IoThread>,
    user: Sid,
}

/// One instance while a connection uses it. Dropping it gives the instance and its unfinished
/// operations to its worker, without waiting. This and [`Checking`] are the only ways in which
/// a connection's instance is reused.
///
/// Reads never ask for more than the caller's buffer holds, so nothing is ever read ahead. If a
/// read is cancelled before it has data, it stays pending, and the next call continues it, so
/// no byte is lost.
struct Lease {
    /// Until the peer check has passed, nothing can be written.
    checked: bool,
    /// Bytes read so far.
    total: usize,
    read: Option<DirectOp>,
    write: Option<DirectOp>,
    /// `None` while its worker has it for the peer check, and for good if it doesn't come back.
    /// Then nothing can be read or written, and dropping this does nothing.
    instance: Option<Instance>,
    shared: Arc<Shared>,
}

/// Continues the operation in `slot`, or begins one. Never waits. An operation whose end isn't
/// confirmed stays in the slot, so it ends up with its instance's worker.
fn poll_op(
    slot: &mut Option<DirectOp>,
    begin: impl FnOnce() -> Result<DirectOp, NotStarted>,
    cx: &mut Context<'_>,
) -> Poll<Result<(usize, DirectOp), u32>> {
    let mut op = match slot.take() {
        Some(op) => op,
        None => begin().map_err(NotStarted::code)?,
    };
    match op.poll(cx) {
        Poll::Ready(Ok(n)) => Poll::Ready(Ok((n, op))),
        Poll::Ready(Err(code)) => {
            if op.result.is_none() {
                *slot = Some(op);
            }
            Poll::Ready(Err(code))
        }
        Poll::Pending => {
            *slot = Some(op);
            Poll::Pending
        }
    }
}

fn io_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

impl Lease {
    /// Has the instance's worker check the identity for the first frame, which was `frame_bytes`
    /// long with its header. Waits for that until `end`, and **accepts nothing afterwards**. See
    /// "Whose token is it?" for what that identity means and why nothing else can start.
    ///
    /// On an error, and if this future is dropped, the worker may still have the instance. Then it
    /// cleans it up once the check has ended.
    async fn check_peer(
        &mut self,
        frame_bytes: usize,
        end: Instant,
    ) -> Result<PeerInfo, PeerError> {
        let instance = self.instance.take_if(|instance| {
            // Nothing after the frame may have been read, and nothing may still be running.
            self.read.is_none()
                && self.write.is_none()
                && !instance.is_unconfirmed()
                && self.total == frame_bytes
        });
        let Some(instance) = instance else {
            return Err(match self.instance {
                Some(_) => PeerError::ReadTooFar,
                None => PeerError::Closed,
            });
        };
        if Instant::now() >= end {
            self.instance = Some(instance);
            return Err(PeerError::CheckTimedOut);
        }
        let checking = self
            .shared
            .workers
            .check(instance, self.shared.user.clone());
        // On a timeout, this drops `checking`. From then on, the result is thrown away.
        let (instance, peer) = timeout_at(end, checking)
            .await
            .map_err(|_| PeerError::CheckTimedOut)??;
        // The check has ended, so this can be used again, if only for cleanup.
        self.instance = Some(instance);
        // `timeout_at` polls first, so the result can be too late.
        if Instant::now() >= end {
            return Err(PeerError::CheckTimedOut);
        }
        self.checked = true;
        Ok(peer)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(instance) = self.instance.take() {
            self.shared.workers.clean(Job {
                instance,
                ops: [self.read.take(), self.write.take()],
                failed: None,
            });
        }
    }
}

impl AsyncRead for Lease {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Lease {
            read,
            instance,
            shared,
            total,
            ..
        } = &mut *self;
        let instance = instance.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let begin =
            || DirectOp::begin(&shared.io, instance, OpKind::Read, vec![0; buf.remaining()]);
        poll_op(read, begin, cx).map(|result| match result {
            // Only possible if the caller came back with a smaller buffer.
            Ok((n, _)) if n > buf.remaining() => Err(io::ErrorKind::InvalidInput.into()),
            Ok((n, op)) => {
                *total = total.saturating_add(n);
                buf.put_slice(op.data());
                Ok(())
            }
            // The client closed: the end of the stream, as in mio.
            Err(ERROR_BROKEN_PIPE) => Ok(()),
            Err(code) => Err(io_error(code)),
        })
    }
}

impl AsyncWrite for Lease {
    /// The bytes are copied once, when the write begins. It returns when the pipe has taken
    /// them all, so a write limit really covers that. Don't come back with other bytes after
    /// cancelling a write. [`FramedIo`] closes the connection then.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Lease {
            checked,
            write,
            instance,
            shared,
            ..
        } = &mut *self;
        let instance = instance.as_ref().filter(|_| *checked);
        let instance = instance.ok_or(io::ErrorKind::NotConnected)?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let begin = || DirectOp::begin(&shared.io, instance, OpKind::Write, bytes.to_vec());
        poll_op(write, begin, cx).map(|result| match result {
            Ok((n, _)) if n > bytes.len() => Err(io::ErrorKind::InvalidInput.into()),
            Ok((n, _)) => Ok(n),
            Err(code) => Err(io_error(code)),
        })
    }

    /// Every write has already reached the pipe.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// If binding fails after it started listening, how long `bind` waits until everything is
/// closed again.
const BIND_CLEANUP_WAIT: Duration = Duration::from_secs(5);

/// The server side. Keep it until the daemon exits. See "Shutdown order" in the module docs for
/// what happens when it is dropped. Dropping it never waits, also not for connections.
pub struct AdminListener {
    /// Listening, also between `accept` calls.
    idle: Vec<Waiting>,
    shared: Arc<Shared>,
}

impl AdminListener {
    /// Creates all [`PIPE_INSTANCES`] instances, checks the owner, the DACL and the integrity
    /// label of each, starts the I/O thread and one worker for each instance, and only then lets
    /// clients connect. If any step fails, everything is closed again (see [`BindError`]).
    /// There is no other name and no default descriptor.
    ///
    /// If a thread can't be created, no instance has listened or been handed out yet. This ends
    /// the threads that were created, waiting up to 5 s for that. Then it closes every instance
    /// and the directory itself, before it returns.
    ///
    /// **This blocks the calling thread**, normally for milliseconds. Each instance waits up to
    /// 2 s for the I/O thread, and a failed bind up to 5 s for its cleanup. So at worst, this
    /// waits about 37 s for the threads. Creating threads, and creating, checking, disconnecting
    /// and closing instances, has no limit. Call it before accepting work, or on a blocking
    /// thread. It needs no Tokio runtime. Open the store first (see the module docs).
    ///
    /// If it fails because the I/O thread didn't answer a start in time
    /// ([`BindError::IoThreadSlow`]), that instance's worker keeps everything open until the
    /// answer comes, also after this returns, and possibly until the process ends. Until then,
    /// the name and the directory stay taken **by this process**, and binding again fails with
    /// [`BindError::NameInUse`]. Don't retry in a loop (see [`BindError`]).
    pub fn bind(dir: &Path, process: &AllowedProcess) -> Result<Self, BindError> {
        let dir = open_dir(dir, true)?;
        let user = process.user();
        let name = name_for(&dir, user)?;
        let instances = create_instances(&name, &pipe_sddl(user))?;
        for pipe in &instances {
            check_owner_and_dacl(pipe.as_handle(), user)?;
            check_label(pipe.as_handle())?;
        }
        Self::listen(instances, user, Some(dir), SYSTEM_CALLS)
    }

    /// Starts listening. Only `bind` (after its checks) and tests use it.
    fn listen(
        pipes: Vec<OwnedHandle>,
        user: &Sid,
        dir: Option<File>,
        calls: Calls,
    ) -> Result<Self, BindError> {
        let (workers, io) = match Self::start_threads(pipes.len(), calls) {
            Ok(threads) => threads,
            Err(code) => {
                // The directory last, so that the name can't mean another one before that.
                drop(pipes);
                drop(dir);
                return Err(BindError::Thread(code));
            }
        };
        // From here on, only the workers close the instances and the directory.
        workers.desk().dir.0 = dir;
        let mut listener = AdminListener {
            idle: Vec::with_capacity(pipes.len()),
            shared: Arc::new(Shared {
                workers,
                io,
                user: user.clone(),
            }),
        };
        let mut unused = Vec::new();
        let mut error = None;
        for (index, pipe) in pipes.into_iter().enumerate() {
            let instance = Instance::new(index, pipe);
            if error.is_some() {
                unused.push(Job {
                    instance,
                    ops: [None, None],
                    failed: None,
                });
                continue;
            }
            match Waiting::start(&listener.shared.io, instance) {
                Ok(waiting) => listener.idle.push(waiting),
                Err(CannotListen::NotStarted(instance, reason)) => {
                    let code = reason.code();
                    error = Some(BindError::Instance { index, code });
                    unused.push(Job {
                        instance,
                        ops: [None, None],
                        failed: None,
                    });
                }
                // Its worker keeps it until the answer comes, and only then closes everything. The
                // instance was created; it is the I/O thread that didn't answer.
                Err(CannotListen::MayBeRunning(waiting, _)) => {
                    error = Some(BindError::IoThreadSlow { index });
                    unused.push(waiting.into_job(None));
                }
            }
        }
        let Some(error) = error else {
            return Ok(listener);
        };
        let workers = listener.shared.workers.clone();
        // First, so that the workers don't let the other instances listen.
        drop(listener);
        for job in unused {
            workers.clean(job);
        }
        workers.wait_until_finished(BIND_CLEANUP_WAIT);
        Err(error)
    }

    /// Starts every thread, or none: if one can't be created, the others end again, and this
    /// **waits** for that, up to [`BIND_CLEANUP_WAIT`]. They have no instance yet.
    fn start_threads(instances: usize, calls: Calls) -> Result<(Arc<Workers>, Arc<IoThread>), u32> {
        let (workers, beats) = Workers::new(instances);
        let io = IoThread::spawn(calls, workers.clone())?;
        for (index, beat) in beats.into_iter().enumerate() {
            if let Err(code) = Worker::spawn(index, beat, &workers, &io) {
                let end = StdInstant::now() + BIND_CLEANUP_WAIT;
                workers.cancel(BIND_CLEANUP_WAIT);
                // No worker uses it any more, so this stops the I/O thread.
                let pulse = io.pulse.clone();
                drop(io);
                while !pulse.is_dead() && StdInstant::now() < end {
                    std::thread::sleep(Duration::from_millis(1));
                }
                return Err(code);
            }
        }
        Ok((workers, io))
    }

    /// How many instances can still be used, now or later, out of [`PIPE_INSTANCES`]. **This
    /// doesn't say that the channel works**: all of them may be in use, retrying or waiting
    /// for a stuck worker. Use [`HealthMonitor::health`] for that.
    ///
    /// An instance that waits for the I/O thread's answer to a start isn't counted. It isn't lost
    /// either: it comes back once the I/O thread answers, so `accept` doesn't give up on it.
    pub fn usable_instances(&self) -> usize {
        let workers = &self.shared.workers;
        let desk = workers.desk();
        desk.phases.len() - workers.lost(&desk) - workers.unanswered(&desk)
    }

    /// For checking the channel's health from another task.
    pub fn monitor(&self) -> HealthMonitor {
        HealthMonitor {
            workers: self.shared.workers.clone(),
            io_pulse: self.shared.io.pulse.clone(),
            io_wake: self.shared.io.wake.clone(),
        }
    }

    /// Waits for the next client. Call it in a loop, and give each connection to a new task
    /// at once. The client's deadline for its first frame starts when this returns.
    ///
    /// Polling it never blocks. It keeps waiting while cleanup is stuck, even if no instance is
    /// left, because cleanup may recover: check the health too.
    ///
    /// Cancel-safe: if the future is dropped, no instance and no client is lost.
    pub async fn accept(&mut self) -> Result<PendingConn, AcceptError> {
        std::future::poll_fn(|cx| self.poll_accept(cx)).await
    }

    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<Result<PendingConn, AcceptError>> {
        let Shared { workers, io, .. } = &*self.shared;
        // The wakers go in first, so nothing that happens after this is missed.
        io.accept.set(cx);
        let old_waker = {
            let mut desk = workers.desk();
            self.idle.append(&mut desk.returned);
            desk.accept.replace(cx.waker().clone())
        };
        drop(old_waker);
        if io.pulse.is_dead() {
            return Poll::Ready(Err(AcceptError::IoThreadDead));
        }

        // `remove` keeps the order and returned instances join the end, so none of them
        // waits forever.
        let mut i = 0;
        while let Some(waiting) = self.idle.get_mut(i) {
            if workers.is_dead(waiting.instance.index) {
                // Nobody could check its client. This is refused, and so marks it as broken.
                workers.clean(self.idle.remove(i).into_job(None));
                continue;
            }
            match waiting.poll(cx) {
                Poll::Pending => i += 1,
                Poll::Ready(Ok(())) => {
                    // Its connect has ended, so dropping that frees its memory at once.
                    let Waiting { mut instance, .. } = self.idle.remove(i);
                    instance.failures = 0;
                    {
                        // Not if its worker has just died.
                        let mut desk = workers.desk();
                        let phase = &mut desk.phases[instance.index];
                        if *phase == Phase::Listening {
                            *phase = Phase::InUse;
                        }
                    }
                    let lease = Lease {
                        checked: false,
                        total: 0,
                        read: None,
                        write: None,
                        instance: Some(instance),
                        shared: self.shared.clone(),
                    };
                    return Poll::Ready(Ok(PendingConn {
                        io: FramedIo::new(lease),
                        deadline: Instant::now() + FIRST_FRAME_TIMEOUT,
                    }));
                }
                // Its worker disconnects it, so that no client waits there unserved.
                Poll::Ready(Err(code)) => workers.clean(self.idle.remove(i).into_job(Some(code))),
            }
        }
        let desk = workers.desk();
        if workers.lost(&desk) == desk.phases.len() {
            return Poll::Ready(Err(AcceptError::AllInstancesBroken));
        }
        Poll::Pending
    }
}

impl Drop for AdminListener {
    /// Gives all listening instances to their workers, which disconnect waiting clients. Never
    /// waits. The instances stay open until the last connection has ended, so no slot becomes
    /// free while one is still being served.
    fn drop(&mut self) {
        let workers = &self.shared.workers;
        let (returned, waker) = {
            let mut desk = workers.desk();
            desk.closed = true;
            (std::mem::take(&mut desk.returned), desk.accept.take())
        };
        drop(waker);
        for waiting in self.idle.drain(..).chain(returned) {
            workers.clean(waiting.into_job(None));
        }
        // The others may have to end a pause, or may have had their instance for some time.
        workers.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Server: peer check
// ---------------------------------------------------------------------------

/// What the peer policy needs to know about a client token.
#[derive(Debug, Clone)]
struct PeerFacts {
    /// `TokenType` is an impersonation token.
    impersonation: bool,
    /// `TokenImpersonationLevel`.
    level: i32,
    user: Sid,
    /// The user SID only counts for "deny" entries (`SE_GROUP_USE_FOR_DENY_ONLY`).
    user_deny_only: bool,
    integrity: u32,
    app_container: bool,
    /// The token has a list of restricting SIDs.
    restricting_sids: bool,
}

/// The peer policy. Pure. It knows nothing about the message, the session or a process ID.
fn evaluate_peer(peer: &PeerFacts, server: &Sid) -> Result<(), PeerRefusal> {
    if !peer.impersonation || peer.level < SecurityIdentification {
        return Err(PeerRefusal::ImpersonationLevel);
    }
    if peer.user != *server {
        return Err(PeerRefusal::WrongUser);
    }
    if peer.user_deny_only {
        return Err(PeerRefusal::UserDisabled);
    }
    if peer.restricting_sids {
        return Err(PeerRefusal::RestrictedToken);
    }
    if peer.integrity < INTEGRITY_MEDIUM {
        return Err(PeerRefusal::IntegrityTooLow);
    }
    if peer.app_container {
        return Err(PeerRefusal::AppContainer);
    }
    Ok(())
}

impl From<FactError> for PeerError {
    fn from(e: FactError) -> Self {
        PeerError::IdentityUnreadable {
            what: e.what,
            code: e.code,
        }
    }
}

/// Ends impersonation when dropped, on every path. If that fails, the process must not go on
/// as someone else, so it aborts.
struct Impersonation(());

impl Impersonation {
    /// Starts impersonating the pipe's client. The thread must not be impersonating already.
    fn start(pipe: BorrowedHandle<'_>) -> Result<Self, u32> {
        // SAFETY: `pipe` is open for the call. On success, the guard ends the impersonation.
        // On failure, the thread isn't impersonating.
        if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
            return Err(last_error());
        }
        Ok(Impersonation(()))
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no preconditions; acts on the current thread only.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Opens the token that Windows reports for the last data read from `pipe` (see "Whose token
/// is it?" in the module docs). Only `OpenThreadToken` and
/// saving its error code run while impersonating: no await, callback, logging, allocation or
/// panic. The token is queried after reverting.
fn open_client_token(pipe: BorrowedHandle<'_>) -> Result<OwnedHandle, PeerError> {
    if token::thread_is_impersonating()? {
        return Err(PeerError::AlreadyImpersonating);
    }
    let mut raw: HANDLE = null_mut();
    let impersonation =
        Impersonation::start(pipe).map_err(|code| PeerError::IdentityUnreadable {
            what: "impersonation",
            code,
        })?;
    // SAFETY: the pseudo-handle of this thread is always valid and `raw` is writable. 1 is
    // OpenAsSelf: access is checked against this process, which Identification level needs.
    // The new handle isn't inheritable.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) };
    let code = last_error();
    drop(impersonation);

    if ok == 0 {
        return Err(PeerError::IdentityUnreadable {
            what: "the client token",
            code,
        });
    }
    // SAFETY: the call succeeded, so `raw` is an open handle that only we own.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// The whole check. It impersonates, reverts and closes the token on this thread. Only workers
/// call it.
fn system_check(pipe: BorrowedHandle<'_>, server: &Sid) -> Result<PeerInfo, PeerError> {
    let client = open_client_token(pipe)?;
    check_client_token(client.as_handle(), server)
}

fn check_client_token(client: BorrowedHandle<'_>, server: &Sid) -> Result<PeerInfo, PeerError> {
    check_client_token_with(client, server, |client| {
        token::read_u32(client, TokenSessionId, "the session")
    })
}

/// Reads everything the policy needs, then runs it. Anything the policy needs but can't be
/// read is an error. The session is only for diagnostics, so it isn't. Reading it is a
/// parameter only so that tests can make it fail.
fn check_client_token_with(
    client: BorrowedHandle<'_>,
    server: &Sid,
    read_session: impl FnOnce(BorrowedHandle<'_>) -> Result<u32, FactError>,
) -> Result<PeerInfo, PeerError> {
    const DENY_ONLY: u32 = 0x10; // SE_GROUP_USE_FOR_DENY_ONLY
    let kind = token::read_u32(client, TokenType, "the token type")?;
    let impersonation = kind as i32 == TokenImpersonation;
    // Primary tokens have no impersonation level, so reading it would fail.
    let level = if impersonation {
        token::read_u32(client, TokenImpersonationLevel, "the impersonation level")? as i32
    } else {
        0
    };
    let (user, attributes) = token::user(client)?;
    let facts = PeerFacts {
        impersonation,
        level,
        user,
        user_deny_only: attributes & DENY_ONLY != 0,
        integrity: token::integrity(client)?,
        app_container: token::is_app_container(client)?,
        restricting_sids: token::has_restricting_sids(client)?,
    };
    evaluate_peer(&facts, server).map_err(PeerError::Refused)?;
    Ok(PeerInfo {
        session_id: read_session(client).ok(),
    })
}

/// A connected client that hasn't been checked. It can't read, write or reveal anything.
/// Dropping it disconnects the client. Its instance's worker does that, so dropping never waits.
///
/// The only allowed step, and the control for the examples below. They use the same names, and
/// each changes one thing. (**Stable rustdoc only checks that they don't compile, not the error
/// codes.** Only nightly checks those.)
/// ```no_run
/// use bridge_admin::transport::{FirstRequest, PeerError, PendingConn};
/// async fn checked(conn: PendingConn) -> Result<FirstRequest, PeerError> {
///     conn.verify_after_first_read().await
/// }
/// ```
/// Its stream is private:
/// ```compile_fail,E0616
/// use bridge_admin::transport::{FirstRequest, PeerError, PendingConn};
/// async fn checked(conn: PendingConn) -> Result<FirstRequest, PeerError> {
///     let _ = conn.io;
///     conn.verify_after_first_read().await
/// }
/// ```
/// Nothing can be sent before the check:
/// ```compile_fail,E0599
/// use bridge_admin::transport::{FirstRequest, PeerError, PendingConn};
/// async fn checked(conn: PendingConn) -> Result<FirstRequest, PeerError> {
///     conn.refuse_unreadable().await;
///     conn.verify_after_first_read().await
/// }
/// ```
/// The check uses up the connection, so a failed check can't be tried again:
/// ```compile_fail,E0382
/// use bridge_admin::transport::{FirstRequest, PeerError, PendingConn};
/// async fn checked(conn: PendingConn) -> Result<FirstRequest, PeerError> {
///     let _ = conn.verify_after_first_read().await;
///     conn.verify_after_first_read().await
/// }
/// ```
#[must_use = "dropping it disconnects the client"]
pub struct PendingConn {
    io: FramedIo<Lease>,
    /// For the first frame and the peer check together. Set by `accept`.
    deadline: Instant,
}

impl PendingConn {
    /// Reads the first frame, checks the identity that Windows reports for it, and only then
    /// decodes and returns it. That identity doesn't prove who wrote the whole frame, and later
    /// frames aren't checked. The check covers every kind of frame, LockNow included.
    ///
    /// Reading the frame **and checking the peer** have [`FIRST_FRAME_TIMEOUT`] together, counted
    /// from `accept`, and nothing is accepted later. The check runs on the instance's worker, so
    /// a stuck check only holds up that instance. On any error, or if the future is dropped, the
    /// frame is discarded and wiped at once. The client is disconnected and the instance is
    /// cleaned up, but only once a check that has begun has ended. No reply is sent.
    ///
    /// If the client closes right after its frame, the frame is still checked and returned,
    /// so a lock request isn't lost. Anything sent after the frame stays in the pipe.
    ///
    /// **Run this in the connection's own task**, not in the accept loop.
    pub async fn verify_after_first_read(self) -> Result<FirstRequest, PeerError> {
        let (conn, frame, peer) = self.verify_raw().await?;
        Ok(FirstRequest::new(conn, &frame, peer))
    }

    /// The same, before decoding. Only tests use this directly, to send any bytes.
    async fn verify_raw(mut self) -> Result<(Conn, Frame, PeerInfo), PeerError> {
        let until = ReadDeadline::Until(self.deadline);
        let first = match self.io.read(Direction::Request, until).await {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(ConnError::Closed) => return Err(PeerError::Closed),
            Err(ConnError::Frame(e)) => return Err(PeerError::Frame(e)),
        };
        // See "Whose token is it?" in the module docs. There's no `.await` between the end of
        // the read and handing the instance to its worker.
        let lease = self.io.stream_mut().ok_or(PeerError::Closed)?;
        let frame_bytes = HEADER_BYTES + first.len();
        let peer = lease.check_peer(frame_bytes, self.deadline).await?;
        Ok((self.io.boxed(), first, peer))
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Random bytes from Windows' preferred generator, for request IDs. Fails instead of using any
/// other source. `Err` is the NTSTATUS.
pub(super) fn os_random(bytes: &mut [u8; 16]) -> Result<(), u32> {
    // SAFETY: with this flag, the algorithm handle must be null. `bytes` is 16 writable bytes.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(status as u32)
    }
}

/// An open pipe whose owner hasn't been checked. It has no way to write.
struct UnverifiedPipe(File);

impl UnverifiedPipe {
    /// Opens the pipe. The server can identify this process, but not act as it. No
    /// SECURITY_CONTEXT_TRACKING: the identity is fixed when the pipe is opened. The handle
    /// isn't inheritable. **This can block.**
    fn open(name: &str) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .map(UnverifiedPipe)
    }

    /// Checks the owner on the open handle, so it's the same pipe that will be written to.
    /// **This can block.**
    fn verify(self, owner: &Sid) -> Result<VerifiedPipe, ConnectError> {
        let reason = match read_descriptor(self.0.as_handle(), OWNER_SECURITY_INFORMATION) {
            Ok(sd) if sd.owner.as_ref() == Some(owner) => return Ok(VerifiedPipe(self.0)),
            Ok(_) => UntrustedReason::WrongOwner,
            Err(code) => UntrustedReason::OwnerUnreadable(code),
        };
        Err(ConnectError::UntrustedServer(reason))
    }
}

/// An open pipe that belongs to this user. This doesn't prove that the server is AGETTALK (see
/// the parent module). Only [`UnverifiedPipe::verify`] makes one, and nothing else can be used
/// to write.
struct VerifiedPipe(File);

impl VerifiedPipe {
    /// Hands the pipe to Tokio, in the current runtime.
    fn into_stream(self) -> Result<NamedPipeClient, ConnectError> {
        let raw = self.0.into_raw_handle();
        // SAFETY: `raw` is a named pipe that was opened for overlapped I/O. Only we own it, and
        // it isn't on a completion port. Tokio owns it from here on, also if this fails.
        let pipe = unsafe { NamedPipeClient::from_raw_handle(raw) };
        pipe.map_err(|e| ConnectError::Unreachable(os_code(&e)))
    }
}

/// How many opener threads of one kind may exist at once, including stuck ones.
struct OpenLimit {
    opening: AtomicUsize,
    limit: usize,
}

impl OpenLimit {
    const fn new(limit: usize) -> Self {
        OpenLimit {
            opening: AtomicUsize::new(0),
            limit,
        }
    }

    fn permit(&'static self) -> Option<OpenPermit> {
        // Dropping the permit takes the 1 off again, also if it was one too many.
        let before = self.opening.fetch_add(1, Ordering::SeqCst);
        let permit = OpenPermit(self);
        (before < self.limit).then_some(permit)
    }
}

impl Lane {
    /// For the whole process. LockNow has its own, so stuck sessions or stops can't use it up.
    fn limit(self) -> &'static OpenLimit {
        static LOCK_NOW: OpenLimit = OpenLimit::new(8);
        static STOP: OpenLimit = OpenLimit::new(2);
        static SESSION: OpenLimit = OpenLimit::new(4);
        match self {
            Lane::LockNow => &LOCK_NOW,
            Lane::Stop => &STOP,
            Lane::Session => &SESSION,
        }
    }
}

/// Counts one opener thread until it is about to end.
struct OpenPermit(&'static OpenLimit);

impl Drop for OpenPermit {
    fn drop(&mut self) {
        self.0.opening.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct OpenResult {
    ready: Option<Result<VerifiedPipe, ConnectError>>,
    /// Nobody waits for it any more.
    abandoned: bool,
}

/// What an opener thread shares with the task that waits for it.
#[derive(Default)]
struct OpenSlot {
    result: Mutex<OpenResult>,
    waker: WakeSlot,
    /// Every instance was busy at least once.
    busy: AtomicBool,
}

impl OpenSlot {
    fn result(&self) -> MutexGuard<'_, OpenResult> {
        self.result.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The waiting task's side. If it is dropped first, the opener thread closes the pipe unused.
struct Opening(Arc<OpenSlot>);

impl Future for Opening {
    type Output = Result<VerifiedPipe, ConnectError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.waker.set(cx);
        let ready = self.0.result().ready.take();
        ready.map_or(Poll::Pending, Poll::Ready)
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        let unused = {
            let mut result = self.0.result();
            result.abandoned = true;
            result.ready.take()
        };
        // Usually `None`. Otherwise it was ready but never polled: close it.
        drop(unused);
    }
}

/// The opener thread's side. However the thread ends, there is a result.
struct Opener {
    slot: Arc<OpenSlot>,
    result: Option<Result<VerifiedPipe, ConnectError>>,
    _permit: OpenPermit,
}

impl Opener {
    /// Opens the pipe and checks its owner. While every instance is busy, tries again until
    /// `end`, or until nobody waits for it.
    fn run(mut self, name: &str, owner: &Sid, end: StdInstant, open: OpenPipe) {
        while !self.slot.result().abandoned {
            let left = end.saturating_duration_since(StdInstant::now());
            if left.is_zero() {
                break;
            }
            match open(name) {
                Ok(pipe) => {
                    self.result = Some(pipe.verify(owner));
                    return;
                }
                Err(e) => match os_code(&e) {
                    ERROR_PIPE_BUSY => self.slot.busy.store(true, Ordering::SeqCst),
                    ERROR_ACCESS_DENIED => {
                        let reason = UntrustedReason::AccessDenied;
                        self.result = Some(Err(ConnectError::UntrustedServer(reason)));
                        return;
                    }
                    code => {
                        self.result = Some(Err(ConnectError::Unreachable(code)));
                        return;
                    }
                },
            }
            std::thread::sleep(left.min(BUSY_RETRY));
        }
        self.result = Some(Err(late(&self.slot)));
    }
}

impl Drop for Opener {
    fn drop(&mut self) {
        let result = self.result.take().unwrap_or(Err(ConnectError::Thread(0)));
        let unused = {
            let mut shared = self.slot.result();
            if shared.abandoned {
                Some(result)
            } else {
                shared.ready = Some(result);
                None
            }
        };
        // Closed here, not on a Tokio thread.
        drop(unused);
        self.slot.waker.wake();
    }
}

/// The error when the time is up.
fn late(slot: &OpenSlot) -> ConnectError {
    if slot.busy.load(Ordering::SeqCst) {
        ConnectError::Busy
    } else {
        ConnectError::DeadlinePassed
    }
}

/// [`UnverifiedPipe::open`]. A parameter only so that tests can block it.
type OpenPipe = fn(&str) -> io::Result<UnverifiedPipe>;

/// Opens the pipe and checks its owner before any byte can be sent. If every instance is busy,
/// it tries again until `end`.
///
/// **It really ends at `end`.** Opening a pipe and reading its owner can't be cancelled, so they
/// run on a thread of their own, with a limit for each [`Lane`]. A thread that is stuck
/// doesn't hold up the runtime, not even when the runtime shuts down. (Tokio's own blocking
/// threads would.) If it finishes too late, it closes the pipe. Nothing has been written then.
pub(super) async fn connect(
    target: &AdminTarget,
    lane: Lane,
    end: Instant,
) -> Result<Conn, ConnectError> {
    let (name, user) = (&target.name, &target.user);
    let pipe = connect_to(name, user, lane.limit(), end, UnverifiedPipe::open).await?;
    Ok(FramedIo::new(pipe).boxed())
}

async fn connect_to(
    name: &str,
    owner: &Sid,
    limit: &'static OpenLimit,
    end: Instant,
    open: OpenPipe,
) -> Result<NamedPipeClient, ConnectError> {
    if Instant::now() >= end {
        return Err(ConnectError::DeadlinePassed);
    }
    let permit = limit.permit().ok_or(ConnectError::TooManyAttempts)?;
    let slot = Arc::<OpenSlot>::default();
    let opener = Opener {
        slot: slot.clone(),
        result: None,
        _permit: permit,
    };
    let opening = Opening(slot.clone());
    let (name, owner) = (name.to_owned(), owner.clone());
    std::thread::Builder::new()
        .name("agettalk-admin-open".to_owned())
        .spawn(move || opener.run(&name, &owner, end.into_std(), open))
        .map_err(|e| ConnectError::Thread(os_code(&e)))?;
    let pipe = timeout_at(end, opening).await.map_err(|_| late(&slot))??;
    // `timeout_at` polls first, so this can be too late.
    if Instant::now() >= end {
        return Err(ConnectError::DeadlinePassed);
    }
    pipe.into_stream()
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;
