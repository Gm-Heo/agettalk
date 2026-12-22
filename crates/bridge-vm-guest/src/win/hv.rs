//! The Hyper-V socket server: listens on [`SERVICE_ID`] for any partition (VM id wildcard; the
//! host's helper connects) and hands out connections whose reads and writes wait with `select`
//! until their deadline. Never connects anywhere itself. The sockets are not inheritable, so no
//! started program holds the listening address.
#![allow(unsafe_code)]

use std::io::{self, Read, Write};
use std::sync::Once;
use std::time::{Duration, Instant};

use bridge_vm::guest_proto::SERVICE_ID;
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
use windows::Win32::Networking::WinSock::{
    AF_HYPERV, FD_SET, FIONBIO, SD_SEND, SEND_RECV_FLAGS, SOCK_STREAM, SOCKADDR, SOCKET,
    SOCKET_ERROR, TIMEVAL, WSADATA, WSAEADDRINUSE, WSAEWOULDBLOCK, WSAGetLastError, WSAStartup,
    accept, bind, closesocket, ioctlsocket, listen, recv, select, send, shutdown, socket,
};
use windows::core::GUID;

use crate::serve::{Conn, IO_WAIT, Listener};

/// `HV_PROTOCOL_RAW` (hvsocket.h).
const HV_PROTOCOL_RAW: i32 = 1;

/// `SOCKADDR_HV` (hvsocket.h).
#[repr(C)]
struct SockaddrHv {
    family: u16,
    reserved: u16,
    vm_id: GUID,
    service_id: GUID,
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` → GUID.
pub fn guid(s: &str) -> Option<GUID> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok().map(GUID::from_u128)
}

fn last_error() -> io::Error {
    // SAFETY: no preconditions.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
}

fn startup() {
    static START: Once = Once::new();
    START.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` is writable. Never cleaned up (sockets are used for the whole life).
        unsafe { WSAStartup(0x0202, &mut data) };
    });
}

fn no_inherit(s: SOCKET) {
    // SAFETY: an open socket is a kernel handle.
    let _ = unsafe {
        SetHandleInformation(
            HANDLE(s.0 as *mut _),
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAGS(0),
        )
    };
}

fn close(s: SOCKET) {
    // SAFETY: a socket from `socket()`/`accept()`, closed once by its owner.
    unsafe { closesocket(s) };
}

/// Waits until `s` is writable (`write`) or readable, or has an error, until `deadline`.
fn wait(s: SOCKET, write: bool, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut set = FD_SET {
            fd_count: 1,
            fd_array: [SOCKET::default(); 64],
        };
        set.fd_array[0] = s;
        let mut except = set;
        let tv = TIMEVAL {
            tv_sec: i32::try_from(left.as_secs()).unwrap_or(i32::MAX),
            tv_usec: i32::try_from(left.subsec_micros()).unwrap_or(0),
        };
        let (r, w) = if write {
            (None, Some(&raw mut set))
        } else {
            (Some(&raw mut set), None)
        };
        // SAFETY: the sets and the time value are valid for the call; `nfds` is ignored.
        let n = unsafe { select(0, r, w, Some(&raw mut except), Some(&raw const tv)) };
        if n == SOCKET_ERROR {
            return Err(last_error());
        }
        if n > 0 {
            return Ok(());
        }
    }
}

/// The listening socket.
pub struct HvListener {
    s: SOCKET,
}

impl Drop for HvListener {
    fn drop(&mut self) {
        close(self.s);
    }
}

impl HvListener {
    /// Listens on [`SERVICE_ID`]; while the address is in use (an earlier instance still
    /// ending), tries again for up to `wait_in_use`.
    pub fn bind(wait_in_use: Duration) -> io::Result<Self> {
        let service = guid(SERVICE_ID).ok_or(io::ErrorKind::InvalidInput)?;
        startup();
        let until = Instant::now() + wait_in_use;
        loop {
            // SAFETY: plain arguments.
            let s = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) }
                .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
            no_inherit(s);
            let listener = HvListener { s };
            let addr = SockaddrHv {
                family: AF_HYPERV,
                reserved: 0,
                // HV_GUID_WILDCARD: connections from any partition.
                vm_id: GUID::zeroed(),
                service_id: service,
            };
            let len = i32::try_from(std::mem::size_of::<SockaddrHv>()).unwrap_or(0);
            // SAFETY: `addr` is a valid SOCKADDR_HV of `len` bytes for the call.
            let rc = unsafe { bind(s, (&raw const addr).cast::<SOCKADDR>(), len) };
            if rc == SOCKET_ERROR {
                // SAFETY: no preconditions.
                let code = unsafe { WSAGetLastError() };
                let err = last_error();
                drop(listener);
                if code == WSAEADDRINUSE && Instant::now() < until {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                return Err(err);
            }
            // SAFETY: a bound socket.
            if unsafe { listen(s, 4) } == SOCKET_ERROR {
                return Err(last_error());
            }
            return Ok(listener);
        }
    }
}

struct HvConn {
    s: SOCKET,
    deadline: Instant,
}

impl Drop for HvConn {
    fn drop(&mut self) {
        // SAFETY: an open socket; the answer is flushed before the close.
        unsafe { shutdown(self.s, SD_SEND) };
        close(self.s);
    }
}

fn would_block() -> bool {
    // SAFETY: no preconditions.
    let e = unsafe { WSAGetLastError() };
    e == WSAEWOULDBLOCK
}

impl Read for HvConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize);
        loop {
            wait(self.s, false, self.deadline)?;
            // SAFETY: `buf` is writable for `len` bytes.
            let n = unsafe { recv(self.s, &mut buf[..len], SEND_RECV_FLAGS(0)) };
            if n >= 0 {
                return Ok(usize::try_from(n).unwrap_or(0));
            }
            if !would_block() {
                return Err(last_error());
            }
        }
    }
}

impl Write for HvConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize);
        loop {
            wait(self.s, true, self.deadline)?;
            // SAFETY: `buf` is readable for `len` bytes.
            let n = unsafe { send(self.s, &buf[..len], SEND_RECV_FLAGS(0)) };
            if n >= 0 {
                return Ok(usize::try_from(n).unwrap_or(0));
            }
            if !would_block() {
                return Err(last_error());
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Conn for HvConn {
    fn set_deadline(&mut self, at: Instant) {
        self.deadline = at;
    }
}

impl Listener for HvListener {
    fn accept(&mut self) -> io::Result<Box<dyn Conn>> {
        // SAFETY: a listening socket; the peer address is not needed.
        let c = unsafe { accept(self.s, None, None) }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
        no_inherit(c);
        let conn = HvConn {
            s: c,
            deadline: Instant::now() + IO_WAIT,
        };
        let mut on = 1u32;
        // SAFETY: an open socket; `on` is writable.
        if unsafe { ioctlsocket(c, FIONBIO, &mut on) } == SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(Box::new(conn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_id_parses_in_text_order() {
        assert_eq!(
            guid(SERVICE_ID).map(|g| g.to_u128()),
            Some(0x985905f5_bae7_4995_aa87_2a7c3f45ca9c)
        );
        assert!(guid("985905f5bae74995aa872a7c3f45ca9c").is_none());
        assert_eq!(std::mem::size_of::<SockaddrHv>(), 36);
    }
}
