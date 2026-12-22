//! The helper's Hyper-V socket (AF_HYPERV) to the guest program of its own VM
//! ([`crate::guest_relay`]), and the host registration of the guest program's service id.
//!
//! The socket is non-blocking; every connect, read and write waits with `select` until its
//! deadline, so a guest that does not answer never holds the helper's thread.
#![allow(unsafe_code)]

use std::io::{self, Read, Write};
use std::sync::Once;
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinSock::{
    AF_HYPERV, FD_SET, FIONBIO, INVALID_SOCKET, SO_ERROR, SOCK_STREAM, SOCKADDR, SOCKET,
    SOCKET_ERROR, SOL_SOCKET, TIMEVAL, WSADATA, WSAEWOULDBLOCK, WSAGetLastError, WSAStartup,
    closesocket, connect, getsockopt, ioctlsocket, recv, select, send, socket,
};
use windows_sys::core::GUID;

use crate::guest_proto::SERVICE_ID;
use crate::guest_relay::{GuestConnector, GuestStream};
use crate::win;

/// `HV_PROTOCOL_RAW` (hvsocket.h).
const HV_PROTOCOL_RAW: i32 = 1;

/// Where Hyper-V socket services are registered on the host (one key per service id).
pub const SERVICES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices";

/// `SOCKADDR_HV` (hvsocket.h).
#[repr(C)]
struct SockaddrHv {
    family: u16,
    reserved: u16,
    vm_id: GUID,
    service_id: GUID,
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` → GUID.
fn guid(s: &str) -> Option<GUID> {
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
    // SAFETY: no preconditions; reads this thread's last Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn startup() {
    static START: Once = Once::new();
    START.call_once(|| {
        // SAFETY: plain C struct of integers and arrays; all zeros is valid. Never cleaned up
        // (the helper uses sockets for its whole life).
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: `data` is writable.
        unsafe { WSAStartup(0x0202, &mut data) };
    });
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
            fd_array: [0; 64],
        };
        set.fd_array[0] = s;
        let mut except = set;
        let tv = TIMEVAL {
            tv_sec: i32::try_from(left.as_secs()).unwrap_or(i32::MAX),
            tv_usec: i32::try_from(left.subsec_micros()).unwrap_or(0),
        };
        let (r, w) = if write {
            (std::ptr::null_mut(), &raw mut set)
        } else {
            (&raw mut set, std::ptr::null_mut())
        };
        // SAFETY: the sets and the time value are valid for the call; `nfds` is ignored.
        let n = unsafe { select(0, r, w, &mut except, &tv) };
        if n == SOCKET_ERROR {
            return Err(last_error());
        }
        if n > 0 {
            return Ok(());
        }
    }
}

struct HvStream {
    s: SOCKET,
    deadline: Instant,
}

impl Drop for HvStream {
    fn drop(&mut self) {
        // SAFETY: a socket from `socket()`, closed once.
        unsafe { closesocket(self.s) };
    }
}

impl Read for HvStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        loop {
            wait(self.s, false, self.deadline)?;
            // SAFETY: `buf` is writable for `len` bytes.
            let n = unsafe { recv(self.s, buf.as_mut_ptr(), len, 0) };
            if n >= 0 {
                return Ok(usize::try_from(n).unwrap_or(0));
            }
            // SAFETY: as in `last_error`.
            if unsafe { WSAGetLastError() } != WSAEWOULDBLOCK {
                return Err(last_error());
            }
        }
    }
}

impl Write for HvStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        loop {
            wait(self.s, true, self.deadline)?;
            // SAFETY: `buf` is readable for `len` bytes.
            let n = unsafe { send(self.s, buf.as_ptr(), len, 0) };
            if n >= 0 {
                return Ok(usize::try_from(n).unwrap_or(0));
            }
            // SAFETY: as in `last_error`.
            if unsafe { WSAGetLastError() } != WSAEWOULDBLOCK {
                return Err(last_error());
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl GuestStream for HvStream {
    fn set_deadline(&mut self, at: Instant) {
        self.deadline = at;
    }
}

/// Connects to [`SERVICE_ID`] in a VM over AF_HYPERV (needs Hyper-V rights: the SYSTEM helper).
pub struct HvSocket;

impl GuestConnector for HvSocket {
    fn connect(&self, vm_id: &str, wait_for: Duration) -> io::Result<Box<dyn GuestStream>> {
        let (Some(vm), Some(service)) = (guid(vm_id), guid(SERVICE_ID)) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        startup();
        // SAFETY: plain arguments.
        let s = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
        if s == INVALID_SOCKET {
            return Err(last_error());
        }
        let stream = HvStream {
            s,
            deadline: Instant::now() + wait_for,
        };
        let mut on = 1u32;
        // SAFETY: `s` is open; `on` is writable.
        if unsafe { ioctlsocket(s, FIONBIO, &mut on) } == SOCKET_ERROR {
            return Err(last_error());
        }
        let addr = SockaddrHv {
            family: AF_HYPERV,
            reserved: 0,
            vm_id: vm,
            service_id: service,
        };
        let addr_len = i32::try_from(std::mem::size_of::<SockaddrHv>()).unwrap_or(0);
        // SAFETY: `addr` is a valid SOCKADDR_HV of `addr_len` bytes for the call.
        let rc = unsafe { connect(s, (&raw const addr).cast::<SOCKADDR>(), addr_len) };
        if rc == SOCKET_ERROR {
            // SAFETY: as in `last_error`.
            if unsafe { WSAGetLastError() } != WSAEWOULDBLOCK {
                return Err(last_error());
            }
            wait(s, true, stream.deadline)?;
        }
        let mut err = 0i32;
        let mut len = i32::try_from(std::mem::size_of::<i32>()).unwrap_or(4);
        // SAFETY: `err` is writable for `len` bytes.
        let rc = unsafe {
            getsockopt(
                s,
                SOL_SOCKET,
                SO_ERROR,
                (&raw mut err).cast::<u8>(),
                &mut len,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(last_error());
        }
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
        Ok(Box::new(stream))
    }
}

/// Registers [`SERVICE_ID`] on the host (`ElementName` under [`SERVICES_KEY`]), as Hyper-V
/// sockets require. Done by the helper (SYSTEM) at every start; removed by the elevated removal.
pub fn register_service() -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };
    let key = win::wide(format!(r"{SERVICES_KEY}\{SERVICE_ID}").as_ref());
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: `key` is NUL-terminated; `h` is writable; no class, default security.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut h,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("guest service key ({rc})"));
    }
    let name = win::wide("ElementName".as_ref());
    let value = win::wide("agettalk guest program".as_ref());
    let bytes = u32::try_from(value.len() * 2).unwrap_or(0);
    // SAFETY: `h` is open with KEY_SET_VALUE; `value` holds `bytes` bytes (NUL included).
    let rc = unsafe {
        RegSetValueExW(
            h,
            name.as_ptr(),
            0,
            REG_SZ,
            value.as_ptr().cast::<u8>(),
            bytes,
        )
    };
    // SAFETY: `h` was opened above, closed once.
    unsafe { RegCloseKey(h) };
    if rc != 0 {
        return Err(format!("guest service name ({rc})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_parse_in_their_text_order() {
        let g = guid("985905f5-bae7-4995-aa87-2a7c3f45ca9c").unwrap();
        assert_eq!(g.data1, 0x9859_05f5);
        assert_eq!(g.data2, 0xbae7);
        assert_eq!(g.data3, 0x4995);
        assert_eq!(g.data4, [0xaa, 0x87, 0x2a, 0x7c, 0x3f, 0x45, 0xca, 0x9c]);
        assert!(guid(SERVICE_ID).is_some());
        for bad in [
            "",
            "985905f5bae74995aa872a7c3f45ca9c",
            "985905f5-bae7-4995-aa87-2a7c3f45ca9",
            "985905f5-bae7-4995-aa87-2a7c3f45ca9g",
            "+85905f5-bae7-4995-aa87-2a7c3f45ca9c",
        ] {
            assert!(guid(bad).is_none(), "{bad}");
        }
        assert_eq!(std::mem::size_of::<SockaddrHv>(), 36);
    }

    /// A VM id that no VM has: the connection fails (or, without Hyper-V rights, is refused) at
    /// once or within the wait, never later.
    #[test]
    fn connecting_to_no_vm_fails_within_the_wait() {
        let t = Instant::now();
        let r = HvSocket.connect(
            "00000000-0000-0000-0000-000000000001",
            Duration::from_millis(500),
        );
        assert!(r.is_err());
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }
}
