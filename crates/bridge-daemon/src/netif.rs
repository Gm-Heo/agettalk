//! The PC's own addresses that same-network access may use: unicast addresses of network
//! adapters that are up, kept only if [`crate::netpolicy::is_lan_bindable`] accepts them. Read
//! anew whenever asked (the start, the settings screen), so a DHCP change is noticed then.
//! Never binds or sends anything.

use std::net::IpAddr;

/// Sorted, without duplicates. Empty if they can't be read (that only means "nothing to offer":
/// the start then stays on loopback).
pub fn lan_addresses() -> Vec<IpAddr> {
    let mut all: Vec<IpAddr> = os::unicast_addresses()
        .into_iter()
        .filter(|ip| crate::netpolicy::is_lan_bindable(*ip))
        .collect();
    all.sort();
    all.dedup();
    all
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod os {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    /// Tries a few times: the list can grow between the size query and the read.
    pub(super) fn unicast_addresses() -> Vec<IpAddr> {
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            // u64 elements: the buffer must be aligned for the structures written into it.
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let mut len = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
            // SAFETY: `head` points to `len` writable bytes, aligned for the structure, which
            // live until the end of this iteration; the other pointers are null or locals.
            let rc = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    head,
                    &mut len,
                )
            };
            if rc == ERROR_BUFFER_OVERFLOW {
                size = len.max(size.saturating_mul(2));
                continue;
            }
            if rc != NO_ERROR {
                return Vec::new();
            }
            let mut out = Vec::new();
            let mut adapter = head.cast_const();
            // SAFETY: on success the buffer holds a list that the OS built in it; every pointer
            // in it is null or points into the same buffer, which is still alive.
            unsafe {
                while let Some(a) = adapter.as_ref() {
                    if a.OperStatus == IfOperStatusUp && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                        let mut u = a.FirstUnicastAddress.cast_const();
                        while let Some(addr) = u.as_ref() {
                            if let Some(ip) = sockaddr_ip(&addr.Address) {
                                out.push(ip);
                            }
                            u = addr.Next.cast_const();
                        }
                    }
                    adapter = a.Next.cast_const();
                }
            }
            return out;
        }
        Vec::new()
    }

    /// SAFETY: `a.lpSockaddr` must be null or point to `a.iSockaddrLength` readable bytes.
    unsafe fn sockaddr_ip(
        a: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
    ) -> Option<IpAddr> {
        let len = usize::try_from(a.iSockaddrLength).ok()?;
        let sa = a.lpSockaddr.cast_const();
        // SAFETY: see the function's contract.
        let family = unsafe { sa.as_ref()?.sa_family };
        if family == AF_INET && len >= size_of::<SOCKADDR_IN>() {
            // SAFETY: long enough, and the OS wrote a SOCKADDR_IN for AF_INET.
            let v4 = unsafe { sa.cast::<SOCKADDR_IN>().read_unaligned() };
            // SAFETY: every field of the union is a view of the same 4 bytes.
            let raw = unsafe { v4.sin_addr.S_un.S_addr };
            return Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())));
        }
        if family == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
            // SAFETY: long enough, and the OS wrote a SOCKADDR_IN6 for AF_INET6.
            let v6 = unsafe { sa.cast::<SOCKADDR_IN6>().read_unaligned() };
            // SAFETY: every field of the union is a view of the same 16 bytes.
            let bytes = unsafe { v6.sin6_addr.u.Byte };
            return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
        }
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod os {
    /// `getifaddrs`: interfaces that are up and running, not loopback (`bridge_os::netif`). An
    /// error only means "nothing to offer".
    pub(super) fn unicast_addresses() -> Vec<std::net::IpAddr> {
        bridge_os::netif::up_addresses().unwrap_or_default()
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod os {
    /// Not implemented on other platforms: nothing to offer, so the Bridge stays on loopback.
    pub(super) fn unicast_addresses() -> Vec<std::net::IpAddr> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    /// Reading the list binds nothing and never offers loopback, public or unspecified
    /// addresses, whatever the adapters of the PC that runs the test.
    #[test]
    fn only_bindable_addresses_are_offered() {
        for ip in super::lan_addresses() {
            assert!(crate::netpolicy::is_lan_bindable(ip), "{ip}");
        }
    }
}
