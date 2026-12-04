//! Addresses of this machine's network interfaces (design W20).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::sys::check;

/// IPv4 and IPv6 addresses of interfaces that are up and running (`IFF_UP` and `IFF_RUNNING`, like
/// the operational status "up" that the Windows list uses) and not loopback
/// (`IFF_LOOPBACK`), from `getifaddrs`, in the order the OS lists them, possibly with duplicates.
/// The caller filters further (bridge-daemon `netpolicy::is_lan_bindable`). Binds nothing.
#[allow(unsafe_code)]
pub fn up_addresses() -> io::Result<Vec<IpAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a writable pointer; on success it receives a list we free below.
    check(unsafe { libc::getifaddrs(&mut head) })?;
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: the list came from a successful `getifaddrs` and is freed only here.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let list = List(head);
    let wanted = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_uint;
    let loopback = libc::IFF_LOOPBACK as libc::c_uint;
    let mut out = Vec::new();
    let mut cur = list.0.cast_const();
    // SAFETY: every `ifa_next` is null or points to the next node of the same list, which is
    // alive until `list` is dropped.
    while let Some(ifa) = unsafe { cur.as_ref() } {
        if ifa.ifa_flags & wanted == wanted && ifa.ifa_flags & loopback == 0 {
            // SAFETY: `ifa_addr` is null or points to a socket address of the family it names,
            // inside the same list.
            if let Some(ip) = unsafe { sockaddr_ip(ifa.ifa_addr) } {
                out.push(ip);
            }
        }
        cur = ifa.ifa_next.cast_const();
    }
    Ok(out)
}

/// SAFETY: `sa` must be null or point to a socket address whose `sa_family` tells its real type
/// (`sockaddr_in` for `AF_INET`, `sockaddr_in6` for `AF_INET6`), readable for that size.
#[allow(unsafe_code)]
unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: see the function's contract.
    let family = libc::c_int::from(unsafe { sa.as_ref()? }.sa_family);
    if family == libc::AF_INET {
        // SAFETY: the OS wrote a `sockaddr_in` for AF_INET.
        let v4 = unsafe { sa.cast::<libc::sockaddr_in>().read_unaligned() };
        // `s_addr` is in network byte order: its bytes in memory are the address bytes.
        return Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes())));
    }
    if family == libc::AF_INET6 {
        // SAFETY: the OS wrote a `sockaddr_in6` for AF_INET6.
        let v6 = unsafe { sa.cast::<libc::sockaddr_in6>().read_unaligned() };
        return Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)));
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn lists_no_loopback() {
        let all = super::up_addresses().unwrap();
        assert!(all.iter().all(|ip| !ip.is_loopback()), "{all:?}");
        eprintln!("up, non-loopback addresses: {all:?}");
    }
}
