//! Best-effort memory locking of short-lived secret buffers (gap L6).
//!
//! A `secret.submit` value (SSH password or key passphrase, DB password, OTP answer) lives in
//! one heap buffer from the moment it is decoded until the adapter wipes it. [`PageLock`] asks
//! the OS to keep the pages of that buffer in RAM (Windows `VirtualLock`, Linux and macOS
//! `mlock`) so they are not written to the page file or swap while the secret is there. It is
//! released when the [`crate::wire::SecretSubmit`] that owns it is dropped.
//!
//! **Best effort, never a reason to refuse:** the OS may refuse (Windows working-set quota,
//! `RLIMIT_MEMLOCK` on Linux), and then the secret is still used and wiped as before. Limits:
//! - Locking works on whole pages. Two secrets on one page share the lock: the first unlock
//!   unlocks the page for both (it is not counted). The other secret is then swappable for the
//!   rest of its (short) life.
//! - The adapters may move the value into another buffer (`std::mem::take`): the heap buffer
//!   itself does not move, so it stays locked; any **copy** a driver makes is not locked.
//! - Hibernation writes all of RAM to disk, locked pages included. Crash dumps are handled
//!   separately (`bridge-daemon` `rooms::harden`).
//! - A decrypted SSH key is inside `ssh-key`/russh allocations that this crate never sees.

#![allow(unsafe_code)]

/// The pages of one buffer, locked in RAM until drop (see the module docs).
pub struct PageLock {
    addr: usize,
    len: usize,
    locked: bool,
}

impl std::fmt::Debug for PageLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageLock")
            .field("locked", &self.locked)
            .finish_non_exhaustive()
    }
}

impl PageLock {
    /// Lock the whole capacity of `s` (its heap buffer). An empty buffer locks nothing.
    pub fn of_string(s: &String) -> Self {
        Self::lock(s.as_ptr() as usize, s.capacity())
    }

    fn lock(addr: usize, len: usize) -> Self {
        let locked = len > 0 && sys::lock(addr, len);
        Self { addr, len, locked }
    }

    /// Whether the OS accepted the lock.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for PageLock {
    fn drop(&mut self) {
        if self.locked {
            sys::unlock(self.addr, self.len);
        }
    }
}

#[cfg(windows)]
mod sys {
    use core::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualLock(address: *const c_void, size: usize) -> i32;
        fn VirtualUnlock(address: *const c_void, size: usize) -> i32;
    }

    pub(super) fn lock(addr: usize, len: usize) -> bool {
        // SAFETY: the range is a live heap buffer of the caller (its capacity); VirtualLock only
        // changes the residency of the pages that contain it and reads nothing.
        unsafe { VirtualLock(addr as *const c_void, len) != 0 }
    }

    pub(super) fn unlock(addr: usize, len: usize) {
        // SAFETY: as for `lock`. The buffer may already be freed (the pages stay mapped in the
        // heap); unlocking a range that is not locked only fails, which is ignored.
        unsafe {
            VirtualUnlock(addr as *const c_void, len);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod sys {
    use core::ffi::{c_int, c_void};

    unsafe extern "C" {
        fn mlock(addr: *const c_void, len: usize) -> c_int;
        fn munlock(addr: *const c_void, len: usize) -> c_int;
    }

    pub(super) fn lock(addr: usize, len: usize) -> bool {
        // SAFETY: the range is a live heap buffer of the caller; mlock rounds it to pages and
        // only changes their residency.
        unsafe { mlock(addr as *const c_void, len) == 0 }
    }

    pub(super) fn unlock(addr: usize, len: usize) {
        // SAFETY: as for `lock`; a failure (range no longer mapped) is ignored.
        unsafe {
            munlock(addr as *const c_void, len);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod sys {
    pub(super) fn lock(_: usize, _: usize) -> bool {
        false
    }
    pub(super) fn unlock(_: usize, _: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small buffer is locked (the default working set and `RLIMIT_MEMLOCK` allow a page),
    /// and dropping the guard unlocks it; an empty one locks nothing.
    #[test]
    fn small_buffers_lock_and_unlock() {
        let s = String::with_capacity(1024);
        let lock = PageLock::of_string(&s);
        assert!(lock.is_locked(), "a 1 KiB buffer should be lockable");
        drop(lock);
        assert!(!PageLock::of_string(&String::new()).is_locked());
        assert!(format!("{:?}", PageLock::of_string(&s)).contains("locked"));
    }
}
