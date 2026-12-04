//! Fault injection for tests (feature `test-hooks`, never in a release build): make a directory
//! flush ([`crate::Dir::sync`]) fail, which no real file system does on demand. Per thread, so
//! tests that run at the same time do not see each other's faults.

use std::cell::Cell;
use std::io;

thread_local! {
    /// How many flushes on this thread still succeed before the next one fails, if one is to fail.
    static SYNC_FAILS_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Let the next `skip` directory flushes on this thread succeed, and make the one after them fail
/// with `EIO`, once.
pub fn fail_sync_after(skip: u32) {
    SYNC_FAILS_AFTER.with(|c| c.set(Some(skip)));
}

/// Forget a fault that has not happened yet. Returns whether one was still waiting.
pub fn clear() -> bool {
    SYNC_FAILS_AFTER.with(|c| c.take().is_some())
}

/// Called by every directory flush, first.
pub(crate) fn sync_fault() -> io::Result<()> {
    SYNC_FAILS_AFTER.with(|c| match c.get() {
        Some(0) => {
            c.set(None);
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
        Some(n) => {
            c.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    })
}

/// Make everything this process creates without an explicit mode private (`umask 077`), once.
/// Tests then plant and copy files the way the Windows tests do, where new entries inherit the
/// private ACL of the test folder; the store would refuse anything with the usual 0644.
#[allow(unsafe_code)]
pub fn private_umask() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    // SAFETY: `umask` only sets the process's file mode creation mask.
    ONCE.call_once(|| unsafe {
        libc::umask(0o077);
    });
}
