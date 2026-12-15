//! One process-wide lock around child process creation that makes handles inheritable
//! (docs/design/agent-browser.md "Residual risks" 4).
//!
//! The agent browser's Windows start marks its two CDP pipe ends inheritable for the duration of
//! one `CreateProcessW` call (with a handle list, so the browser gets only those two). Any other
//! `CreateProcessW` with `bInheritHandles = TRUE` and **no** handle list that runs in that window
//! would inherit them too, and could then read the CDP traffic (a typed password included) or
//! inject replies. `std::process::Command` is such a spawner on Windows.
//!
//! Rule: **every spawner in the Bridge process that inherits handles without a handle list takes
//! [`hold`] around its spawn**, and the agent browser takes it around its inheritable window.
//! portable-pty (the ConPTY start of AI and CLI rooms) passes `bInheritHandles = FALSE` and needs
//! no lock. On Unix every descriptor is close-on-exec, so the lock is only taken for symmetry.
//!
//! The guard is a plain `std` mutex: hold it only for the spawn itself, never across an `.await`.

use std::sync::{Mutex, MutexGuard, PoisonError};

static SPAWN: Mutex<()> = Mutex::new(());

/// Take the spawn lock (blocking). A poisoned lock is taken anyway: it guards no data.
pub fn hold() -> MutexGuard<'static, ()> {
    SPAWN.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_excludes_a_second_holder() {
        let g = hold();
        assert!(SPAWN.try_lock().is_err());
        drop(g);
        assert!(SPAWN.try_lock().is_ok());
    }
}
