//! Linux: `PR_SET_PDEATHSIG`, so a child is killed when the Bridge thread that started it ends
//! (docs/design/agent-browser.md "Process lifetime"). macOS has no equivalent; there the browser
//! ends when its debugging pipe closes, which happens when the Bridge exits.
//!
//! [`kill_on_parent_death`] is meant for `std::os::unix::process::CommandExt::pre_exec`: it only
//! makes async-signal-safe system calls and allocates nothing.
//!
//! Note: the signal follows the death of the **thread** that forked, not the process. The
//! launcher must spawn from a thread that lives as long as the Bridge (or accept that the child
//! dies earlier, which fails closed).

use std::io;

/// In the child, between `fork` and `exec`: ask for `SIGKILL` when the parent dies, then check
/// that the parent is still `expected_parent` (it may have died before the call, in which case
/// the child was re-parented and the signal will never come). Returns an error then, which makes
/// the spawn fail.
#[allow(unsafe_code)]
pub fn kill_on_parent_death(expected_parent: libc::pid_t) -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` takes plain integers and is async-signal-safe.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getppid` has no arguments and cannot fail.
    if unsafe { libc::getppid() } != expected_parent {
        return Err(io::Error::other("parent ended before the child started"));
    }
    Ok(())
}
