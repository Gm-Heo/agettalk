//! Leaving the process (design W17), and keeping its memory out of core dumps.

use std::io;

use crate::sys::check;

/// End the process now with `code`, through `_exit`: no `atexit` handlers, no destructors of
/// statics, no stdio flush. `std::process::exit` would run SQLCipher's `atexit` handlers while
/// other threads may still use the database (bridge-daemon `exit.rs`). Flush anything that must
/// be written (logs, stdout) before calling this.
#[allow(unsafe_code)]
pub fn exit_now(code: i32) -> ! {
    // SAFETY: `_exit` only ends the process; it has no preconditions.
    unsafe { libc::_exit(code) }
}

/// Before a passphrase or a key is in memory (S7 review hardening): no core file of this process,
/// and on Linux no access to its memory by other processes of the same account.
///
/// - The soft `RLIMIT_CORE` becomes 0, so a crash writes no core file to disk. The hard limit is
///   left as it is: child processes (room shells) inherit 0 but may raise it for themselves.
/// - Linux: `PR_SET_DUMPABLE` 0. Other processes of this account can then no longer attach a
///   debugger (`ptrace`) or read `/proc/<pid>/mem`, and `/proc/<pid>/` belongs to root. A child
///   becomes dumpable again at `exec`.
///
/// **Not covered:** root; a core handler that is a pipe (`kernel.core_pattern = |...`, such as
/// systemd-coredump or apport) may still be given the memory of a non-dumpable process when
/// `fs.suid_dumpable` is 2 (it then decides what to keep; systemd-coredump honours the limit of
/// 0). Swap is not covered either.
#[allow(unsafe_code)]
pub fn keep_out_of_core_dumps() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit`.
    check(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) })?;
    limit.rlim_cur = 0;
    // SAFETY: `limit` is a valid `rlimit` whose soft limit is not above its hard limit.
    check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) })?;
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_DUMPABLE` takes a plain integer; the other arguments are unused.
        check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) })?;
    }
    Ok(())
}

/// Whether [`keep_out_of_core_dumps`] is in effect: the soft core limit is 0 and (Linux) the
/// process is not dumpable. For tests and for a check before a secret is read.
#[allow(unsafe_code)]
pub fn kept_out_of_core_dumps() -> io::Result<bool> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `rlimit`.
    check(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) })?;
    #[cfg(target_os = "linux")]
    // SAFETY: `PR_GET_DUMPABLE` takes no further arguments and returns 0, 1 or 2.
    let dumpable = check(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) })? != 0;
    #[cfg(not(target_os = "linux"))]
    let dumpable = false;
    Ok(limit.rlim_cur == 0 && !dumpable)
}
