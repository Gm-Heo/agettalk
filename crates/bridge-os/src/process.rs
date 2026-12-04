//! Leaving the process (design W17).

/// End the process now with `code`, through `_exit`: no `atexit` handlers, no destructors of
/// statics, no stdio flush. `std::process::exit` would run SQLCipher's `atexit` handlers while
/// other threads may still use the database (bridge-daemon `exit.rs`). Flush anything that must
/// be written (logs, stdout) before calling this.
#[allow(unsafe_code)]
pub fn exit_now(code: i32) -> ! {
    // SAFETY: `_exit` only ends the process; it has no preconditions.
    unsafe { libc::_exit(code) }
}
