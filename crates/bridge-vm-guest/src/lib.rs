//! The guest program of the agent desktop VM (`docs/design/agent-desktop-vm.md` §7, slice S2).
//!
//! It runs in the auto-signed-in guest session (a logon task with the highest run level, made by
//! the install slice), listens on a Hyper-V socket for [`bridge_vm::guest_proto::SERVICE_ID`]
//! (any partition: VM id wildcard) and answers one [`GuestRequest`] per connection, one
//! connection at a time. It **never initiates anything** towards the host: it only listens.
//! The VM is the sandbox: there are no path rules inside it.
//!
//! - [`serve`]: the transport trait, framing and the accept loop (tested over memory).
//! - [`dispatch`]: request → answer, with the platform behind [`sys::System`] and the UI
//!   Automation operations behind [`ui::Automation`] ([`ui::Live`]: `win::toplevel`, `win::uia`).
//! - [`exec`]: `exec.*` jobs (Job Objects, 1 MiB output ring each, UTF-8 or OEM decoding).
//! - [`fsops`]: `fs.*`, `xfer.*`; [`stage`]: `stage.*` (self-update).
//! - [`cred`]: `cred.fill`'s checks (the PC's saved login, typed by `win::uia` right after them).
//! - [`win`]: the Windows parts (Hyper-V socket, `SendInput`, processes, restart).
//!
//! [`GuestRequest`]: bridge_vm::guest_proto::GuestRequest
#![cfg(windows)]

pub mod cred;
pub mod dispatch;
pub mod exec;
pub mod fsops;
pub mod serve;
pub mod stage;
pub mod sys;
pub mod ui;
pub mod win;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::time::Duration;

pub use bridge_vm::guest_proto::TASK_NAME;

/// How long a normal start waits for the socket's address (an earlier instance may still be
/// ending after a self-update).
const BIND_WAIT: Duration = Duration::from_secs(60);
/// How long the restarter (after a self-update) tries to serve itself if the task did not start.
const RESTARTER_BIND_WAIT: Duration = Duration::from_secs(10);

/// How long the program waits for the restarter it started to report it is running.
const RESTARTER_READY_WAIT: Duration = Duration::from_secs(20);

/// The program's entry. Arguments: none, `--restart-after <pid>` (the restarter a self-update
/// starts) or `--keep-signed-in <account>` (one run of the SYSTEM task, [`win::signin`]).
/// Returns the exit code.
pub fn run(args: &[OsString]) -> i32 {
    if let [flag, account] = args
        && flag == "--keep-signed-in"
    {
        return match account.to_str() {
            Some(a) if bridge_vm::check::account(a).is_ok() => win::signin::keep(a),
            _ => 2,
        };
    }
    let restart_after = match args {
        [] => None,
        [flag, pid] if flag == "--restart-after" => match pid.to_str().map(str::parse::<u32>) {
            Some(Ok(pid)) => Some(pid),
            _ => return 2,
        },
        _ => return 2,
    };
    let Ok(exe) = std::env::current_exe() else {
        return 3;
    };
    win::init_com();
    let bind_wait = match restart_after {
        Some(pid) => {
            // The previous version waits for this before it ends (else it goes back to itself).
            win::restart::signal_ready();
            win::restart::wait_for_exit(pid, Duration::from_secs(60));
            // If the task starts, its instance is given a head start to take the socket, and
            // this one gives up after `RESTARTER_BIND_WAIT`; if it does not (no task, or a task
            // that ignores a new run), this one serves.
            if win::restart::run_task(TASK_NAME) {
                std::thread::sleep(Duration::from_secs(5));
            }
            RESTARTER_BIND_WAIT
        }
        None => BIND_WAIT,
    };
    let mut listener = match win::hv::HvListener::bind(bind_wait) {
        Ok(l) => l,
        Err(_) => return 4,
    };
    // Only once this version serves: the previous one is no longer needed to go back to.
    stage::Stage::for_exe(&exe).remove_old();
    let mut guest = dispatch::Guest::new(
        Box::new(win::WinSystem),
        Box::new(ui::Live::new()),
        stage::Stage::for_exe(&exe),
    );
    loop {
        match serve::serve(&mut listener, &mut guest) {
            dispatch::Then::Restart => {
                // The new exe is in place: start it as the restarter and end once it reports it
                // is running (our jobs end with us). If it cannot be started, or ends or hangs
                // before that, put this version back and keep serving.
                if win::restart::spawn_restarter(&exe, RESTARTER_READY_WAIT).is_ok() {
                    drop(guest);
                    drop(listener);
                    return 0;
                }
                let _ = guest.restart_failed();
            }
        }
    }
}
