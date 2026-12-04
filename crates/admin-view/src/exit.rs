//! Exit codes of the daemon and of `agettalk-bridge recover` (design section 3.8, RECOVERY.md).
//! The texts are in [`crate::text`].

use bridge_admin::proto::{SavingFailure, ShutdownMeaning};

/// `STATUS_STACK_BUFFER_OVERRUN`: how Windows reports an aborting panic.
pub const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;

/// Linux and macOS: a process ended by a signal is reported as `128 + signal` (the desktop's
/// launcher, like shells). `SIGABRT` (6) is how an aborting panic ends there.
#[cfg(not(windows))]
pub const SIGNAL_ABORT: u32 = 128 + 6;

/// The signal of a Unix code from [`SIGNAL_ABORT`]'s rule, if the code is one: 129 to 192.
#[cfg(not(windows))]
pub fn signal_of(code: u32) -> Option<u32> {
    (129..=192).contains(&code).then(|| code - 128)
}

/// What a daemon exit code means. Only known when the GUI started the daemon itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonExit {
    /// 0.
    Clean,
    /// 1: the daemon didn't start. Point to `recover` and to starting it in a console.
    StartRefused,
    /// 3.
    Forced,
    /// 5, also after "확인 후 종료" (abandon).
    Unsaved,
    /// 6.
    ProtectionBehind,
    /// 7. `None`: the last state didn't say which kind, so it reads as the worse one.
    SavingFailed(Option<SavingFailure>),
    /// 101 or 0xC0000409 (Linux and macOS: 101 or 134, `SIGABRT`), with the code as it came.
    Internal(u32),
    /// 4 (retired, never used by the daemon) or any other code: maybe ended from outside.
    Unknown(u32),
}

/// `code` is the process exit code as Windows reports it (`ExitStatus::code() as u32`).
/// `last` is the last [`ShutdownMeaning`] that was read before the exit, if any.
pub fn daemon_exit(code: u32, last: Option<ShutdownMeaning>) -> DaemonExit {
    match code {
        0 => DaemonExit::Clean,
        1 => DaemonExit::StartRefused,
        3 => DaemonExit::Forced,
        5 => DaemonExit::Unsaved,
        6 => DaemonExit::ProtectionBehind,
        7 => DaemonExit::SavingFailed(match last {
            Some(ShutdownMeaning::ClosedSavingFailed(kind)) => Some(kind),
            _ => None,
        }),
        101 | STATUS_STACK_BUFFER_OVERRUN => DaemonExit::Internal(code),
        #[cfg(not(windows))]
        SIGNAL_ABORT => DaemonExit::Internal(code),
        other => DaemonExit::Unknown(other),
    }
}

/// What the GUI knows about how the daemon ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKnowledge {
    /// The GUI launched it and read its code.
    Known(DaemonExit),
    /// The GUI didn't launch it: "종료 코드를 알 수 없음", with the code that the last state
    /// expected ([`ShutdownMeaning::daemon_exit_code`]), if any.
    NotLaunched { expected: Option<u8> },
}

/// Exit codes of `agettalk-bridge recover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverExit {
    /// 0.
    Forgotten,
    /// 1: couldn't decide, or the same refusal as at the start.
    Undecided,
    /// 2: not run in an interactive console.
    NotConsole,
    /// 8: the confirmation wasn't typed, or the console was closed before the answer was read.
    /// Nothing was changed.
    NotConfirmed,
    /// 9: FORGET didn't finish, or its result isn't known (including a close after the answer
    /// was read).
    ForgetUnfinished,
    /// 10.
    NothingToDo,
    /// 11: the owner must review (restore the newest copy or start over).
    OwnerReview,
    /// 101.
    Internal,
    Unknown(u32),
}

pub fn recover_exit(code: u32) -> RecoverExit {
    match code {
        0 => RecoverExit::Forgotten,
        1 => RecoverExit::Undecided,
        2 => RecoverExit::NotConsole,
        8 => RecoverExit::NotConfirmed,
        9 => RecoverExit::ForgetUnfinished,
        10 => RecoverExit::NothingToDo,
        11 => RecoverExit::OwnerReview,
        101 => RecoverExit::Internal,
        other => RecoverExit::Unknown(other),
    }
}
