//! Linux: the locked start (design unix-bridge.md 2.1, D1). Before anything is opened, the key
//! file that `init-key` made is unlocked with the owner's passphrase:
//! - **with a terminal** (stdin is one): asked there without echo, up to [`TERMINAL_TRIES`] times,
//!   with [`WRONG_DELAY`] after each wrong one;
//! - **without one** (the systemd user unit at boot): the Bridge opens only the unlock socket
//!   (`bridge_admin::unlock`) and waits, however long it takes, for `agettalk-admin unlock-keys`.
//!   One connection at a time, one attempt each; after wrong passphrases it waits longer and
//!   longer before answering ([`socket_delay`]).
//!
//! While it waits, no store, no admin channel and no network are open. Ctrl-C, SIGTERM and SIGHUP
//! end it with code 1 (`exit::FAILED`), after putting the terminal's settings back. A missing key
//! file is never made here: that is `init-key`'s job, and only for a first run.
//!
//! The passphrase is never logged or printed, and every copy of it is wiped on drop
//! (`Zeroizing`, `Passphrase`, `Secret`).

use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bridge_admin::unlock::{Accepted, Reply, RequestError, UnlockListener};
use bridge_daemon::BridgeConfig;
use bridge_daemon::config::UnlockedKey;
use bridge_storage::protect::keyfile::{KeyFile, Passphrase};
use tokio::sync::mpsc;

use crate::exit::{self, CloseEvent, FAILED};

/// Wrong passphrases on the terminal before the start gives up.
pub(crate) const TERMINAL_TRIES: u32 = 3;
/// The pause after a wrong passphrase on the terminal.
pub(crate) const WRONG_DELAY: Duration = Duration::from_secs(1);
/// The longest pause before the answer to a wrong passphrase on the socket.
pub(crate) const MAX_SOCKET_DELAY: Duration = Duration::from_secs(30);

/// Where the passphrase may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// The start: the terminal if stdin is one, else the unlock socket.
    TerminalOrSocket,
    /// `recover`, which always has a terminal.
    Terminal,
}

/// What ends a wait: the interrupts (SIGINT) and, for the start, the close events (SIGTERM,
/// SIGHUP). `recover` has no close events to read: its `CloseEnd` ends it on its own.
pub(crate) struct Waits<'a> {
    pub interrupts: &'a mut mpsc::Receiver<()>,
    pub closes: Option<&'a mut mpsc::UnboundedReceiver<CloseEvent>>,
}

impl Waits<'_> {
    /// Resolves when an interrupt or a close event arrives, with its name for the text.
    async fn ended(&mut self) -> String {
        let Waits { interrupts, closes } = self;
        let closed = async {
            match closes.as_mut() {
                Some(c) => match c.recv().await {
                    Some(event) => format!("a signal to stop ({event:?})"),
                    None => std::future::pending().await,
                },
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            Some(()) = interrupts.recv() => "an interrupt (Ctrl-C)".to_owned(),
            name = closed => name,
        }
    }
}

/// The pause before the answer to the `n`th wrong passphrase on the socket (`n` from 1): 1 s for
/// the first three, then doubling up to [`MAX_SOCKET_DELAY`].
pub(crate) fn socket_delay(n: u32) -> Duration {
    let doubled = 1u64 << n.saturating_sub(3).min(5);
    Duration::from_secs(doubled).min(MAX_SOCKET_DELAY)
}

/// Unlock the key file of this account, or say why not and return the exit code. Must be called
/// inside the runtime, after the interrupts and close events are taken over.
pub(crate) async fn unlock_key(
    cfg: &BridgeConfig,
    mut waits: Waits<'_>,
    source: Source,
) -> Result<UnlockedKey, u8> {
    let refuse = |text: String| {
        exit::say_error(format!("{text}. Nothing was opened"));
        FAILED
    };
    // The same check as the admin channel's, before anything else: never as root or setuid.
    let process = bridge_admin::process_token::check_current_process()
        .map_err(|e| refuse(format!("cannot start: {e}")))?;
    let path = bridge_daemon::config::default_key_file()
        .map_err(|e| refuse(format!("cannot find the key file: {e}")))?;
    // Checked and read now: a missing or unsafe file needs no passphrase to refuse.
    let file = KeyFile::open(&path).map_err(|e| refuse(e.to_string()))?;
    let file = Arc::new(file);
    let terminal = source == Source::Terminal || std::io::stdin().is_terminal();
    let key = if terminal {
        from_terminal(&file, &mut waits).await?
    } else {
        let Some(data_dir) = cfg.data_dir.as_deref() else {
            return Err(refuse("the data directory is not known".into()));
        };
        from_socket(&file, data_dir, &process, &mut waits).await?
    };
    exit::say("key file unlocked");
    tracing::info!("the key file was unlocked");
    Ok(key)
}

/// The end of a wait: the terminal's settings back (a prompt may be waiting on another thread),
/// and code 1.
fn ended(what: &str) -> u8 {
    bridge_os::tty::restore_now();
    exit::say_error(format!(
        "{what} while waiting for the key file's passphrase. Nothing was opened"
    ));
    FAILED
}

/// Try `pass` on another thread (the key derivation takes a while).
async fn try_passphrase(file: &Arc<KeyFile>, pass: Passphrase) -> Result<UnlockedKey, String> {
    let file = file.clone();
    let tried = tokio::task::spawn_blocking(move || file.unlock(&pass)).await;
    match tried {
        Ok(Ok(kek)) => Ok(UnlockedKey(Arc::new(kek))),
        Ok(Err(e)) if e.is_rejected() => Err(String::new()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("the passphrase could not be checked (internal error)".into()),
    }
}

async fn from_terminal(file: &Arc<KeyFile>, waits: &mut Waits<'_>) -> Result<UnlockedKey, u8> {
    exit::say(format!(
        "The Bridge's key file ({}) is locked.",
        file.path().display()
    ));
    for attempt in 1..=TERMINAL_TRIES {
        // A blocking read on a thread of its own. If the wait ends first, the thread stays in its
        // read until the process ends, which is right after.
        let ask = tokio::task::spawn_blocking(|| {
            crate::keycmd::ask_terminal("Passphrase: ", crate::keycmd::Rule::Existing)
        });
        let pass = tokio::select! {
            asked = ask => match asked {
                Ok(Ok(pass)) => pass,
                Ok(Err(e)) => {
                    exit::say_error(format!("{e}. Nothing was opened"));
                    return Err(FAILED);
                }
                Err(_) => return Err(ended("an internal error")),
            },
            what = waits.ended() => return Err(ended(&what)),
        };
        let tried = tokio::select! {
            tried = try_passphrase(file, pass) => tried,
            what = waits.ended() => return Err(ended(&what)),
        };
        match tried {
            Ok(key) => return Ok(key),
            Err(e) if e.is_empty() => {
                exit::say_error(format!("wrong passphrase ({attempt} of {TERMINAL_TRIES})"));
                tracing::warn!(
                    attempt,
                    "a wrong passphrase for the key file on the terminal"
                );
            }
            Err(e) => {
                exit::say_error(format!("{e}. Nothing was opened"));
                return Err(FAILED);
            }
        }
        tokio::select! {
            () = tokio::time::sleep(WRONG_DELAY) => {}
            what = waits.ended() => return Err(ended(&what)),
        }
    }
    exit::say_error("the passphrase was wrong too often. Nothing was opened");
    Err(FAILED)
}

async fn from_socket(
    file: &Arc<KeyFile>,
    data_dir: &Path,
    process: &bridge_admin::process_token::AllowedProcess,
    waits: &mut Waits<'_>,
) -> Result<UnlockedKey, u8> {
    let listener = UnlockListener::bind(data_dir, process).map_err(|e| {
        exit::say_error(format!("{e}. Nothing was opened"));
        FAILED
    })?;
    exit::say(format!(
        "The Bridge's key file ({}) is locked, and there is no terminal. WAITING FOR THE \
         PASSPHRASE: run 'agettalk-admin unlock-keys' as this account (over SSH, for example). \
         Nothing else is open until then.",
        file.path().display()
    ));
    tracing::info!(socket = %listener.path().display(), "waiting for the key file's passphrase");
    let mut wrong: u32 = 0;
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            what = waits.ended() => return Err(ended(&what)),
        };
        let mut conn = match accepted {
            Ok(Accepted::Client(conn)) => conn,
            Ok(Accepted::Refused(uid)) => {
                tracing::warn!(
                    ?uid,
                    "refused a client of another account on the unlock socket"
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "the unlock socket could not accept a client");
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(200)) => {}
                    what = waits.ended() => return Err(ended(&what)),
                }
                continue;
            }
        };
        let read = tokio::select! {
            r = conn.read_passphrase() => r,
            what = waits.ended() => return Err(ended(&what)),
        };
        let bytes = match read {
            Ok(bytes) => bytes,
            // Also the probe of a second Bridge that looks whether this socket is alive.
            Err(RequestError::Closed) => {
                tracing::debug!("an unlock client closed before its request was complete");
                continue;
            }
            Err(RequestError::TimedOut) => {
                tracing::info!("an unlock client sent no complete request in time");
                continue;
            }
            Err(RequestError::Malformed) => {
                tracing::warn!("a malformed request on the unlock socket");
                conn.reply(Reply::BadRequest).await;
                continue;
            }
        };
        let Ok(pass) = Passphrase::existing(&bytes) else {
            conn.reply(Reply::BadRequest).await;
            continue;
        };
        drop(bytes);
        let tried = tokio::select! {
            tried = try_passphrase(file, pass) => tried,
            what = waits.ended() => return Err(ended(&what)),
        };
        match tried {
            Ok(key) => {
                conn.reply(Reply::Unlocked).await;
                // Removes the socket.
                drop(listener);
                return Ok(key);
            }
            Err(e) if e.is_empty() => {
                wrong = wrong.saturating_add(1);
                tracing::warn!(
                    wrong,
                    "a wrong passphrase for the key file on the unlock socket"
                );
                exit::say_error(format!(
                    "a wrong passphrase came from 'unlock-keys' ({wrong} so far). Still waiting"
                ));
                tokio::select! {
                    () = tokio::time::sleep(socket_delay(wrong)) => {}
                    what = waits.ended() => return Err(ended(&what)),
                }
                conn.reply(Reply::Rejected).await;
            }
            Err(e) => {
                conn.reply(Reply::Failed).await;
                exit::say_error(format!("{e}. Nothing was opened"));
                return Err(FAILED);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_slows_down_after_wrong_passphrases() {
        let secs: Vec<u64> = (1..=10).map(|n| socket_delay(n).as_secs()).collect();
        assert_eq!(secs, [1, 1, 1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(socket_delay(u32::MAX), MAX_SOCKET_DELAY);
    }
}
