//! The blocking stream the Oracle driver runs on (patches O1, O5, O7).
//!
//! The driver is synchronous: it reads and writes through [`oracledb::DbStream`] on a
//! `spawn_blocking` thread. [`BridgeStream`] carries an async stream (an SSH tunnel channel or a
//! tokio TCP socket we dialled to a checked address) and runs each read or write with
//! [`tokio::runtime::Handle::block_on`] on that blocking thread, never on a tokio worker.
//!
//! Every read and write has an **absolute** deadline, so the blocking thread cannot hang and a
//! server that sends one byte at a time cannot stretch a call (a deadline is never renewed by
//! data):
//! - while connecting: the connect deadline given to [`Watch::new`];
//! - during every driver call after that ([`Watch::arm`]): the statement deadline (query
//!   timeout) for a statement, or a short fixed limit for the session's own calls (transaction
//!   end, the pinned-value check, log off). A read also ends as soon as [`super::DbCancel`]
//!   fires for the generation the call was armed with;
//! - outside an armed call (nothing should read then): the deadline has passed, every read
//!   and write fails at once.
//!
//! An expired deadline or a cancel makes the read fail with `ErrorKind::TimedOut`. The driver
//! answers that with an INTERRUPT marker and a RESET on the same connection, then reports a
//! call timeout. From that moment the watch allows the cancel grace, once, for the reset
//! exchange; if the server does not answer within it, the driver closes the connection and the
//! call's outcome is unknown.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::db::Interrupt;

pub(super) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A running call's limits.
struct Armed {
    gen_id: u64,
    rx: Option<watch::Receiver<u64>>,
    deadline: Instant,
    grace: Duration,
    fired: Option<Interrupt>,
}

/// Deadlines and the cancel line shared by the session and its stream.
pub(super) struct Watch {
    /// Outside an armed call, no read or write goes past this (the connect deadline; `None`
    /// once connected: nothing may read then).
    until: Mutex<Option<Instant>>,
    armed: Mutex<Option<Armed>>,
}

impl Watch {
    /// A watch for a connection that must be established within `connect` from now.
    pub(super) fn new(connect: Duration) -> Self {
        Self {
            until: Mutex::new(Some(Instant::now() + connect)),
            armed: Mutex::new(None),
        }
    }

    /// The deadline outside armed calls (`None`: every read and write fails at once).
    pub(super) fn set_deadline(&self, until: Option<Instant>) {
        *self.until.lock().unwrap_or_else(|p| p.into_inner()) = until;
    }

    fn unarmed_deadline(&self) -> Instant {
        self.until
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or_else(Instant::now)
    }

    fn armed(&self) -> std::sync::MutexGuard<'_, Option<Armed>> {
        self.armed.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A driver call starts: its reads and writes end at `deadline` (absolute, never renewed);
    /// a read also ends when `rx` reaches `gen_id` (`None`: no cancel). After either, the reset
    /// exchange gets `grace`, once.
    pub(super) fn arm(
        &self,
        gen_id: u64,
        rx: Option<watch::Receiver<u64>>,
        deadline: Instant,
        grace: Duration,
    ) {
        *self.armed() = Some(Armed {
            gen_id,
            rx,
            deadline,
            grace,
            fired: None,
        });
    }

    /// The call is over: what interrupted it, if anything.
    pub(super) fn disarm(&self) -> Option<Interrupt> {
        self.armed().take().and_then(|a| a.fired)
    }

    /// Record the interrupt and give the reset exchange the grace. Only the first one counts:
    /// a later timeout (of the reset exchange itself) does not extend the deadline again.
    fn fire(&self, why: Interrupt) {
        if let Some(a) = self.armed().as_mut()
            && a.fired.is_none()
        {
            a.fired = Some(why);
            a.rx = None;
            a.deadline = Instant::now() + a.grace;
        }
    }

    /// What one read waits for.
    fn plan(&self) -> (Instant, Option<(u64, watch::Receiver<u64>)>) {
        match self.armed().as_ref() {
            Some(a) => (a.deadline, a.rx.clone().map(|rx| (a.gen_id, rx))),
            None => (self.unarmed_deadline(), None),
        }
    }

    /// What one write may take (writes are not cut by a cancel: they are short).
    fn write_deadline(&self) -> Instant {
        match self.armed().as_ref() {
            Some(a) => a.deadline,
            None => self.unarmed_deadline(),
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "deadline")
}

/// The driver's stream: an async stream driven from a blocking thread.
pub(super) struct BridgeStream {
    io: Box<dyn Io>,
    handle: Handle,
    watch: Arc<Watch>,
    call_timeout: Option<Duration>,
}

impl BridgeStream {
    pub(super) fn new(io: Box<dyn Io>, handle: Handle, watch: Arc<Watch>) -> Self {
        Self {
            io,
            handle,
            watch,
            call_timeout: None,
        }
    }
}

impl Read for BridgeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (deadline, cancel) = self.watch.plan();
        let io = &mut self.io;
        let watch = &self.watch;
        self.handle.block_on(async move {
            let cancelled = async {
                match cancel {
                    Some((gen_id, mut rx)) => {
                        if rx.wait_for(|g| *g == gen_id).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                r = io.read(buf) => r,
                () = tokio::time::sleep_until(deadline) => {
                    watch.fire(Interrupt::Timeout);
                    Err(timed_out())
                }
                () = cancelled => {
                    watch.fire(Interrupt::Cancel);
                    Err(timed_out())
                }
            }
        })
    }
}

impl Write for BridgeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let deadline = self.watch.write_deadline();
        let io = &mut self.io;
        self.handle.block_on(async move {
            tokio::time::timeout_at(deadline, io.write(buf))
                .await
                .unwrap_or_else(|_| Err(timed_out()))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        let deadline = self.watch.write_deadline();
        let io = &mut self.io;
        self.handle.block_on(async move {
            tokio::time::timeout_at(deadline, io.flush())
                .await
                .unwrap_or_else(|_| Err(timed_out()))
        })
    }
}

impl oracledb::DbStream for BridgeStream {
    /// The driver's own call timeout is recorded but not used: [`Watch`] sets every deadline.
    fn set_call_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.call_timeout = timeout;
        Ok(())
    }

    fn call_timeout(&self) -> Option<Duration> {
        self.call_timeout
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let io = &mut self.io;
        self.handle.block_on(async move {
            tokio::time::timeout(Duration::from_secs(1), io.shutdown())
                .await
                .unwrap_or_else(|_| Err(timed_out()))
        })
    }
}
