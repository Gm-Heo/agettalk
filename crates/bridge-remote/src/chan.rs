//! Channel bookkeeping shared by exec, SFTP and the tunnel.
//!
//! - [`ChannelSlot`]: every open channel of a session holds one; a session has at most
//!   `ConnectOptions::max_channels` of them (`room.busy` past that).
//! - [`CloseOnDrop`]: sends `close` for a channel when its owner is dropped, through the
//!   channel's own write half. russh does not close split channels on drop, and a byte stream
//!   held by a background task (russh-sftp) may never be dropped if the server stops reading.
//! - [`ChannelIo`]: `AsyncRead + AsyncWrite` over a channel whose close is owned separately
//!   (by a [`CloseOnDrop`]), so dropping the owner closes the channel even if a writer is stuck
//!   on a window the server never opens.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::RemoteError;

/// One of the session's channel slots, released on drop.
#[derive(Debug)]
pub(crate) struct ChannelSlot(Arc<AtomicUsize>);

impl ChannelSlot {
    pub(crate) fn acquire(count: &Arc<AtomicUsize>, max: usize) -> Result<Self, RemoteError> {
        let mut n = count.load(Ordering::Acquire);
        loop {
            if n >= max {
                return Err(RemoteError::Busy);
            }
            match count.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(Self(Arc::clone(count))),
                Err(cur) => n = cur,
            }
        }
    }
}

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Sends `close` for the channel when dropped (best effort, needs a Tokio runtime).
pub(crate) struct CloseOnDrop(Option<ChannelWriteHalf<Msg>>);

impl CloseOnDrop {
    /// The channel's write half, for requests (subsystem) before the stream is used.
    pub(crate) fn writer(&self) -> Option<&ChannelWriteHalf<Msg>> {
        self.0.as_ref()
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(w) = self.0.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = w.close().await;
            });
        }
    }
}

type WaitFuture = Pin<Box<dyn Future<Output = (ChannelReadHalf, Option<ChannelMsg>)> + Send>>;

/// Byte stream over a channel's `data` messages. Extended data and requests are ignored;
/// `eof`, `close` or the end of the channel end the read side.
pub(crate) struct ChannelIo {
    read: Option<ChannelReadHalf>,
    pending: Option<WaitFuture>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    write: Pin<Box<dyn AsyncWrite + Send>>,
}

/// Split `channel` into a byte stream and the guard that closes it.
pub(crate) fn split_closing(channel: Channel<Msg>) -> (ChannelIo, CloseOnDrop) {
    let (read, write) = channel.split();
    let io = ChannelIo {
        read: Some(read),
        pending: None,
        buf: Vec::new(),
        pos: 0,
        eof: false,
        write: Box::pin(write.make_writer()),
    };
    (io, CloseOnDrop(Some(write)))
}

impl AsyncRead for ChannelIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pos < self.buf.len() {
                let n = out.remaining().min(self.buf.len() - self.pos);
                let start = self.pos;
                out.put_slice(&self.buf[start..start + n]);
                self.pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.pending.is_none() {
                let Some(mut rh) = self.read.take() else {
                    self.eof = true;
                    continue;
                };
                self.pending = Some(Box::pin(async move {
                    let m = rh.wait().await;
                    (rh, m)
                }));
            }
            let Some(fut) = self.pending.as_mut() else {
                continue;
            };
            let (rh, msg) = ready!(fut.as_mut().poll(cx));
            self.pending = None;
            self.read = Some(rh);
            match msg {
                Some(ChannelMsg::Data { data }) => {
                    self.buf.clear();
                    self.buf.extend_from_slice(&data);
                    self.pos = 0;
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => self.eof = true,
                Some(_) => {}
            }
        }
    }
}

impl AsyncWrite for ChannelIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.as_mut().poll_shutdown(cx)
    }
}
