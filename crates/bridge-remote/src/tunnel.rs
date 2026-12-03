//! SSH tunnel to the DB of a profile (design §3.3 "터널", §3.4; request §2).
//!
//! A `direct-tcpip` channel from the SSH server to the **one** `host:port` of the DB profile
//! the session was built from. There is no parameter for the destination. The returned stream
//! is a plain byte stream (AsyncRead + AsyncWrite) that the patched MySQL driver runs TLS over
//! directly (`Conn::new_on_stream`); no local listener is involved.
//!
//! The SSH server decides whether forwarding is allowed; the only reliable check is opening the
//! channel. A refusal is [`RemoteError::TunnelDenied`] with the RFC 4254 reason
//! (`Prohibited` for `AllowTcpForwarding no` or `PermitOpen`, `ConnectFailed` when forwarding
//! is allowed but the DB is unreachable from the SSH server). A server that never answers the
//! open request is [`RemoteError::Unreachable`] after `ConnectOptions::channel_timeout`.
//!
//! Dropping the stream sends `close` for the channel and frees its channel slot.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::chan::{ChannelIo, ChannelSlot, CloseOnDrop, split_closing};
use crate::error::RemoteError;
use crate::ssh::SshSession;
use crate::target::{Purpose, check_tunnel_dest};

/// Byte stream over the `direct-tcpip` channel. Closes the channel when dropped.
pub struct TunnelStream {
    io: ChannelIo,
    _close: CloseOnDrop,
    _slot: ChannelSlot,
}

impl std::fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelStream").finish_non_exhaustive()
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl SshSession {
    /// Open the tunnel to the profile's DB destination (DB profiles with an SSH hop only).
    ///
    /// Boxed as `dyn Future + Send` with its lifetime named: the russh channel-open future it
    /// awaits cannot be proven `Send` for every lifetime when it is nested in another `async fn`
    /// ("implementation of `Send` is not general enough"), which kept every DB future that opens
    /// a tunnel (connect, PostgreSQL cancel) out of spawned tasks. The coercion proves it once.
    pub fn open_tunnel(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<TunnelStream, RemoteError>> + Send + '_>>
    {
        Box::pin(self.open_tunnel_inner())
    }

    async fn open_tunnel_inner(&self) -> Result<TunnelStream, RemoteError> {
        let Purpose::DbTunnel {
            dest_host,
            dest_port,
        } = self.target.purpose()
        else {
            return Err(RemoteError::ProfileMismatch);
        };
        check_tunnel_dest(dest_host)?;
        let slot = self.channel_slot()?;
        let open = self.handle.channel_open_direct_tcpip(
            dest_host.as_str(),
            u32::from(*dest_port),
            "127.0.0.1",
            0,
        );
        match tokio::time::timeout(self.opts.channel_timeout, open).await {
            Ok(Ok(ch)) => {
                let (io, close) = split_closing(ch);
                Ok(TunnelStream {
                    io,
                    _close: close,
                    _slot: slot,
                })
            }
            Ok(Err(russh::Error::ChannelOpenFailure(f))) => {
                Err(RemoteError::TunnelDenied((&f).into()))
            }
            Ok(Err(e)) => Err(crate::error::from_russh(&e)),
            Err(_) => Err(RemoteError::Unreachable),
        }
    }
}
