//-----------------------------------------------------------------------------
// Copyright (c) 2026, Oracle and/or its affiliates.
//
// This software is dual-licensed to you under the Universal Permissive License
// (UPL) 1.0 as shown at https://oss.oracle.com/licenses/upl and Apache License
// 2.0 as shown at http://www.apache.org/licenses/LICENSE-2.0. You may choose
// either license.
//
// If you elect to accept the software under the Apache License, Version 2.0,
// the following applies:
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//-----------------------------------------------------------------------------

//-----------------------------------------------------------------------------
// transport.rs
//
// Defines the structures and methods used for managing the transport used for
// sending and receiving messages.
//
// AGETTALK patches (see AGETTALK_PATCHES.md):
// - O1: the transport runs over any caller-supplied `DbStream` (an SSH tunnel
//   channel or a TCP socket the caller opened); the driver opens no socket.
// - O2: only `tcps`; the TLS configuration is the caller's (`TlsSetup`, TLS
//   1.3 only, ring). No webpki-roots, no wallet files, no client certificate.
// - O4: the packet dump to stdout is gone (it printed every packet, TLS
//   plaintext included, when an environment variable was set).
// - O5: the size of the last returned packet is recorded only when a whole
//   packet is returned (a read cut mid-packet keeps its bytes for the reset).
// - O6: a packet longer than the negotiated buffer, or shorter than its own
//   header, is refused instead of being waited for or sliced.
//-----------------------------------------------------------------------------

use rustls::ClientConnection as TlsClientConnection;
use rustls::StreamOwned as TlsStream;
use rustls::pki_types::ServerName;

use std::cmp::min;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroize;

use crate::config::Address;
use crate::constants;
use crate::error::Error;
use crate::packet::Packet;

/// AGETTALK patch (O1): a byte stream supplied by the caller. Reads and writes
/// are blocking; a read or write that passes the call timeout (or that the
/// caller interrupts) must fail with `ErrorKind::TimedOut` or `WouldBlock`,
/// which the driver answers with an interrupt marker and a reset.
pub trait DbStream: Read + Write + Send {
    /// Sets the deadline of each read and write (`None`: none).
    fn set_call_timeout(
        &mut self,
        timeout: Option<Duration>,
    ) -> std::io::Result<()>;

    /// Returns the deadline set with `set_call_timeout`.
    fn call_timeout(&self) -> Option<Duration>;

    /// Closes the stream (both directions).
    fn shutdown(&mut self) -> std::io::Result<()>;
}

impl DbStream for TcpStream {
    fn set_call_timeout(
        &mut self,
        timeout: Option<Duration>,
    ) -> std::io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }

    fn call_timeout(&self) -> Option<Duration> {
        self.read_timeout().ok().flatten()
    }

    fn shutdown(&mut self) -> std::io::Result<()> {
        TcpStream::shutdown(self, std::net::Shutdown::Both)
    }
}

type BoxStream = Box<dyn DbStream>;

/// AGETTALK patch (O2): the caller's TLS settings. The configuration must be
/// TLS 1.3 only; its roots and verifier are the caller's.
#[derive(Clone)]
pub struct TlsSetup {
    config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
}

impl std::fmt::Debug for TlsSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSetup")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl TlsSetup {
    /// The configuration should allow TLS 1.3 only; the negotiated version is
    /// checked again once the listener has answered (`Transport::check_tls13`)
    /// and before anything about the user or the password is sent.
    pub fn new(
        config: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self { config, server_name }
    }
}

enum LowLevelTransport {
    /// Only between taking the stream and starting TLS.
    Tcp(BoxStream),
    Tls(Box<TlsStream<TlsClientConnection, BoxStream>>),
}

impl LowLevelTransport {
    /// Flushes all data to the low level transport.
    fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Tcp(s) => Ok(s.flush()?),
            Self::Tls(s) => Ok(s.flush()?),
        }
    }

    /// Returns the read timeout associated with the low level transport.
    fn get_read_timeout(&self) -> Option<Duration> {
        match self {
            Self::Tcp(s) => s.call_timeout(),
            Self::Tls(s) => s.sock.call_timeout(),
        }
    }

    /// Negotiate TLS with the caller's configuration.
    fn negotiate_tls(self, tls: &TlsSetup) -> Result<Self, Error> {
        let conn = rustls::ClientConnection::new(
            tls.config.clone(),
            tls.server_name.clone(),
        )?;
        let stream = match self {
            Self::Tcp(stream) => stream,
            Self::Tls(orig_stream) => {
                let (_, stream) = orig_stream.into_parts();
                stream
            }
        };
        let tls_stream = rustls::StreamOwned::new(conn, stream);
        Ok(Self::Tls(Box::new(tls_stream)))
    }

    /// Reads bytes from the low level transport and returns the number of
    /// bytes read.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Tcp(s) => Ok(s.read(buf)?),
            Self::Tls(s) => Ok(s.read(buf)?),
        }
    }

    /// Sets the read and write timeouts for the low level transport.
    fn set_timeout(
        &mut self,
        duration: Option<Duration>,
    ) -> Result<(), Error> {
        match self {
            Self::Tcp(s) => Ok(s.set_call_timeout(duration)?),
            Self::Tls(s) => Ok(s.sock.set_call_timeout(duration)?),
        }
    }

    /// Shuts down the low-level transport.
    fn shutdown(&mut self) -> Result<(), Error> {
        let stream = match self {
            Self::Tcp(s) => s,
            Self::Tls(s) => {
                s.conn.send_close_notify();
                let _ = s.flush();
                &mut s.sock
            }
        };
        let _ = stream.shutdown();
        Ok(())
    }

    /// Writes bytes to the low level transport.
    fn write_all(&mut self, data: &[u8]) -> Result<(), Error> {
        match self {
            Self::Tcp(s) => Ok(s.write_all(data)?),
            Self::Tls(s) => Ok(s.write_all(data)?),
        }
    }
}

pub(crate) struct Transport {
    low_level_transport: Option<LowLevelTransport>,
    max_packet_size: usize,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    residual_bytes: usize,
    last_packet_bytes: usize,
    full_packet_size: bool,
}

impl Transport {
    /// Extracts a packet from the data that has been received from the
    /// database. If insufficient bytes have been read, None is returned which
    /// signals that the caller should wait for some more bytes to be received.
    fn extract_packet(&mut self) -> Result<Option<Packet>, Error> {
        if self.residual_bytes <= 4 {
            return Ok(None);
        }
        let size = self.get_packet_size();
        // AGETTALK patch (O6): the header must fit in the packet, and the
        // packet must fit in the buffer (sized to the SDU). Upstream waited
        // forever for a larger packet and sliced a shorter one (panic).
        let header = if self.read_buf[4] == constants::PACKET_TYPE_DATA {
            10
        } else {
            8
        };
        if size < header {
            return Err(Error::unexpected_result());
        }
        if size > self.read_buf.len() {
            return Err(Error::packet_too_large());
        }
        if self.residual_bytes < size {
            return Ok(None);
        }
        // AGETTALK patch (O5): recorded only once the packet is complete and
        // returned. Upstream recorded it before, so a read that timed out
        // mid-packet made the next `receive_packet` (the interrupt and reset
        // exchange) shift the buffer by a packet it never returned (garbage
        // or an out-of-bounds panic).
        self.last_packet_bytes = size;
        self.residual_bytes -= size;
        let packet_buf = &self.read_buf[0..size];
        Ok(Some(Packet::new(packet_buf)))
    }

    /// Returns the size of the packet by examining the packet header. The
    /// first few packets use a 16-bit packet size but once negotiation is
    /// complete a 32-bit packet size is used.
    fn get_packet_size(&self) -> usize {
        let b = &self.read_buf;
        if self.full_packet_size {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
        } else {
            u16::from_be_bytes([b[0], b[1]]) as usize
        }
    }

    /// Attempts to read a packet from the stream, if it is connected. The
    /// number of bytes read is returned.
    fn read_packet(&mut self) -> Result<usize, Error> {
        let buf = &mut self.read_buf[self.residual_bytes..];
        self.low_level_transport
            .as_mut()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.read(buf))
    }

    /// Writes a packet to the stream, if the stream is currently connected.
    fn write_packet(&mut self) -> Result<(), Error> {
        match self.low_level_transport.as_mut() {
            Some(t) => t.write_all(&self.write_buf[..]),
            None => Err(Error::not_connected()),
        }
    }

    /// Closes the connection to the database.
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        self.low_level_transport
            .take()
            .ok_or_else(Error::not_connected)
            .and_then(|mut t| t.shutdown())
    }

    /// AGETTALK patch (O1, O2): takes the caller's stream and starts TLS on
    /// it before anything is written. Only `tcps` is accepted: any other
    /// protocol is refused before the stream is used.
    pub(crate) fn connect(
        &mut self,
        stream: BoxStream,
        address: &Address,
        tls: &TlsSetup,
    ) -> Result<(), Error> {
        if !address.protocol().eq_ignore_ascii_case("tcps") {
            return Err(Error::tls_required());
        }
        self.low_level_transport = Some(LowLevelTransport::Tcp(stream));
        self.set_timeout(None)?;
        self.negotiate_tls(tls)
    }

    /// Returns the read timeout associated with the transport.
    pub(crate) fn get_read_timeout(&self) -> Result<Option<Duration>, Error> {
        self.low_level_transport
            .as_ref()
            .ok_or_else(Error::not_connected)
            .map(|t| t.get_read_timeout())
    }

    /// Negotiates TLS on the connection.
    pub(crate) fn negotiate_tls(
        &mut self,
        tls: &TlsSetup,
    ) -> Result<(), Error> {
        let low_level_transport = self
            .low_level_transport
            .take()
            .ok_or_else(Error::not_connected)?;
        self.low_level_transport =
            Some(low_level_transport.negotiate_tls(tls)?);
        Ok(())
    }

    /// Creates a new empty transport.
    pub(crate) fn new() -> Self {
        Self {
            low_level_transport: None,
            max_packet_size: 0,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            residual_bytes: 0,
            last_packet_bytes: 0,
            full_packet_size: false,
        }
    }

    /// Reads data from the database and returns a single packet, or an error
    /// indicating that the connection is no longer valid.
    pub(crate) fn receive_packet(&mut self) -> Result<Packet, Error> {
        if self.residual_bytes > 0 && self.last_packet_bytes > 0 {
            let start_pos = self.last_packet_bytes;
            let end_pos = self.last_packet_bytes + self.residual_bytes;
            self.read_buf.copy_within(start_pos..end_pos, 0);
        }
        self.last_packet_bytes = 0;
        loop {
            if let Some(packet) = self.extract_packet()? {
                return Ok(packet);
            }
            let num_bytes = self.read_packet()?;
            if num_bytes == 0 {
                self.low_level_transport = None;
                break;
            }
            self.residual_bytes += num_bytes;
        }
        Err(Error::dead_connection())
    }

    pub(crate) fn send_packets(
        &mut self,
        packet_type: u8,
        packet_flags: u8,
        data_flags: u16,
        mut data: &[u8],
    ) -> Result<(), Error> {
        let mut header_size = 8;
        if packet_type == constants::PACKET_TYPE_DATA {
            header_size += 2;
        }
        let max_data_size = self.max_packet_size - header_size;
        loop {
            let packet_data_size = min(max_data_size, data.len());
            let packet_data = &data[..packet_data_size];
            data = &data[packet_data_size..];
            let packet_size = packet_data.len() + header_size;
            self.write_buf.clear();
            if self.full_packet_size {
                let value: u32 = packet_size.try_into().unwrap();
                self.write_buf.extend(value.to_be_bytes());
            } else {
                let value: u16 = packet_size.try_into().unwrap();
                self.write_buf.extend(value.to_be_bytes());
                self.write_buf.push(0);
                self.write_buf.push(0);
            }
            self.write_buf.push(packet_type);
            self.write_buf.push(packet_flags);
            self.write_buf.push(0);
            self.write_buf.push(0);
            if packet_type == constants::PACKET_TYPE_DATA {
                self.write_buf.extend(data_flags.to_be_bytes());
            }
            self.write_buf.extend(packet_data);
            self.write_packet()?;
            if data.is_empty() {
                break;
            }
        }
        self.low_level_transport
            .as_mut()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.flush())
    }

    /// Sets the maximum packet size for the transport since it may vary for
    /// each description that is specified in the connect string.
    pub(crate) fn set_max_packet_size(&mut self, size: usize) {
        self.read_buf.resize(size, 0);
        self.write_buf.clear();
        self.write_buf.reserve_exact(size);
        self.max_packet_size = size;
    }

    /// Sets the read and write timeouts for the transport.
    pub(crate) fn set_timeout(
        &mut self,
        duration: Option<Duration>,
    ) -> Result<(), Error> {
        self.low_level_transport
            .as_mut()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.set_timeout(duration))
    }

    /// Indicates that the full packet size should be used for all subsequent
    /// packets sent on the transport.
    pub(crate) fn set_full_packet_size(&mut self) {
        self.full_packet_size = true;
    }

    /// AGETTALK patch (O2): the session must be TLS 1.3 (completed handshake).
    pub(crate) fn check_tls13(&self) -> Result<(), Error> {
        match &self.low_level_transport {
            Some(LowLevelTransport::Tls(s))
                if !s.conn.is_handshaking()
                    && s.conn.protocol_version()
                        == Some(rustls::ProtocolVersion::TLSv1_3) =>
            {
                Ok(())
            }
            _ => Err(Error::tls_required()),
        }
    }

    /// Returns whether this transport is currently wrapped in TLS.
    pub(crate) fn uses_tls(&self) -> bool {
        matches!(self.low_level_transport, Some(LowLevelTransport::Tls(_)))
    }

    /// AGETTALK patch (O3): zeroes the packet write buffer (its whole
    /// allocation) once authentication is over. It held the authentication
    /// packets.
    pub(crate) fn wipe_write_buffer(&mut self) {
        let cap = self.write_buf.capacity();
        self.write_buf.zeroize();
        self.write_buf.reserve_exact(cap);
    }
}
