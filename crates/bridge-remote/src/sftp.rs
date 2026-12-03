//! SFTP: bounded directory listing and the last N lines of a registered log (design §3.3
//! "SFTP", request §6). No shell is involved; paths go to the SFTP server as-is.
//!
//! Bounds against a hostile server: every request times out after 15 s; a listing has an
//! overall deadline ([`LIST_DEADLINE`]), fails after [`MAX_EMPTY_READDIR_ROUNDS`] batches that
//! add no entry or after [`MAX_SKIPPED_ENTRIES`] `.`/`..` entries (`RemoteError::Sftp`), and
//! is cut (`truncated`) after [`MAX_READDIR_ROUNDS`] batches; a tail has an overall deadline
//! ([`TAIL_DEADLINE`]) and fails if reads keep returning less than [`MIN_READ_PROGRESS`]
//! bytes. Deadlines end as `RemoteError::Unreachable`. Dropping the client closes its channel.
//!
//! Live follow of a registered log: [`SftpClient::follow_log`] opens it for [`crate::follow`].

use std::time::Duration;

use bridge_rooms::query::{check_path, normalize_path};
use bridge_rooms::wire::limits;
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};

use crate::chan::{ChannelSlot, CloseOnDrop, split_closing};
use crate::error::RemoteError;
use crate::follow::{FollowIo, IoFut, LogStat};
use crate::ssh::SshSession;
use crate::target::Purpose;

/// Bytes per SFTP read request.
const READ_CHUNK: u32 = 32 * 1024;
/// Seconds per SFTP request.
const SFTP_TIMEOUT_SECS: u64 = 15;
/// Whole `list_dir` (opendir and every readdir).
pub const LIST_DEADLINE: Duration = Duration::from_secs(30);
/// Whole `tail_log` read (fstat and every read).
pub const TAIL_DEADLINE: Duration = Duration::from_secs(30);
/// Readdir batches that add no entry (empty, or only `.`/`..`) before the listing fails.
pub const MAX_EMPTY_READDIR_ROUNDS: usize = 8;
/// `.` and `..` entries skipped before the listing fails (a real directory has two).
pub const MAX_SKIPPED_ENTRIES: usize = 16;
/// Readdir batches in total; past it the listing is returned as `truncated`.
pub const MAX_READDIR_ROUNDS: usize = 512;
/// A read that returns fewer bytes than this (or than asked, if less) is "tiny". One tiny
/// read is allowed per chunk (the file may have shrunk); a second fails the tail.
pub const MIN_READ_PROGRESS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryKind {
    /// Wire value of `sftp.list` entries.
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Dir => "dir",
            EntryKind::Symlink => "symlink",
            EntryKind::Other => "other",
        }
    }
}

/// `Debug` shows the name's length only (remote text).
#[derive(Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Remote name (lossy UTF-8). S5 sanitises it for display like other remote text.
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    /// Seconds since the Unix epoch, as the server reports.
    pub mtime: Option<u64>,
    /// Name starts with `.` (UI toggle).
    pub hidden: bool,
}

impl std::fmt::Debug for DirEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirEntry")
            .field("name_len", &self.name.len())
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("mtime", &self.mtime)
            .field("hidden", &self.hidden)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    pub path: String,
    pub entries: Vec<DirEntry>,
    /// More entries existed than the limit.
    pub truncated: bool,
}

/// `Debug` shows the path (registered by the PC) and counts, never the lines.
#[derive(Clone, PartialEq, Eq)]
pub struct LogTail {
    pub path: String,
    /// Oldest first, without line terminators, lossy UTF-8.
    pub lines: Vec<String>,
    /// The byte limit stopped the read before N complete lines were found.
    pub truncated: bool,
    pub file_size: u64,
}

impl std::fmt::Debug for LogTail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogTail")
            .field("path", &self.path)
            .field("lines", &self.lines.len())
            .field("truncated", &self.truncated)
            .field("file_size", &self.file_size)
            .finish()
    }
}

fn sftp_err(e: SftpError) -> RemoteError {
    match e {
        SftpError::Timeout | SftpError::IO(_) => RemoteError::Closed,
        _ => RemoteError::Sftp,
    }
}

fn is_eof(e: &SftpError) -> bool {
    matches!(e, SftpError::Status(s) if s.status_code == StatusCode::Eof)
}

/// An absolute path that is already normalised (no `.`, `..`, `//`, trailing `/`).
fn check_abs(path: &str) -> Result<(), RemoteError> {
    check_path(path).map_err(|_| RemoteError::Invalid)?;
    if path == "/" {
        return Ok(());
    }
    match normalize_path("/", path) {
        Ok(n) if n == path => Ok(()),
        _ => Err(RemoteError::Invalid),
    }
}

/// SFTP subsystem channel of one SSH room session. Dropping it closes the channel (even if
/// the SFTP writer task is stuck on a window the server never opens) and frees its slot.
pub struct SftpClient {
    raw: RawSftpSession,
    registered_logs: Vec<String>,
    pub(crate) list_deadline: Duration,
    pub(crate) tail_deadline: Duration,
    _close: CloseOnDrop,
    _slot: ChannelSlot,
}

impl SshSession {
    /// Open the SFTP subsystem (SSH-room profiles only).
    pub async fn sftp(&self) -> Result<SftpClient, RemoteError> {
        let Purpose::Shell { registered_logs } = self.target.purpose() else {
            return Err(RemoteError::ProfileMismatch);
        };
        let (channel, slot) = self.open_session_channel().await?;
        let (io, close) = split_closing(channel);
        // `close` is dropped (channel closed) on every early return below.
        let w = close.writer().ok_or(RemoteError::Internal)?;
        tokio::time::timeout(self.opts.channel_timeout, w.request_subsystem(true, "sftp"))
            .await
            .map_err(|_| RemoteError::Unreachable)?
            .map_err(|e| crate::error::from_russh(&e))?;
        let raw = RawSftpSession::new(io);
        raw.set_timeout(SFTP_TIMEOUT_SECS);
        raw.init().await.map_err(|_| RemoteError::RequestRefused)?;
        Ok(SftpClient {
            raw,
            registered_logs: registered_logs.clone(),
            list_deadline: LIST_DEADLINE,
            tail_deadline: TAIL_DEADLINE,
            _close: close,
            _slot: slot,
        })
    }
}

impl SftpClient {
    /// List an absolute, normalised directory. At most `max_entries` (capped at 2,000)
    /// entries; `.` and `..` are skipped. Stops reading as soon as the limit is passed.
    pub async fn list_dir(
        &self,
        path: &str,
        max_entries: usize,
    ) -> Result<DirListing, RemoteError> {
        check_abs(path)?;
        let max = max_entries.min(limits::SFTP_MAX_LIST_ENTRIES);
        let deadline = tokio::time::Instant::now() + self.list_deadline;
        let handle = tokio::time::timeout_at(deadline, self.raw.opendir(path))
            .await
            .map_err(|_| RemoteError::Unreachable)?
            .map_err(sftp_err)?
            .handle;
        let mut entries = Vec::new();
        let mut truncated = false;
        let read_all = async {
            let mut rounds = 0usize;
            let mut empty_rounds = 0usize;
            let mut skipped = 0usize;
            loop {
                if rounds >= MAX_READDIR_ROUNDS {
                    truncated = true;
                    return Ok(());
                }
                rounds += 1;
                let name = match self.raw.readdir(handle.clone()).await {
                    Ok(name) => name,
                    Err(e) if is_eof(&e) => return Ok(()),
                    Err(e) => return Err(sftp_err(e)),
                };
                let before = entries.len();
                for f in name.files {
                    if f.filename == "." || f.filename == ".." {
                        skipped += 1;
                        if skipped > MAX_SKIPPED_ENTRIES {
                            return Err(RemoteError::Sftp);
                        }
                        continue;
                    }
                    if entries.len() >= max {
                        truncated = true;
                        return Ok(());
                    }
                    let ft = f.attrs.file_type();
                    let kind = if ft.is_dir() {
                        EntryKind::Dir
                    } else if ft.is_symlink() {
                        EntryKind::Symlink
                    } else if ft.is_file() {
                        EntryKind::File
                    } else {
                        EntryKind::Other
                    };
                    entries.push(DirEntry {
                        hidden: f.filename.starts_with('.'),
                        name: f.filename,
                        kind,
                        size: f.attrs.size,
                        mtime: f.attrs.mtime.map(u64::from),
                    });
                }
                if entries.len() == before {
                    empty_rounds += 1;
                    if empty_rounds > MAX_EMPTY_READDIR_ROUNDS {
                        return Err(RemoteError::Sftp);
                    }
                }
            }
        };
        let result = tokio::time::timeout_at(deadline, read_all)
            .await
            .unwrap_or(Err(RemoteError::Unreachable));
        let _ = self.raw.close(handle).await;
        result?;
        Ok(DirListing {
            path: path.to_owned(),
            entries,
            truncated,
        })
    }

    /// Last `lines` lines (1..=1,000) of a log registered in the profile, reading at most
    /// `max_bytes` (capped at 1 MiB) backwards from the end. Any other path is
    /// [`RemoteError::NotRegistered`] without touching the server.
    pub async fn tail_log(
        &self,
        path: &str,
        lines: usize,
        max_bytes: usize,
    ) -> Result<LogTail, RemoteError> {
        if !self.registered_logs.iter().any(|r| r == path) {
            return Err(RemoteError::NotRegistered);
        }
        if lines == 0 || lines > limits::TAIL_MAX_LINES {
            return Err(RemoteError::Invalid);
        }
        let max_bytes = max_bytes.min(limits::TAIL_MAX_BYTES) as u64;
        let deadline = tokio::time::Instant::now() + self.tail_deadline;
        let open = self
            .raw
            .open(path, OpenFlags::READ, FileAttributes::empty());
        let handle = tokio::time::timeout_at(deadline, open)
            .await
            .map_err(|_| RemoteError::Unreachable)?
            .map_err(sftp_err)?
            .handle;
        let r = tokio::time::timeout_at(deadline, self.read_tail(handle.clone(), lines, max_bytes))
            .await
            .unwrap_or(Err(RemoteError::Unreachable));
        let _ = self.raw.close(handle).await;
        let (buf, start, size) = r?;
        Ok(split_tail(path, &buf, start, size, lines, max_bytes))
    }

    async fn read_tail(
        &self,
        handle: SftpHandle,
        lines: usize,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, u64, u64), RemoteError> {
        let size = self
            .raw
            .fstat(handle.clone())
            .await
            .map_err(sftp_err)?
            .attrs
            .size
            .unwrap_or(0);
        let mut pos = size;
        let mut buf: Vec<u8> = Vec::new();
        let mut newlines = 0usize;
        // Need `lines` line ends plus the one before the first wanted line.
        while pos > 0 && (buf.len() as u64) < max_bytes && newlines <= lines {
            let want = u64::from(READ_CHUNK)
                .min(pos)
                .min(max_bytes - buf.len() as u64);
            let off = pos - want;
            let mut chunk = Vec::with_capacity(want as usize);
            let mut tiny_reads = 0usize;
            while (chunk.len() as u64) < want {
                let need = u32::try_from(want - chunk.len() as u64).unwrap_or(READ_CHUNK);
                match self
                    .raw
                    .read(handle.clone(), off + chunk.len() as u64, need)
                    .await
                {
                    Ok(d) if d.data.is_empty() => break,
                    Ok(d) => {
                        if d.data.len() < MIN_READ_PROGRESS.min(need as usize) {
                            // One short read may be the end of a shrinking file; a server
                            // that keeps answering with a few bytes would take forever.
                            tiny_reads += 1;
                            if tiny_reads > 1 {
                                return Err(RemoteError::Sftp);
                            }
                        }
                        chunk.extend_from_slice(&d.data[..d.data.len().min(need as usize)]);
                    }
                    Err(e) if is_eof(&e) => break,
                    Err(e) => return Err(sftp_err(e)),
                }
            }
            if (chunk.len() as u64) < want {
                // The file shrank (rotation) while reading: keep what is consistent.
                break;
            }
            newlines += chunk.iter().filter(|&&b| b == b'\n').count();
            chunk.extend_from_slice(&buf);
            buf = chunk;
            pos = off;
        }
        Ok((buf, pos, size))
    }
}

fn log_stat(a: &FileAttributes) -> LogStat {
    LogStat {
        size: a.size.unwrap_or(0),
        mtime: a.mtime,
        uid: a.uid,
        gid: a.gid,
        permissions: a.permissions,
    }
}

impl SftpClient {
    /// Open a log registered in the profile for a live follow ([`crate::follow`]). Any other
    /// path is [`RemoteError::NotRegistered`] without touching the server. The client (its
    /// SFTP channel and slot) moves into the follow and is closed when the follow is dropped.
    pub async fn follow_log(self, path: &str) -> Result<SftpLogIo, RemoteError> {
        if !self.registered_logs.iter().any(|r| r == path) {
            return Err(RemoteError::NotRegistered);
        }
        check_abs(path)?;
        let handle = self.open_read(path).await?;
        Ok(SftpLogIo {
            client: self,
            path: path.to_owned(),
            handle,
        })
    }

    async fn open_read(&self, path: &str) -> Result<SftpHandle, RemoteError> {
        let open = self
            .raw
            .open(path, OpenFlags::READ, FileAttributes::empty());
        Ok(tokio::time::timeout(self.tail_deadline, open)
            .await
            .map_err(|_| RemoteError::Unreachable)?
            .map_err(sftp_err)?
            .handle)
    }
}

/// [`FollowIo`] over SFTP: one open handle on a registered log, plus `stat` of its path.
/// Every request has the SFTP session's 15 s timeout.
pub struct SftpLogIo {
    client: SftpClient,
    path: String,
    handle: SftpHandle,
}

impl std::fmt::Debug for SftpLogIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpLogIo")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FollowIo for SftpLogIo {
    fn stat_path(&mut self) -> IoFut<'_, Result<Option<LogStat>, RemoteError>> {
        Box::pin(async move {
            match self.client.raw.stat(self.path.as_str()).await {
                Ok(a) => Ok(Some(log_stat(&a.attrs))),
                // Renamed away and not recreated yet: the caller keeps the open file.
                Err(SftpError::Status(s)) if s.status_code == StatusCode::NoSuchFile => Ok(None),
                Err(e) => Err(sftp_err(e)),
            }
        })
    }

    fn stat_open(&mut self) -> IoFut<'_, Result<LogStat, RemoteError>> {
        Box::pin(async move {
            let a = self
                .client
                .raw
                .fstat(self.handle.clone())
                .await
                .map_err(sftp_err)?;
            Ok(log_stat(&a.attrs))
        })
    }

    fn read_open(&mut self, offset: u64, len: u32) -> IoFut<'_, Result<Vec<u8>, RemoteError>> {
        Box::pin(async move {
            match self.client.raw.read(self.handle.clone(), offset, len).await {
                Ok(mut d) => {
                    d.data.truncate(len as usize);
                    Ok(d.data)
                }
                Err(e) if is_eof(&e) => Ok(Vec::new()),
                Err(e) => Err(sftp_err(e)),
            }
        })
    }

    fn reopen(&mut self) -> IoFut<'_, Result<(), RemoteError>> {
        Box::pin(async move {
            let _ = self.client.raw.close(self.handle.clone()).await;
            self.handle = self.client.open_read(&self.path).await?;
            Ok(())
        })
    }
}

/// `buf` holds file bytes `[start, start + buf.len())`.
fn split_tail(path: &str, buf: &[u8], start: u64, size: u64, n: usize, max: u64) -> LogTail {
    let body = buf.strip_suffix(b"\n").unwrap_or(buf);
    let mut parts: Vec<&[u8]> = if body.is_empty() {
        Vec::new()
    } else {
        body.split(|&b| b == b'\n').collect()
    };
    // The first piece is partial unless the read reached the start of the file.
    let mut truncated = false;
    if start > 0 && !parts.is_empty() {
        parts.remove(0);
        truncated = parts.len() < n && buf.len() as u64 >= max;
    }
    let skip = parts.len().saturating_sub(n);
    LogTail {
        path: path.to_owned(),
        lines: parts[skip..]
            .iter()
            .map(|l| {
                let l = l.strip_suffix(b"\r").unwrap_or(l);
                String::from_utf8_lossy(l).into_owned()
            })
            .collect(),
        truncated,
        file_size: size,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_split() {
        let t = split_tail("/l", b"a\nb\nc\n", 0, 6, 2, 1024);
        assert_eq!(t.lines, vec!["b", "c"]);
        assert!(!t.truncated);
        // Started mid-file: the first piece is partial and dropped.
        let t = split_tail("/l", b"xx\nb\nc\n", 10, 17, 5, 7);
        assert_eq!(t.lines, vec!["b", "c"]);
        assert!(t.truncated, "byte cap hit before 5 lines");
        let t = split_tail("/l", b"", 0, 0, 3, 1024);
        assert!(t.lines.is_empty());
        assert!(check_abs("/var/log").is_ok());
        assert!(check_abs("/").is_ok());
        for bad in ["var", "/var/../etc", "/var/", "/a//b", "~/x"] {
            assert!(check_abs(bad).is_err(), "{bad}");
        }
    }
}
