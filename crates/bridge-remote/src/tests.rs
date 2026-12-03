//! Adapter tests against a russh server started inside each test on 127.0.0.1 (ephemeral
//! port). The server is a fake: its "shell" understands only the probe/wrapper forms this
//! crate sends plus a few test commands, and its SFTP side serves a fixed tree.
//!
//! Needs the real (owner-provided) OpenSSH server, not covered here:
//! - OpenSSH host-key algorithms and key exchange, `AllowTcpForwarding no` / `PermitOpen`
//!   messages, `MaxAuthTries`, banners, encrypted ed25519 keys made by `ssh-keygen`
//!   (aes256-ctr and `-Z aes256-gcm@openssh.com`), ecdsa keys.
//! - Real login shells: rc-file output before the probe, bash/dash/zsh behaviour of
//!   `cd -- ... || exit 97`, `pwd -P` through symlinks, non-POSIX shells (fish, csh).
//! - Whether sshd delivers `signal INT` to a non-PTY command (OpenSSH ≥ 7.9 does) and which
//!   children survive; output flow control with large outputs.
//! - Keyboard-interactive with PAM/OTP prompts.
//! - SFTP servers' readdir batch sizes, mtime, symlink reporting, log rotation during tail.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bridge_rooms::profile::{ProfileRegistry, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg as SMsg, PublicKeyOffer, Response, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, FileMode, Handle, Name, OpenFlags, SftpHandle, Status,
    StatusCode, Version,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use crate::error::{RemoteError, TunnelRefusal};
use crate::exec::{
    CdTarget, CwdState, ExecEvent, ExecLimits, ExecStatus, OutputStream, parse_managed_cd,
};
use crate::hostkey::{HostKey, HostKeyStore, MemoryHostKeyStore};
use crate::secret::EncryptedKey;
use crate::sftp::EntryKind;
use crate::ssh::{ConnectOptions, Connector, KbdStep, SshSession};
use crate::target::{ResolveFuture, Resolver, SshTarget};

pub(crate) const USER: &str = "test";
pub(crate) const PASSWORD: &str = "correct horse battery";
const PASSPHRASE: &str = "key passphrase 1";
const HOME: &str = "/home/test";
const LOG_PATH: &str = "/var/log/app.log";

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

// ---------------------------------------------------------------- fake server

#[derive(Default)]
pub(crate) struct ServerLog {
    connections: AtomicUsize,
    /// Every auth_* call (none, password, publickey offer/verify, keyboard-interactive).
    auth_calls: AtomicUsize,
    passwords: Mutex<Vec<String>>,
    execs: Mutex<Vec<String>>,
    signals: Mutex<Vec<String>>,
    pub(crate) tunnels: Mutex<Vec<String>>,
    /// Server-initiated channel opens (`open-back`): true = the client accepted one.
    back_opens: Mutex<Vec<bool>>,
    /// `close` messages received from the client on session channels.
    closes: AtomicUsize,
}

impl ServerLog {
    fn passwords(&self) -> Vec<String> {
        self.passwords.lock().unwrap().clone()
    }
    fn last_exec(&self) -> String {
        self.execs
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SftpMode {
    Normal,
    /// Every readdir answers ten `.` entries, forever.
    EndlessDot,
    /// Every readdir answers an empty batch, forever.
    EmptyBatches,
    /// The log claims 1 MiB and every read returns one byte.
    OneByteReads,
}

#[derive(Clone)]
pub(crate) struct ServerOpts {
    host_key_seed: u8,
    client_key: Option<PublicKey>,
    forwarding: bool,
    /// false: channel open requests are never answered.
    confirm_channels: bool,
    sftp_mode: SftpMode,
}

impl Default for ServerOpts {
    fn default() -> Self {
        Self {
            host_key_seed: 1,
            client_key: None,
            forwarding: true,
            confirm_channels: true,
            sftp_mode: SftpMode::Normal,
        }
    }
}

#[derive(Clone)]
struct FakeServer {
    opts: ServerOpts,
    log: Arc<ServerLog>,
}

impl server::Handler for FakeServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        self.log.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.log.auth_calls.fetch_add(1, Ordering::SeqCst);
        self.log.passwords.lock().unwrap().push(password.to_owned());
        Ok(if user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.log.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(if self.opts.client_key.as_ref() == Some(offer.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.log.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(
            if user == USER && self.opts.client_key.as_ref() == Some(key.public_key) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.log.auth_calls.fetch_add(1, Ordering::SeqCst);
        match response {
            None => Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Verification code: ".into(), false)].into(),
            }),
            Some(mut r) => {
                let ok = r.next().is_some_and(|b| &b[..] == b"123456");
                Ok(if ok { Auth::Accept } else { Auth::reject() })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<SMsg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if !self.opts.confirm_channels {
            std::mem::forget(reply); // never answered (dropping it would reject)
            return Ok(());
        }
        reply.accept().await;
        tokio::spawn(serve_channel(
            channel,
            Arc::clone(&self.log),
            self.opts.sftp_mode,
        ));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if data.ends_with(b"\nopen-back") {
            // Try every channel type a server can open towards the client.
            let h = session.handle();
            let log = Arc::clone(&self.log);
            tokio::spawn(async move {
                let rs = [
                    h.channel_open_session().await.is_ok(),
                    h.channel_open_x11("127.0.0.1", 6000).await.is_ok(),
                    h.channel_open_agent().await.is_ok(),
                    h.channel_open_direct_tcpip("127.0.0.1", 1, "127.0.0.1", 2)
                        .await
                        .is_ok(),
                    h.channel_open_forwarded_tcpip("127.0.0.1", 1, "127.0.0.1", 2)
                        .await
                        .is_ok(),
                    h.channel_open_forwarded_streamlocal("/s").await.is_ok(),
                    h.channel_open_direct_streamlocal("/s").await.is_ok(),
                ];
                log.back_opens.lock().unwrap().extend(rs);
            });
        }
        session.channel_success(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<SMsg>,
        host: &str,
        port: u32,
        _oa: &str,
        _op: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.log
            .tunnels
            .lock()
            .unwrap()
            .push(format!("{host}:{port}"));
        if !self.opts.confirm_channels {
            std::mem::forget(reply);
            return Ok(());
        }
        if !self.opts.forwarding {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        match TcpStream::connect((host, u16::try_from(port).unwrap_or(0))).await {
            Ok(mut tcp) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut s = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut tcp).await;
                });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

pub(crate) async fn start_server(opts: ServerOpts) -> (u16, Arc<ServerLog>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(ServerLog::default());
    let config = Arc::new(server::Config {
        keys: vec![key(opts.host_key_seed)],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::from_millis(1)),
        ..Default::default()
    });
    let handler = FakeServer {
        opts,
        log: Arc::clone(&log),
    };
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            handler.log.connections.fetch_add(1, Ordering::SeqCst);
            let cfg = Arc::clone(&config);
            let h = handler.clone();
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(cfg, sock, h).await {
                    let _ = running.await;
                }
            });
        }
    });
    (port, log)
}

async fn start_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

// --- fake shell: understands the wrapper/probe forms and a few test commands.

/// `pwd -P` of `/srv/evil` prints this: the old "last two lines" parser read it as `/etc`.
const EVIL_PHYSICAL: &str = "/tmp/x\nagettalk-posix-42\n/etc";

const DIRS: [&str; 11] = [
    "/",
    "/home",
    HOME,
    "/var",
    "/var/log",
    "/tmp",
    "/srv",
    "/srv/real",
    // cd into it never ends.
    "/srv/hang",
    // cd into it prints a fixed-marker forgery and exits 0 (an rc-file `cd` function).
    "/srv/trap",
    // Physical target of the symlink /srv/evil: a name with newlines in it.
    EVIL_PHYSICAL,
];

fn unquote(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            '\'' => loop {
                match it.next()? {
                    '\'' => break,
                    c => out.push(c),
                }
            },
            '\\' => out.push(it.next()?),
            c => out.push(c),
        }
    }
    Some(out)
}

fn resolve(cwd: &str, p: &str) -> String {
    let joined = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("{cwd}/{p}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let logical = format!("/{}", parts.join("/"));
    // Symlinks: /srv/link -> /srv/real, /srv/evil -> EVIL_PHYSICAL (pwd -P reports the
    // physical path).
    if logical == "/srv/evil" {
        return EVIL_PHYSICAL.to_owned();
    }
    logical.replacen("/srv/link", "/srv/real", 1)
}

enum Step {
    Status(u32),
    Exit(u32),
    Sleep {
        ignore_int: bool,
    },
    /// Report exit status 5 and a line of output, then wait; close (no new exit) on a signal.
    ExitThenWait,
    /// One byte every 50 ms, forever.
    Drip,
}

/// `printf 'agettalk-posix-%s<suffix>\n' "$((6*7))"` prints `agettalk-posix-42<suffix>`.
fn eval_marker(cmd: &str) -> Option<String> {
    let rest = cmd.strip_prefix("printf 'agettalk-posix-%s")?;
    let suffix = rest.strip_suffix("\\n' \"$((6*7))\"")?;
    Some(format!("agettalk-posix-42{suffix}\n"))
}

fn eval(cmd: &str, cwd: &mut String, out: &mut Vec<u8>, err: &mut Vec<u8>) -> Step {
    let num = |s: &str| s.trim().parse::<u32>().unwrap_or(0);
    if cmd == "cd" {
        *cwd = HOME.to_owned();
        return Step::Status(0);
    }
    if let Some(arg) = cmd.strip_prefix("cd -- ") {
        let Some(p) = unquote(arg) else {
            return Step::Status(2);
        };
        let target = resolve(cwd, &p);
        match target.as_str() {
            "/srv/hang" => return Step::Sleep { ignore_int: true },
            "/srv/trap" => {
                out.extend_from_slice(b"agettalk-posix-42\n/etc\n");
                return Step::Exit(0);
            }
            _ => {}
        }
        if DIRS.contains(&target.as_str()) {
            *cwd = target;
            return Step::Status(0);
        }
        err.extend_from_slice(b"cd: no such file or directory\n");
        return Step::Status(1);
    }
    if let Some(line) = eval_marker(cmd) {
        out.extend_from_slice(line.as_bytes());
        return Step::Status(0);
    }
    match cmd {
        "pwd -P" => {
            out.extend_from_slice(format!("{cwd}\n").as_bytes());
            Step::Status(0)
        }
        "true" | "open-back" => Step::Status(0),
        "false" => Step::Status(1),
        "sleep-forever" => Step::Sleep { ignore_int: false },
        "ignore-int" => Step::Sleep { ignore_int: true },
        "exit-then-wait" => Step::ExitThenWait,
        "drip" => Step::Drip,
        _ => {
            if let Some(n) = cmd.strip_prefix("exit ") {
                Step::Exit(num(n))
            } else if let Some(n) = cmd.strip_prefix("gen ") {
                out.resize(out.len() + num(n) as usize, b'a');
                Step::Status(0)
            } else if let Some(n) = cmd.strip_prefix("gen-err ") {
                err.resize(err.len() + num(n) as usize, b'e');
                Step::Status(0)
            } else if let Some(t) = cmd.strip_prefix("echo ") {
                out.extend_from_slice(format!("{t}\n").as_bytes());
                Step::Status(0)
            } else {
                err.extend_from_slice(b"sh: not found\n");
                Step::Status(127)
            }
        }
    }
}

/// Run a script: lines; each line is commands joined by ` && ` / ` || `.
fn run_script(script: &str, out: &mut Vec<u8>, err: &mut Vec<u8>) -> Step {
    let mut cwd = HOME.to_owned();
    let mut status = 0;
    for line in script.split('\n') {
        let mut rest = line;
        let mut op: Option<&str> = None;
        loop {
            let (cmd, next_op, tail) = match (rest.find(" && "), rest.find(" || ")) {
                (Some(a), Some(o)) if a < o => (&rest[..a], Some("&&"), &rest[a + 4..]),
                (_, Some(o)) => (&rest[..o], Some("||"), &rest[o + 4..]),
                (Some(a), None) => (&rest[..a], Some("&&"), &rest[a + 4..]),
                (None, None) => (rest, None, ""),
            };
            let run = match op {
                None => true,
                Some("&&") => status == 0,
                _ => status != 0,
            };
            if run {
                match eval(cmd, &mut cwd, out, err) {
                    Step::Status(s) => status = s,
                    other => return other,
                }
            }
            match next_op {
                Some(o) => {
                    op = Some(o);
                    rest = tail;
                }
                None => break,
            }
        }
    }
    Step::Status(status)
}

async fn send_all(ch: &Channel<SMsg>, out: Vec<u8>, err: Vec<u8>) {
    for c in out.chunks(16 * 1024) {
        let _ = ch.data_bytes(c.to_vec()).await;
    }
    for c in err.chunks(16 * 1024) {
        let _ = ch.extended_data_bytes(1, c.to_vec()).await;
    }
}

async fn end(ch: &Channel<SMsg>, code: u32) {
    let _ = ch.exit_status(code).await;
    let _ = ch.eof().await;
    let _ = ch.close().await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Waiting {
    Sleep { ignore_int: bool },
    AfterExit,
}

async fn serve_channel(mut ch: Channel<SMsg>, log: Arc<ServerLog>, sftp_mode: SftpMode) {
    let mut waiting: Option<Waiting> = None;
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Exec { command, .. } => {
                let script = String::from_utf8_lossy(&command).into_owned();
                log.execs.lock().unwrap().push(script.clone());
                let (mut out, mut err) = (Vec::new(), Vec::new());
                match run_script(&script, &mut out, &mut err) {
                    Step::Status(code) | Step::Exit(code) => {
                        send_all(&ch, out, err).await;
                        end(&ch, code).await;
                        return;
                    }
                    Step::Sleep { ignore_int } => {
                        send_all(&ch, out, err).await;
                        waiting = Some(Waiting::Sleep { ignore_int });
                    }
                    Step::ExitThenWait => {
                        let _ = ch.exit_status(5).await;
                        let _ = ch.data_bytes(&b"done\n"[..]).await;
                        waiting = Some(Waiting::AfterExit);
                    }
                    Step::Drip => {
                        let mut w = ch.make_writer();
                        tokio::spawn(async move {
                            while w.write_all(b".").await.is_ok() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        });
                        waiting = Some(Waiting::Sleep { ignore_int: true });
                    }
                }
            }
            ChannelMsg::RequestSubsystem { name, .. } if name == "sftp" => {
                let sftp = FakeSftp {
                    dir_sent: false,
                    mode: sftp_mode,
                };
                russh_sftp::server::run(ch.into_stream(), sftp).await;
                return;
            }
            ChannelMsg::Signal { signal } => {
                log.signals.lock().unwrap().push(format!("{signal:?}"));
                match waiting {
                    Some(Waiting::Sleep { ignore_int: false }) => {
                        end(&ch, 130).await;
                        return;
                    }
                    Some(Waiting::AfterExit) => {
                        let _ = ch.eof().await;
                        let _ = ch.close().await;
                        return;
                    }
                    _ => {}
                }
            }
            ChannelMsg::Close => {
                log.closes.fetch_add(1, Ordering::SeqCst);
                return;
            }
            _ => {}
        }
    }
}

// --- fake SFTP tree: /var/log with app.log (50 lines), .hidden, archive/, current -> app.log

fn log_content() -> Vec<u8> {
    (1..=50)
        .map(|i| format!("line {i}\n"))
        .collect::<String>()
        .into_bytes()
}

fn attrs(mode: FileMode, size: u64) -> FileAttributes {
    let mut a = FileAttributes {
        size: Some(size),
        mtime: Some(1_700_000_000),
        permissions: Some(0o644),
        ..FileAttributes::empty()
    };
    a.set_type(mode);
    a
}

struct FakeSftp {
    dir_sent: bool,
    mode: SftpMode,
}

const ONE_MIB: u64 = 1024 * 1024;

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

impl russh_sftp::server::Handler for FakeSftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: std::collections::HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        if path != "/var/log" {
            return Err(StatusCode::NoSuchFile);
        }
        self.dir_sent = false;
        Ok(Handle {
            id,
            handle: SftpHandle::from("d1".to_owned()),
        })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, Self::Error> {
        match self.mode {
            SftpMode::EndlessDot => {
                return Ok(Name {
                    id,
                    files: (0..10)
                        .map(|_| File::new(".", attrs(FileMode::DIR, 0)))
                        .collect(),
                });
            }
            SftpMode::EmptyBatches => return Ok(Name { id, files: vec![] }),
            _ => {}
        }
        if self.dir_sent {
            return Err(StatusCode::Eof);
        }
        self.dir_sent = true;
        let len = log_content().len() as u64;
        Ok(Name {
            id,
            files: vec![
                File::new(".", attrs(FileMode::DIR, 0)),
                File::new("..", attrs(FileMode::DIR, 0)),
                File::new("app.log", attrs(FileMode::REG, len)),
                File::new(".hidden", attrs(FileMode::REG, 3)),
                File::new("archive", attrs(FileMode::DIR, 4096)),
                File::new("current", attrs(FileMode::LNK, 7)),
            ],
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if filename != LOG_PATH {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Handle {
            id,
            handle: SftpHandle::from("f1".to_owned()),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        if path != LOG_PATH {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(Attrs {
            id,
            attrs: attrs(FileMode::REG, log_content().len() as u64),
        })
    }

    async fn fstat(&mut self, id: u32, _handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let size = if self.mode == SftpMode::OneByteReads {
            ONE_MIB
        } else {
            log_content().len() as u64
        };
        Ok(Attrs {
            id,
            attrs: attrs(FileMode::REG, size),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        if self.mode == SftpMode::OneByteReads {
            if offset >= ONE_MIB {
                return Err(StatusCode::Eof);
            }
            return Ok(Data {
                id,
                data: vec![b'\n'],
            });
        }
        let c = log_content();
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= c.len() {
            return Err(StatusCode::Eof);
        }
        // Short reads on purpose (servers may return less than asked).
        let n = (len as usize).min(c.len() - off).min(100);
        Ok(Data {
            id,
            data: c[off..off + n].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(ok_status(id))
    }
}

// ---------------------------------------------------------------- client fixtures

fn ssh_spec(port: u16, auth: AuthMethod, key_id: Option<&str>) -> ProfileSpec {
    ProfileSpec {
        kind: RoomKind::Ssh,
        env_label: EnvLabel::Development,
        target: RoomTarget::Ssh(Endpoint::new(USER, "127.0.0.1", port).unwrap()),
        auth_method: auth,
        key_id: key_id.map(str::to_owned),
        read_only: false,
        registered_logs: vec![LOG_PATH.to_owned()],
        db_channel_binding: Default::default(),
        db_tls: None,
    }
}

fn registry(spec: ProfileSpec) -> (ProfileRegistry, String) {
    let mut reg = ProfileRegistry::new();
    let id = reg.create(spec).unwrap();
    (reg, id)
}

pub(crate) fn trusting(port: u16, seed: u8) -> Arc<MemoryHostKeyStore> {
    let store = Arc::new(MemoryHostKeyStore::new());
    store.trust(
        "127.0.0.1",
        port,
        HostKey::from_public_key(key(seed).public_key()),
    );
    store
}

fn pw(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

async fn password_session(port: u16) -> SshSession {
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let conn = Connector::new(trusting(port, 1))
        .connect(&target)
        .await
        .unwrap();
    conn.authenticate_password(&mut pw(PASSWORD)).await.unwrap()
}

async fn run(session: &SshSession, cmd: &str, limits: ExecLimits) -> Vec<ExecEvent> {
    let mut rc = session.exec(cmd, limits).await.unwrap();
    let mut evs = Vec::new();
    while let Some(ev) = rc.next_event().await {
        evs.push(ev);
    }
    evs
}

fn finished(evs: &[ExecEvent]) -> crate::exec::ExecResult {
    match evs.last() {
        Some(ExecEvent::Finished(r)) => r.clone(),
        other => panic!("no Finished event: {other:?}"),
    }
}

fn stdout_of(evs: &[ExecEvent]) -> Vec<u8> {
    evs.iter()
        .filter_map(|e| match e {
            ExecEvent::Output {
                stream: OutputStream::Stdout,
                data,
                ..
            } => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn encrypted_pem(k: &PrivateKey, cipher: Cipher) -> Zeroizing<String> {
    // bcrypt rounds kept low so the test is fast (registration accepts 1..=MAX_BCRYPT_ROUNDS).
    let kdf = Kdf::Bcrypt {
        salt: vec![7u8; 16],
        rounds: 2,
    };
    k.encrypt_with(cipher, kdf, 0x1234_5678, PASSPHRASE)
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap()
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn unknown_host_key_fails_before_any_auth() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let store = Arc::new(MemoryHostKeyStore::new());
    let connector = Connector::new(store.clone());
    let mut secret = pw(PASSWORD);
    let err = match connector.connect(&target).await {
        Err(e) => e,
        // A broken implementation that lets the handshake through: follow the API and see
        // whether the password reaches the server.
        Ok(conn) => match conn.authenticate_password(&mut secret).await {
            Ok(_) => RemoteError::Internal,
            Err(e) => e,
        },
    };
    let expected = HostKey::from_public_key(key(1).public_key());
    assert_eq!(err, RemoteError::HostKeyUnknown(expected.clone()));
    assert_eq!(err.code(), "hostkey.unknown");
    assert_eq!(log.auth_calls.load(Ordering::SeqCst), 0, "no auth request");
    assert!(log.passwords().is_empty(), "server never saw a password");
    assert_eq!(&*secret, PASSWORD, "secret not even read");
    // Recorded for the PC; trusted only after a PC approval of the full fingerprint.
    let pending = store.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].key, expected);
    assert!(!store.approve_pending("127.0.0.1", port, "SHA256:wrong"));
    assert!(store.approve_pending("127.0.0.1", port, &expected.fingerprint));
    let conn = connector.connect(&target).await.unwrap();
    assert_eq!(conn.host_key(), &expected);
    conn.authenticate_password(&mut secret).await.unwrap();
    assert_eq!(log.passwords(), vec![PASSWORD.to_owned()]);
}

#[tokio::test]
async fn changed_host_key_fails() {
    // Trusted: key 1. Server now presents key 2.
    let (port, log) = start_server(ServerOpts {
        host_key_seed: 2,
        ..Default::default()
    })
    .await;
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let store = trusting(port, 1);
    let r = Connector::new(store.clone()).connect(&target).await;
    let err = r.expect_err("changed key must fail");
    assert_eq!(
        err,
        RemoteError::HostKeyMismatch(HostKey::from_public_key(key(2).public_key()))
    );
    assert_eq!(err.code(), "hostkey.mismatch");
    assert!(store.pending().is_empty(), "a changed key is not queued");
    assert_eq!(log.auth_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn wrong_password_fails_and_buffers_are_wiped() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let connector = Connector::new(trusting(port, 1));
    let mut wrong = pw("not it");
    let err = connector
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut wrong)
        .await
        .unwrap_err();
    assert_eq!(err, RemoteError::AuthFailed);
    assert_eq!(err.code(), "auth.remote_failed");
    assert!(wrong.is_empty(), "wiped on failure");
    assert_eq!(
        log.passwords(),
        vec!["not it".to_owned()],
        "one attempt, no retry"
    );

    let mut right = pw(PASSWORD);
    connector
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut right)
        .await
        .unwrap();
    assert!(right.is_empty(), "wiped on success");

    // Method/profile mismatch and empty secrets: refused locally, still wiped.
    let mut s = pw(PASSWORD);
    let conn = connector.connect(&target).await.unwrap();
    let k = EncryptedKey::from_openssh("k1", encrypted_pem(&key(9), Cipher::Aes256Ctr).as_bytes())
        .unwrap();
    assert_eq!(
        conn.authenticate_key(&k, &mut s).await.unwrap_err(),
        RemoteError::ProfileMismatch
    );
    assert!(s.is_empty());
    let mut empty = pw("");
    let conn = connector.connect(&target).await.unwrap();
    assert_eq!(
        conn.authenticate_password(&mut empty).await.unwrap_err(),
        RemoteError::Invalid
    );
    assert_eq!(log.passwords().len(), 2);
}

#[tokio::test]
async fn encrypted_key_works_and_unencrypted_is_refused() {
    let client = key(5);
    let (port, log) = start_server(ServerOpts {
        client_key: Some(client.public_key().clone()),
        ..Default::default()
    })
    .await;

    // Registration rules.
    let plain = client.to_openssh(LineEnding::LF).unwrap();
    assert_eq!(
        EncryptedKey::from_openssh("k1", plain.as_bytes()).unwrap_err(),
        RemoteError::KeyNotEncrypted
    );
    assert_eq!(
        EncryptedKey::from_openssh("k1", b"not a key").unwrap_err(),
        RemoteError::KeyInvalid
    );
    assert_eq!(
        EncryptedKey::from_openssh("k1", encrypted_pem(&client, Cipher::Aes128Ctr).as_bytes())
            .unwrap_err(),
        RemoteError::KeyUnsupported
    );
    let gcm =
        EncryptedKey::from_openssh("k1", encrypted_pem(&client, Cipher::Aes256Gcm).as_bytes());
    assert!(gcm.is_ok(), "aes256-gcm accepted");
    let ek = EncryptedKey::from_openssh("k1", encrypted_pem(&client, Cipher::Aes256Ctr).as_bytes())
        .unwrap();
    assert_eq!(ek.metadata().algorithm, "ssh-ed25519");
    assert_eq!(
        ek.metadata().fingerprint,
        HostKey::from_public_key(client.public_key()).fingerprint
    );

    let (reg, id) = registry(ssh_spec(port, AuthMethod::Key, Some("k1")));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let connector = Connector::new(trusting(port, 1));

    // Wrong passphrase: fails locally, nothing reaches the server, buffer wiped.
    let mut bad = pw("wrong passphrase");
    let err = connector
        .connect(&target)
        .await
        .unwrap()
        .authenticate_key(&ek, &mut bad)
        .await
        .unwrap_err();
    assert_eq!(err, RemoteError::AuthFailed);
    assert!(bad.is_empty());
    assert_eq!(log.auth_calls.load(Ordering::SeqCst), 0);

    // Right passphrase: authenticates; russh drops the decrypted key once auth returns.
    let mut good = pw(PASSPHRASE);
    let mut weak: Weak<PrivateKey> = Weak::new();
    let session = connector
        .connect(&target)
        .await
        .unwrap()
        .authenticate_key_observed(&ek, &mut good, |k| weak = Arc::downgrade(k))
        .await
        .unwrap();
    assert!(good.is_empty(), "passphrase wiped");
    assert!(log.auth_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(weak.strong_count(), 0, "decrypted key released after auth");
    assert!(!session.is_closed());

    // A server that does not accept the key: auth fails, key released too.
    let other =
        EncryptedKey::from_openssh("k1", encrypted_pem(&key(6), Cipher::Aes256Ctr).as_bytes())
            .unwrap();
    let mut good = pw(PASSPHRASE);
    let mut weak: Weak<PrivateKey> = Weak::new();
    let err = connector
        .connect(&target)
        .await
        .unwrap()
        .authenticate_key_observed(&other, &mut good, |k| weak = Arc::downgrade(k))
        .await
        .unwrap_err();
    assert_eq!(err, RemoteError::AuthFailed);
    assert_eq!(weak.strong_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn key_decrypt_does_not_block_the_runtime() {
    // 200 rounds is the most registration accepts. The only worker is this thread, so a timer
    // task ticks during the decrypt only if the decrypt runs off it.
    let client = key(4);
    let kdf = Kdf::Bcrypt {
        salt: vec![7u8; 16],
        rounds: 200,
    };
    let pem = client
        .encrypt_with(Cipher::Aes256Ctr, kdf, 0x1234_5678, PASSPHRASE)
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap();
    let ek = EncryptedKey::from_openssh("k1", pem.as_bytes()).unwrap();
    let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t = ticks.clone();
    let timer = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            t.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut s = pw(PASSPHRASE);
    let k = ek.decrypt_blocking(&mut s).await.unwrap();
    timer.abort();
    assert!(s.is_empty(), "passphrase wiped");
    assert_eq!(k.public_key().key_data(), client.public_key().key_data());
    let n = ticks.load(Ordering::SeqCst);
    assert!(n >= 3, "timer starved during decrypt: {n} ticks");
}

#[tokio::test]
async fn exec_exit_code_output_limits_and_cut_marker() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let mut s = password_session(port).await;
    assert_eq!(
        s.exec("echo hi", ExecLimits::default()).await.unwrap_err(),
        RemoteError::CwdUnknown,
        "no exec before the shell probe"
    );
    assert_eq!(s.init_shell().await.unwrap(), HOME);

    let evs = run(&s, "exit 3", ExecLimits::default()).await;
    assert_eq!(finished(&evs).status, ExecStatus::Exited(3));
    assert_eq!(log.last_exec(), "cd -- '/home/test' || exit 97\nexit 3");

    let limits = ExecLimits {
        chunk_bytes: 1000,
        max_output_bytes: 2500,
        ..ExecLimits::default()
    };
    let evs = run(&s, "gen 10000 && gen-err 10", limits).await;
    let outputs: Vec<(OutputStream, u64, usize)> = evs
        .iter()
        .filter_map(|e| match e {
            ExecEvent::Output { stream, seq, data } => Some((*stream, *seq, data.len())),
            _ => None,
        })
        .collect();
    assert_eq!(
        outputs,
        vec![
            (OutputStream::Stdout, 0, 1000),
            (OutputStream::Stdout, 1, 1000),
            (OutputStream::Stdout, 2, 500),
        ],
        "chunked, capped at 2500 bytes in total"
    );
    let cuts: Vec<&ExecEvent> = evs
        .iter()
        .filter(|e| matches!(e, ExecEvent::Truncated { .. }))
        .collect();
    assert_eq!(
        cuts,
        vec![&ExecEvent::Truncated { kept_bytes: 2500 }],
        "cut marker once"
    );
    let r = finished(&evs);
    assert_eq!(r.status, ExecStatus::Exited(0));
    assert!(r.truncated);
    assert_eq!(r.output_bytes, 2500);
    assert_eq!(
        r.dropped_bytes,
        10_000 - 2500 + 10,
        "stdout rest + all of stderr"
    );

    // Under the limit: everything arrives, no cut marker; stderr is its own stream.
    let evs = run(&s, "gen 700 && gen-err 5 && exit 0", limits).await;
    assert_eq!(stdout_of(&evs).len(), 700);
    assert!(evs.iter().any(|e| matches!(
        e,
        ExecEvent::Output { stream: OutputStream::Stderr, data, .. } if data.len() == 5
    )));
    assert!(!finished(&evs).truncated);

    // Overflow far past the discard cap closes the channel: status unknown.
    let tiny = ExecLimits {
        chunk_bytes: 100,
        max_output_bytes: 100,
        max_discard_bytes: 1000,
        ..ExecLimits::default()
    };
    let r = finished(&run(&s, "gen 50000", tiny).await);
    assert_eq!(r.status, ExecStatus::Unknown);
    assert!(r.remote_may_survive);

    // NUL and oversize commands never leave the Bridge.
    assert_eq!(
        s.exec("echo a\0b", limits).await.unwrap_err(),
        RemoteError::Invalid
    );
    let big = "x".repeat(crate::exec::MAX_COMMAND_BYTES + 1);
    assert_eq!(
        s.exec(&big, limits).await.unwrap_err(),
        RemoteError::Invalid
    );
}

#[tokio::test]
async fn cwd_is_tracked_through_cd() {
    let (port, _log) = start_server(ServerOpts::default()).await;
    let mut s = password_session(port).await;
    s.init_shell().await.unwrap();
    assert_eq!(s.cwd(), CwdState::Verified(HOME.into()));

    let cd = parse_managed_cd("cd /var/log").unwrap();
    assert_eq!(s.change_dir(&cd).await.unwrap(), "/var/log");
    let evs = run(&s, "pwd -P", ExecLimits::default()).await;
    assert_eq!(
        stdout_of(&evs),
        b"/var/log\n",
        "next command runs in the new cwd"
    );

    let cd = parse_managed_cd("cd ../../tmp").unwrap();
    assert_eq!(s.change_dir(&cd).await.unwrap(), "/tmp");
    // pwd -P reports the physical path.
    let cd = CdTarget::Path("/srv/link".into());
    assert_eq!(s.change_dir(&cd).await.unwrap(), "/srv/real");
    // A failed cd leaves the cwd unchanged and verified.
    let cd = CdTarget::Path("/nope".into());
    assert_eq!(s.change_dir(&cd).await.unwrap_err(), RemoteError::CdFailed);
    assert_eq!(s.cwd(), CwdState::Verified("/srv/real".into()));
    // A cd inside a compound command lasts for that command only.
    assert_eq!(parse_managed_cd("cd /var && pwd -P"), None);
    let evs = run(&s, "cd -- '/var' && pwd -P", ExecLimits::default()).await;
    assert_eq!(stdout_of(&evs), b"/var\n");
    assert_eq!(s.cwd(), CwdState::Verified("/srv/real".into()));
    // Exit 97 (wrapper cd failed, or the user's own exit 97): cwd becomes stale.
    let r = finished(&run(&s, "exit 97", ExecLimits::default()).await);
    assert!(r.cwd_missing);
    assert_eq!(s.cwd(), CwdState::Stale("/srv/real".into()));
    assert_eq!(
        s.exec("true", ExecLimits::default()).await.unwrap_err(),
        RemoteError::CwdUnknown
    );
    assert_eq!(s.refresh_cwd().await.unwrap(), "/srv/real");
    assert_eq!(s.change_dir(&CdTarget::Home).await.unwrap(), HOME);
}

#[tokio::test]
async fn cancel_is_reported_honestly_and_busy_is_enforced() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let mut s = password_session(port).await;
    s.init_shell().await.unwrap();
    let limits = ExecLimits {
        cancel_grace: Duration::from_millis(300),
        ..ExecLimits::default()
    };

    let mut rc = s.exec("sleep-forever", limits).await.unwrap();
    assert_eq!(
        s.exec("true", limits).await.err(),
        Some(RemoteError::Busy),
        "one command at a time"
    );
    rc.cancel_handle().cancel();
    let mut last = None;
    while let Some(ev) = rc.next_event().await {
        last = Some(ev);
    }
    let Some(ExecEvent::Finished(r)) = last else {
        panic!("no result")
    };
    assert_eq!(r.status, ExecStatus::Cancelled);
    assert!(r.remote_may_survive);
    assert_eq!(log.signals.lock().unwrap().as_slice(), ["INT"]);
    drop(rc);

    // The server ignores the signal: after the grace period the channel is closed and the
    // outcome is unknown, never "cancelled".
    let mut rc = s.exec("ignore-int", limits).await.unwrap();
    let h = rc.cancel_handle();
    h.cancel();
    let mut last = None;
    while let Some(ev) = rc.next_event().await {
        last = Some(ev);
    }
    let Some(ExecEvent::Finished(r)) = last else {
        panic!("no result")
    };
    assert_eq!(r.status, ExecStatus::Unknown);
    assert!(r.remote_may_survive);
    drop(rc);
    assert!(s.exec("true", limits).await.is_ok(), "busy flag released");

    // An abandoned command (dropped without waiting) still closes its channel.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = log.closes.load(Ordering::SeqCst);
    let rc = s.exec("sleep-forever", limits).await.unwrap();
    drop(rc);
    for _ in 0..50 {
        if log.closes.load(Ordering::SeqCst) > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        log.closes.load(Ordering::SeqCst) > before,
        "dropped command closed its channel"
    );
}

#[tokio::test]
async fn sftp_list_and_registered_log_tail() {
    let (port, _log) = start_server(ServerOpts::default()).await;
    let s = password_session(port).await;
    let sftp = s.sftp().await.unwrap();

    let l = sftp.list_dir("/var/log", 2000).await.unwrap();
    assert!(!l.truncated);
    let got: Vec<(&str, EntryKind, bool, Option<u64>)> = l
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.hidden, e.size))
        .collect();
    let len = log_content().len() as u64;
    assert_eq!(
        got,
        vec![
            ("app.log", EntryKind::File, false, Some(len)),
            (".hidden", EntryKind::File, true, Some(3)),
            ("archive", EntryKind::Dir, false, Some(4096)),
            ("current", EntryKind::Symlink, false, Some(7)),
        ]
    );
    assert!(l.entries.iter().all(|e| e.mtime == Some(1_700_000_000)));
    let l = sftp.list_dir("/var/log", 2).await.unwrap();
    assert_eq!(l.entries.len(), 2);
    assert!(l.truncated);
    assert_eq!(
        sftp.list_dir("/nope", 10).await.unwrap_err(),
        RemoteError::Sftp
    );
    assert_eq!(
        sftp.list_dir("var/log", 10).await.unwrap_err(),
        RemoteError::Invalid
    );

    let t = sftp.tail_log(LOG_PATH, 3, 1 << 20).await.unwrap();
    assert_eq!(t.lines, vec!["line 48", "line 49", "line 50"]);
    assert!(!t.truncated);
    assert_eq!(t.file_size, len);
    // Byte cap smaller than the wanted lines: partial first line dropped, marked truncated.
    let t = sftp.tail_log(LOG_PATH, 10, 20).await.unwrap();
    assert_eq!(t.lines, vec!["line 49", "line 50"]);
    assert!(t.truncated);
    assert_eq!(
        sftp.tail_log("/etc/shadow", 3, 1024).await.unwrap_err(),
        RemoteError::NotRegistered
    );

    // Live follow: only a registered log, refused before anything is sent; a registered one
    // opens and starts at its end (the fake file does not grow: nothing new).
    assert_eq!(
        s.sftp()
            .await
            .unwrap()
            .follow_log("/etc/shadow")
            .await
            .unwrap_err(),
        RemoteError::NotRegistered
    );
    let io = sftp.follow_log(LOG_PATH).await.unwrap();
    let mut f = crate::follow::LogFollower::start(Box::new(io))
        .await
        .unwrap();
    assert_eq!(f.offset(), len);
    assert!(f.poll().await.unwrap().is_empty());
}

#[tokio::test]
async fn tunnel_carries_bytes_to_local_echo_server() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let echo = start_echo().await;
    let spec = ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new("ro", "127.0.0.1", echo).unwrap(),
            database: "shop".into(),
            tunnel: Some(Tunnel {
                endpoint: Endpoint::new(USER, "127.0.0.1", port).unwrap(),
                auth_method: AuthMethod::Password,
                key_id: None,
            }),
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let (reg, id) = registry(spec);
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let s = Connector::new(trusting(port, 1))
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut pw(PASSWORD))
        .await
        .unwrap();
    let mut t = s.open_tunnel().await.unwrap();
    t.write_all(b"ping through ssh").await.unwrap();
    let mut buf = [0u8; 16];
    t.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping through ssh");
    assert_eq!(
        log.tunnels.lock().unwrap().as_slice(),
        [format!("127.0.0.1:{echo}")],
        "destination comes from the profile"
    );
    // A tunnel-only session has no shell or SFTP.
    assert_eq!(
        s.exec("true", ExecLimits::default()).await.err(),
        Some(RemoteError::ProfileMismatch)
    );
    assert!(matches!(s.sftp().await, Err(RemoteError::ProfileMismatch)));

    // A DB profile without an SSH hop has no SSH target.
    let mut reg2 = ProfileRegistry::new();
    let mut direct = reg.get(&id).unwrap().spec().clone();
    if let RoomTarget::Db { tunnel, .. } = &mut direct.target {
        *tunnel = None;
    }
    let id2 = reg2.create(direct).unwrap();
    assert_eq!(
        SshTarget::from_registry(&reg2, &id2).unwrap_err(),
        RemoteError::ProfileMismatch
    );
}

#[tokio::test]
async fn forwarding_refused_cleanly() {
    let (port, _log) = start_server(ServerOpts {
        forwarding: false,
        ..Default::default()
    })
    .await;
    let spec = ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new("ro", "127.0.0.1", 3306).unwrap(),
            database: "shop".into(),
            tunnel: Some(Tunnel {
                endpoint: Endpoint::new(USER, "127.0.0.1", port).unwrap(),
                auth_method: AuthMethod::Password,
                key_id: None,
            }),
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let (reg, id) = registry(spec);
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let s = Connector::new(trusting(port, 1))
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut pw(PASSWORD))
        .await
        .unwrap();
    let err = s.open_tunnel().await.err().unwrap();
    assert_eq!(err, RemoteError::TunnelDenied(TunnelRefusal::Prohibited));
    assert_eq!(err.code(), "tunnel.denied");
    assert!(!s.is_closed(), "the SSH session survives a refused channel");
    // A shell profile cannot open a tunnel at all.
    let shell = password_session(port).await;
    assert!(matches!(
        shell.open_tunnel().await,
        Err(RemoteError::ProfileMismatch)
    ));
}

struct FixedResolver(Vec<std::net::SocketAddr>);

impl Resolver for FixedResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let v = self.0.clone();
        Box::pin(async move { Ok(v) })
    }
}

#[tokio::test]
async fn forbidden_resolved_address_refused_before_tcp() {
    let (port, log) = start_server(ServerOpts::default()).await;
    // The profile names a host; its resolution includes a metadata address.
    let mut spec = ssh_spec(port, AuthMethod::Password, None);
    spec.target = RoomTarget::Ssh(Endpoint::new(USER, "build.lan", port).unwrap());
    let (reg, id) = registry(spec);
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let store = Arc::new(MemoryHostKeyStore::new());
    store.trust(
        "build.lan",
        port,
        HostKey::from_public_key(key(1).public_key()),
    );
    let good: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for bad in [
        "169.254.169.254:22",
        "[fe80::1]:22",
        "[::ffff:169.254.169.254]:22",
    ] {
        let r = Connector::new(store.clone())
            .with_resolver(Arc::new(FixedResolver(vec![good, bad.parse().unwrap()])))
            .connect(&target)
            .await;
        assert_eq!(r.err(), Some(RemoteError::ForbiddenTarget), "{bad}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        log.connections.load(Ordering::SeqCst),
        0,
        "no TCP connection"
    );
    // Same name resolving only to the allowed address connects.
    Connector::new(store)
        .with_resolver(Arc::new(FixedResolver(vec![good])))
        .connect(&target)
        .await
        .unwrap();
    // Disabled profiles are gone for the adapter.
    let mut reg = reg;
    reg.disable(&id).unwrap();
    assert_eq!(
        SshTarget::from_registry(&reg, &id).unwrap_err(),
        RemoteError::ProfileNotFound
    );
}

#[tokio::test]
async fn keyboard_interactive_simple_flow() {
    let (port, _log) = start_server(ServerOpts::default()).await;
    let (reg, id) = registry(ssh_spec(port, AuthMethod::KeyboardInteractive, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let connector = Connector::new(trusting(port, 1));
    let step = connector
        .connect(&target)
        .await
        .unwrap()
        .start_keyboard_interactive()
        .await
        .unwrap();
    let KbdStep::Prompts { pending, prompts } = step else {
        panic!("expected prompts")
    };
    assert_eq!(prompts.len(), 1);
    assert!(!prompts[0].echo);
    let mut answers = [pw("123456")];
    let step = pending.respond(&mut answers).await.unwrap();
    assert!(matches!(step, KbdStep::Authenticated(_)));
    assert!(answers[0].is_empty(), "answer buffer wiped");

    let KbdStep::Prompts { pending, .. } = connector
        .connect(&target)
        .await
        .unwrap()
        .start_keyboard_interactive()
        .await
        .unwrap()
    else {
        panic!("expected prompts")
    };
    let mut wrong = [pw("000000")];
    assert!(matches!(
        pending.respond(&mut wrong).await,
        Err(RemoteError::AuthFailed)
    ));
}

#[test]
fn error_codes_are_static_and_mapped() {
    let k = HostKey {
        algorithm: "ssh-ed25519".into(),
        fingerprint: "SHA256:x".into(),
    };
    assert_eq!(
        RemoteError::HostKeyUnknown(k.clone()).to_string(),
        "host key unknown"
    );
    assert_eq!(
        RemoteError::ForbiddenTarget.code(),
        "profile.forbidden_target"
    );
    assert_eq!(RemoteError::Busy.code(), "room.busy");
    assert_eq!(RemoteError::ProfileNotFound.code(), "profile.not_found");
    assert_eq!(
        RemoteError::NotRegistered.room_error(),
        Some(bridge_rooms::RoomError::PermDenied)
    );
    assert_eq!(RemoteError::HostKeyMismatch(k).room_error(), None);
}

// ---------------------------------------------------------------- hostile-server bounds

/// Run a test body under a hard limit, so a missing bound fails instead of hanging.
async fn bounded<F: std::future::Future<Output = ()>>(what: &str, f: F) {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .unwrap_or_else(|_| panic!("{what}: did not finish in 20 s"));
}

fn short_opts() -> ConnectOptions {
    ConnectOptions {
        channel_timeout: Duration::from_millis(300),
        probe_timeout: Duration::from_millis(600),
        ..ConnectOptions::default()
    }
}

async fn session_with(port: u16, opts: ConnectOptions) -> SshSession {
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    Connector::new(trusting(port, 1))
        .with_options(opts)
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut pw(PASSWORD))
        .await
        .unwrap()
}

async fn tunnel_session(port: u16, dest_port: u16, opts: ConnectOptions) -> SshSession {
    let spec = ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new("ro", "127.0.0.1", dest_port).unwrap(),
            database: "shop".into(),
            tunnel: Some(Tunnel {
                endpoint: Endpoint::new(USER, "127.0.0.1", port).unwrap(),
                auth_method: AuthMethod::Password,
                key_id: None,
            }),
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let (reg, id) = registry(spec);
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    Connector::new(trusting(port, 1))
        .with_options(opts)
        .connect(&target)
        .await
        .unwrap()
        .authenticate_password(&mut pw(PASSWORD))
        .await
        .unwrap()
}

#[tokio::test]
async fn channel_never_confirmed_times_out_and_frees_busy_and_slots() {
    bounded("unconfirmed channel", async {
        let (port, _log) = start_server(ServerOpts {
            confirm_channels: false,
            ..Default::default()
        })
        .await;
        let mut s = session_with(port, short_opts()).await;
        // More attempts than channel slots: each one frees its slot and the busy flag.
        for _ in 0..ConnectOptions::default().max_channels + 2 {
            assert_eq!(s.init_shell().await.unwrap_err(), RemoteError::Unreachable);
        }
        assert_eq!(s.cwd(), CwdState::Unknown);
        assert!(matches!(s.sftp().await, Err(RemoteError::Unreachable)));
        assert!(!s.is_closed());

        let t = tunnel_session(port, 3306, short_opts()).await;
        assert!(matches!(
            t.open_tunnel().await,
            Err(RemoteError::Unreachable)
        ));
    })
    .await;
}

#[tokio::test]
async fn channel_cap_per_session() {
    bounded("channel cap", async {
        let (port, _log) = start_server(ServerOpts::default()).await;
        let opts = ConnectOptions {
            max_channels: 2,
            ..ConnectOptions::default()
        };
        let s = session_with(port, opts).await;
        let a = s.sftp().await.unwrap();
        let b = s.sftp().await.unwrap();
        assert!(matches!(s.sftp().await, Err(RemoteError::Busy)));
        drop(a);
        let _c = s.sftp().await.unwrap();
        drop(b);
    })
    .await;
}

#[tokio::test]
async fn probe_that_never_ends_times_out_releases_busy_and_marks_cwd_stale() {
    bounded("probe that never ends", async {
        let (port, log) = start_server(ServerOpts::default()).await;
        let mut s = session_with(port, short_opts()).await;
        s.init_shell().await.unwrap();
        let before = log.closes.load(Ordering::SeqCst);
        let hang = CdTarget::Path("/srv/hang".into());
        assert_eq!(
            s.change_dir(&hang).await.unwrap_err(),
            RemoteError::Unreachable
        );
        assert_eq!(s.cwd(), CwdState::Stale(HOME.into()));
        // Busy was released: the next probe runs and re-verifies.
        assert_eq!(s.refresh_cwd().await.unwrap(), HOME);
        for _ in 0..50 {
            if log.closes.load(Ordering::SeqCst) > before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            log.closes.load(Ordering::SeqCst) > before,
            "probe channel closed"
        );
    })
    .await;
}

#[tokio::test]
async fn exec_idle_and_total_limits_end_as_unknown() {
    bounded("exec limits", async {
        let (port, _log) = start_server(ServerOpts::default()).await;
        let mut s = password_session(port).await;
        s.init_shell().await.unwrap();
        let limits = ExecLimits {
            idle_timeout: Duration::from_millis(300),
            ..ExecLimits::default()
        };
        let mut rc = s.exec("sleep-forever", limits).await.unwrap();
        let mut last = None;
        while let Some(ev) = rc.next_event().await {
            last = Some(ev);
        }
        let Some(ExecEvent::Finished(r)) = last else {
            panic!("no result")
        };
        assert_eq!(r.status, ExecStatus::Unknown);
        assert!(r.remote_may_survive);
        // Busy is free as soon as the command finished, even before it is dropped.
        assert!(s.exec("true", limits).await.is_ok());
        drop(rc);

        // Output keeps coming, so only the total limit ends it.
        let limits = ExecLimits {
            idle_timeout: Duration::from_millis(400),
            max_duration: Duration::from_millis(700),
            ..ExecLimits::default()
        };
        let t0 = tokio::time::Instant::now();
        let r = finished(&run(&s, "drip", limits).await);
        assert!(t0.elapsed() >= Duration::from_millis(700));
        assert_eq!(r.status, ExecStatus::Unknown);
        assert!(r.remote_may_survive);
        assert!(r.output_bytes > 0);
    })
    .await;
}

#[tokio::test]
async fn exit_reported_before_cancel_is_the_real_status() {
    bounded("exit before cancel", async {
        let (port, log) = start_server(ServerOpts::default()).await;
        let mut s = password_session(port).await;
        s.init_shell().await.unwrap();
        let mut rc = s
            .exec("exit-then-wait", ExecLimits::default())
            .await
            .unwrap();
        // The output follows the exit report, so the exit has been seen once it arrives.
        let first = rc.next_event().await.unwrap();
        assert!(matches!(first, ExecEvent::Output { .. }), "{first:?}");
        rc.cancel_handle().cancel();
        let mut last = None;
        while let Some(ev) = rc.next_event().await {
            last = Some(ev);
        }
        let Some(ExecEvent::Finished(r)) = last else {
            panic!("no result")
        };
        assert_eq!(r.status, ExecStatus::Exited(5), "not masked as Cancelled");
        assert!(!r.remote_may_survive);
        assert_eq!(log.signals.lock().unwrap().as_slice(), ["INT"]);
    })
    .await;
}

#[tokio::test]
async fn probe_forgeries_are_refused() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let mut s = password_session(port).await;
    s.init_shell().await.unwrap();
    // pwd -P prints a path with newlines whose last two lines look like marker + "/etc".
    let evil = CdTarget::Path("/srv/evil".into());
    assert_eq!(
        s.change_dir(&evil).await.unwrap_err(),
        RemoteError::CdFailed
    );
    assert_eq!(s.cwd(), CwdState::Verified(HOME.into()));
    // An rc-file `cd` that prints a marker of the old fixed form and exits 0.
    let trap = CdTarget::Path("/srv/trap".into());
    assert_eq!(
        s.change_dir(&trap).await.unwrap_err(),
        RemoteError::CdFailed
    );
    assert_eq!(s.cwd(), CwdState::Verified(HOME.into()));
    // Every probe uses its own marker.
    let execs = log.execs.lock().unwrap().clone();
    let markers: Vec<&str> = execs
        .iter()
        .filter_map(|e| e.split(" && ").find(|p| p.starts_with("printf")))
        .collect();
    assert_eq!(markers.len(), 3);
    assert_ne!(markers[0], markers[1]);
    assert_ne!(markers[1], markers[2]);
}

#[tokio::test]
async fn sftp_readdir_loops_are_capped() {
    bounded("readdir loops", async {
        for mode in [SftpMode::EndlessDot, SftpMode::EmptyBatches] {
            let (port, _log) = start_server(ServerOpts {
                sftp_mode: mode,
                ..Default::default()
            })
            .await;
            let s = password_session(port).await;
            let mut sftp = s.sftp().await.unwrap();
            // Long enough that only the caps (Sftp), not the deadline (Unreachable), stop it.
            sftp.list_deadline = Duration::from_secs(10);
            assert_eq!(
                sftp.list_dir("/var/log", 2000).await.unwrap_err(),
                RemoteError::Sftp,
                "{mode:?}"
            );
            // The deadline alone also ends it.
            sftp.list_deadline = Duration::from_millis(1);
            let e = sftp.list_dir("/var/log", 2000).await.unwrap_err();
            assert!(
                matches!(e, RemoteError::Unreachable | RemoteError::Sftp),
                "{e:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn sftp_one_byte_reads_fail_fast() {
    bounded("1-byte reads", async {
        let (port, _log) = start_server(ServerOpts {
            sftp_mode: SftpMode::OneByteReads,
            ..Default::default()
        })
        .await;
        let s = password_session(port).await;
        let mut sftp = s.sftp().await.unwrap();
        sftp.tail_deadline = Duration::from_secs(10);
        assert_eq!(
            sftp.tail_log(LOG_PATH, 1000, 1 << 20).await.unwrap_err(),
            RemoteError::Sftp
        );
    })
    .await;
}

#[tokio::test]
async fn host_key_pending_queue_full_is_reported() {
    let (port, log) = start_server(ServerOpts::default()).await;
    let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
    let target = SshTarget::from_registry(&reg, &id).unwrap();
    let store = Arc::new(MemoryHostKeyStore::new());
    let other = HostKey::from_public_key(key(9).public_key());
    for i in 0..crate::hostkey::MAX_PENDING_HOST_KEYS {
        assert!(store.record_pending(&format!("other{i}"), 22, &other));
    }
    let err = Connector::new(store.clone())
        .connect(&target)
        .await
        .unwrap_err();
    let expected = HostKey::from_public_key(key(1).public_key());
    assert_eq!(err, RemoteError::HostKeyPendingFull(expected));
    assert_eq!(err.code(), "hostkey.pending_full");
    assert!(store.pending().iter().all(|p| p.port != port));
    assert_eq!(log.auth_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn server_initiated_channels_are_refused() {
    bounded("server-initiated channels", async {
        let (port, log) = start_server(ServerOpts::default()).await;
        let mut s = password_session(port).await;
        s.init_shell().await.unwrap();
        let r = finished(&run(&s, "open-back", ExecLimits::default()).await);
        assert_eq!(r.status, ExecStatus::Exited(0));
        for _ in 0..200 {
            if log.back_opens.lock().unwrap().len() == 7 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let opens = log.back_opens.lock().unwrap().clone();
        assert_eq!(
            opens,
            vec![false; 7],
            "every server-initiated channel refused"
        );
        assert!(!s.is_closed());
        assert_eq!(s.refresh_cwd().await.unwrap(), HOME);
    })
    .await;
}

#[tokio::test]
async fn handshake_timeout_kills_the_connection_task() {
    bounded("handshake kill", async {
        // A "server" that sends its banner and then never answers the key exchange.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"SSH-2.0-stall\r\n").await.unwrap();
            let mut buf = [0u8; 4096];
            // Read until the client side goes away.
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = tx.send(());
        });
        let (reg, id) = registry(ssh_spec(port, AuthMethod::Password, None));
        let target = SshTarget::from_registry(&reg, &id).unwrap();
        let opts = ConnectOptions {
            handshake_timeout: Duration::from_millis(300),
            ..ConnectOptions::default()
        };
        let err = Connector::new(trusting(port, 1))
            .with_options(opts)
            .connect(&target)
            .await
            .unwrap_err();
        assert_eq!(err, RemoteError::Unreachable);
        tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("socket still open: russh task left running")
            .unwrap();
    })
    .await;
}

#[test]
fn debug_output_never_shows_remote_text() {
    use crate::sftp::{DirEntry, DirListing, LogTail};
    use crate::ssh::KbdPrompt;
    let ev = ExecEvent::Output {
        stream: OutputStream::Stdout,
        seq: 0,
        data: b"SECRET-OUT".to_vec(),
    };
    let entry = DirEntry {
        name: "SECRET-NAME".into(),
        kind: EntryKind::File,
        size: Some(1),
        mtime: None,
        hidden: false,
    };
    let listing = DirListing {
        path: "/var/log".into(),
        entries: vec![entry.clone()],
        truncated: false,
    };
    let tail = LogTail {
        path: LOG_PATH.into(),
        lines: vec!["SECRET-LINE".into()],
        truncated: false,
        file_size: 12,
    };
    let prompt = KbdPrompt {
        prompt: "SECRET-PROMPT".into(),
        echo: false,
    };
    for s in [
        format!("{ev:?}"),
        format!("{ev:#?}"),
        format!("{entry:?}"),
        format!("{listing:#?}"),
        format!("{tail:?}"),
        format!("{prompt:?}"),
    ] {
        assert!(!s.contains("SECRET"), "{s}");
    }
    assert!(format!("{ev:?}").contains("len: 10"));
}

/// `pem` with the bcrypt round count of its KDF options replaced (the ciphertext is untouched,
/// so only registration can be checked with it).
fn with_rounds(pem: &str, rounds: u32) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut raw = b64.decode(body).unwrap();
    // `encrypted_pem`: a 16-byte salt of 7s, then the round count (2), big-endian.
    let mut needle = vec![7u8; 16];
    needle.extend_from_slice(&2u32.to_be_bytes());
    let at = raw.windows(needle.len()).position(|w| w == needle).unwrap() + 16;
    raw[at..at + 4].copy_from_slice(&rounds.to_be_bytes());
    let text = b64.encode(raw);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        lines.join("\n")
    )
}

/// A key file is one PEM block and nothing else, and its bcrypt round count is bounded.
#[test]
fn key_file_trailing_data_and_huge_rounds_are_refused() {
    use crate::secret::MAX_BCRYPT_ROUNDS;
    let pem = encrypted_pem(&key(4), Cipher::Aes256Ctr);
    assert!(EncryptedKey::from_openssh("k1", pem.as_bytes()).is_ok());
    let crlf = pem.replace('\n', "\r\n");
    assert!(
        EncryptedKey::from_openssh("k1", crlf.as_bytes()).is_ok(),
        "CRLF line ends"
    );
    for extra in [
        format!("{}trailing data\n", pem.as_str()),
        format!("{}{}", pem.as_str(), pem.as_str()),
        format!("junk\n{}", pem.as_str()),
    ] {
        assert_eq!(
            EncryptedKey::from_openssh("k1", extra.as_bytes()).unwrap_err(),
            RemoteError::KeyInvalid
        );
    }
    assert_eq!(
        with_rounds(&pem, 2),
        *pem,
        "the helper rebuilds the same file"
    );
    assert!(
        EncryptedKey::from_openssh("k1", with_rounds(&pem, MAX_BCRYPT_ROUNDS).as_bytes()).is_ok()
    );
    for rounds in [0, MAX_BCRYPT_ROUNDS + 1, 1_000_000, u32::MAX] {
        assert_eq!(
            EncryptedKey::from_openssh("k1", with_rounds(&pem, rounds).as_bytes()).unwrap_err(),
            RemoteError::KeyUnsupported,
            "{rounds} rounds"
        );
    }
}
