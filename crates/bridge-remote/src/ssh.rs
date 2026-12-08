//! SSH connection, host-key check and authentication (design §3.3, request §2, §2A).
//!
//! Order is enforced by types:
//! 1. [`Connector::connect`] resolves the profile's host, re-checks every address, opens TCP
//!    and runs the SSH key exchange. The server key is checked **inside** the key exchange
//!    (`check_server_key`); an unknown or changed key aborts the handshake, so no
//!    authentication request can exist yet and no secret has been asked for or touched.
//! 2. Only a trusted key yields an [`SshConnection`]. Its `authenticate_*` methods consume it:
//!    one attempt per connection, no retry with the same secret, no reconnect.
//! 3. Success yields an [`SshSession`] (exec, SFTP or tunnel, depending on the profile).
//!
//! No agent, no agent forwarding, no X11, no remote port forwarding: every channel the server
//! tries to open towards us is rejected.

use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bridge_rooms::room::AuthMethod;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure, Preferred};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::chan::ChannelSlot;
use crate::error::RemoteError;
use crate::exec::{CwdState, ShellState};
use crate::hostkey::{HostKey, HostKeyStore, HostKeyVerdict};
use crate::secret::{EncryptedKey, MAX_SECRET_BYTES, check_secret, wipe};
use crate::target::{Resolver, SshTarget, SystemResolver, check_resolved};

/// Keyboard-interactive bounds.
pub const MAX_KBD_ROUNDS: u8 = 8;
pub const MAX_KBD_PROMPTS: usize = 8;
pub const MAX_KBD_PROMPT_BYTES: usize = 512;

/// Time limits and the channel cap of one connection. Every network wait of this crate is
/// bounded by one of these (or by the exec/SFTP limits in their modules), so a server that
/// stops answering never holds the session's busy flag or a channel slot forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectOptions {
    pub resolve_timeout: Duration,
    pub connect_timeout: Duration,
    /// SSH banner exchange plus key exchange. On expiry the russh connection task is killed
    /// (its socket fails), not left running detached.
    pub handshake_timeout: Duration,
    /// One authentication round trip.
    pub auth_timeout: Duration,
    /// Keepalive probes (not reconnects). `None` disables them.
    pub keepalive_interval: Option<Duration>,
    /// Channel open confirmation, and the exec / subsystem request on a new channel.
    /// Default 15 s.
    pub channel_timeout: Duration,
    /// Whole shell probe (`init_shell`, `change_dir`, `refresh_cwd`): channel, command and
    /// output. On expiry the probe channel is closed, busy is released and the cwd becomes
    /// stale. Default 20 s.
    pub probe_timeout: Duration,
    /// Channels open at once on one session (commands, SFTP clients, tunnels). Past it,
    /// opening another is [`RemoteError::Busy`]. Default 8.
    pub max_channels: usize,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            resolve_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(20),
            auth_timeout: Duration::from_secs(30),
            keepalive_interval: Some(Duration::from_secs(30)),
            channel_timeout: Duration::from_secs(15),
            probe_timeout: Duration::from_secs(20),
            max_channels: 8,
        }
    }
}

#[derive(Debug, Clone)]
enum Seen {
    Trusted(HostKey),
    Unknown(HostKey),
    /// Unknown, and the pending queue had no room for it.
    PendingFull(HostKey),
    Mismatch(HostKey),
    Unsupported,
}

/// Host-key algorithms to offer: when keys are pinned for this endpoint, only their
/// algorithms (in russh's default order), so a server holding several host keys presents the
/// pinned one instead of a false mismatch. RSA keys pin as `ssh-rsa`; all RSA signature
/// variants are offered for them. `None` (nothing pinned, or nothing we know): russh default.
fn preferred_host_key_algorithms(trusted: &[HostKey]) -> Option<Vec<Algorithm>> {
    let pinned: Vec<Algorithm> = trusted
        .iter()
        .filter_map(|k| Algorithm::new(&k.algorithm).ok())
        .collect();
    let list: Vec<Algorithm> = Preferred::DEFAULT
        .key
        .iter()
        .filter(|a| {
            pinned.iter().any(|p| {
                p == *a
                    || (matches!(p, Algorithm::Rsa { .. }) && matches!(a, Algorithm::Rsa { .. }))
            })
        })
        .cloned()
        .collect();
    (!list.is_empty()).then_some(list)
}

#[derive(Default)]
struct KillState {
    killed: AtomicBool,
    wakers: Mutex<[Option<Waker>; 2]>,
}

impl KillState {
    fn kill(&self) {
        self.killed.store(true, Ordering::Release);
        if let Ok(mut w) = self.wakers.lock() {
            for w in w.iter_mut().filter_map(Option::take) {
                w.wake();
            }
        }
    }

    /// Register the task for wake-up on kill, then report whether the stream is dead.
    fn check(&self, slot: usize, cx: &Context<'_>) -> io::Result<()> {
        if let Ok(mut w) = self.wakers.lock()
            && let Some(s) = w.get_mut(slot)
        {
            *s = Some(cx.waker().clone());
        }
        if self.killed.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        Ok(())
    }
}

/// The TCP stream handed to russh. russh runs the connection in a task it spawns itself, so
/// dropping the handshake future does not stop it; killing this stream makes every read and
/// write fail, which ends that task and closes the socket.
struct KillableStream {
    inner: TcpStream,
    state: Arc<KillState>,
}

impl AsyncRead for KillableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.state.check(0, cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for KillableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.check(1, cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.check(1, cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    store: Arc<dyn HostKeyStore>,
    seen: Arc<Mutex<Option<Seen>>>,
}

impl ClientHandler {
    fn verdict(&self, key: &PublicKeyOrCertificate) -> Seen {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Seen::Unsupported;
        };
        let hk = HostKey::from_public_key(key);
        match self.store.check(&self.host, self.port, &hk) {
            HostKeyVerdict::Trusted => Seen::Trusted(hk),
            HostKeyVerdict::Unknown => {
                if self.store.record_pending(&self.host, self.port, &hk) {
                    Seen::Unknown(hk)
                } else {
                    Seen::PendingFull(hk)
                }
            }
            HostKeyVerdict::Mismatch => Seen::Mismatch(hk),
        }
    }
}

async fn refuse(reply: client::ChannelOpenHandle) {
    reply
        .reject(ChannelOpenFailure::AdministrativelyProhibited)
        .await;
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let seen = self.verdict(key);
        let ok = matches!(seen, Seen::Trusted(_));
        if let Ok(mut g) = self.seen.lock() {
            *g = Some(seen);
        } else {
            return Ok(false);
        }
        Ok(ok)
    }

    async fn auth_banner(
        &mut self,
        _banner: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // Remote text: neither logged nor shown.
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        refuse(reply).await;
        Ok(())
    }
}

/// Opens SSH connections to profile targets, checking host keys against a PC-filled store.
#[derive(Clone)]
pub struct Connector {
    host_keys: Arc<dyn HostKeyStore>,
    resolver: Arc<dyn Resolver>,
    opts: ConnectOptions,
}

impl Connector {
    pub fn new(host_keys: Arc<dyn HostKeyStore>) -> Self {
        Self {
            host_keys,
            resolver: Arc::new(SystemResolver),
            opts: ConnectOptions::default(),
        }
    }

    /// Replace name resolution (tests). The answer is still checked with `is_forbidden_ip`.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_options(mut self, opts: ConnectOptions) -> Self {
        self.opts = opts;
        self
    }

    /// Resolve, check every address, connect, and verify the server host key. Needs no secret.
    /// `hostkey.unknown` records the key for PC approval; `hostkey.mismatch` changes nothing.
    pub async fn connect(&self, target: &SshTarget) -> Result<SshConnection, RemoteError> {
        let ep = target.endpoint();
        let addrs = tokio::time::timeout(
            self.opts.resolve_timeout,
            self.resolver.resolve(ep.host(), ep.port()),
        )
        .await
        .map_err(|_| RemoteError::Resolve)?
        .map_err(|_| RemoteError::Resolve)?;
        check_resolved(&addrs)?;

        let mut stream = None;
        for addr in &addrs {
            if let Ok(Ok(s)) =
                tokio::time::timeout(self.opts.connect_timeout, TcpStream::connect(addr)).await
            {
                stream = Some(s);
                break;
            }
        }
        let stream = stream.ok_or(RemoteError::Unreachable)?;
        let _ = stream.set_nodelay(true);
        let kill = Arc::new(KillState::default());
        let stream = KillableStream {
            inner: stream,
            state: Arc::clone(&kill),
        };

        let seen = Arc::new(Mutex::new(None));
        let handler = ClientHandler {
            host: ep.host().to_owned(),
            port: ep.port(),
            store: Arc::clone(&self.host_keys),
            seen: Arc::clone(&seen),
        };
        let mut config = client::Config {
            keepalive_interval: self.opts.keepalive_interval,
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        };
        if let Some(algs) =
            preferred_host_key_algorithms(&self.host_keys.trusted(ep.host(), ep.port()))
        {
            config.preferred.key = Cow::Owned(algs);
        }
        let result = tokio::time::timeout(
            self.opts.handshake_timeout,
            client::connect_stream(Arc::new(config), stream, handler),
        )
        .await;
        let seen = seen.lock().ok().and_then(|g| g.clone());
        let handle = match (result, seen) {
            (Ok(Ok(h)), Some(Seen::Trusted(key))) => (h, key),
            (r, seen) => {
                let finished = matches!(r, Ok(Ok(_)));
                // Whatever russh still runs for this connection ends now.
                if let Ok(Ok(h)) = r {
                    let _ = h.disconnect(russh::Disconnect::ByApplication, "", "").await;
                }
                kill.kill();
                return Err(match seen {
                    Some(Seen::Unknown(k)) => RemoteError::HostKeyUnknown(k),
                    Some(Seen::PendingFull(k)) => RemoteError::HostKeyPendingFull(k),
                    Some(Seen::Mismatch(k)) => RemoteError::HostKeyMismatch(k),
                    Some(Seen::Unsupported) => RemoteError::HostKeyUnsupported,
                    // Handshake finished without our check having run: never trust that.
                    None if finished => RemoteError::HostKeyUnsupported,
                    _ => RemoteError::Unreachable,
                });
            }
        };
        tracing::debug!(profile_id = target.profile_id(), "ssh host key verified");
        Ok(SshConnection {
            handle: handle.0,
            target: target.clone(),
            host_key: handle.1,
            opts: self.opts,
        })
    }
}

/// A connection whose host key is trusted, not yet authenticated.
pub struct SshConnection {
    handle: client::Handle<ClientHandler>,
    target: SshTarget,
    host_key: HostKey,
    opts: ConnectOptions,
}

impl std::fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnection")
            .field("profile_id", &self.target.profile_id())
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

/// One keyboard-interactive prompt. `prompt` is remote text: show it in the secret sheet, do
/// not log it (`Debug` shows only its length).
#[derive(Clone, PartialEq, Eq)]
pub struct KbdPrompt {
    pub prompt: String,
    pub echo: bool,
}

impl std::fmt::Debug for KbdPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KbdPrompt")
            .field("prompt_len", &self.prompt.len())
            .field("echo", &self.echo)
            .finish()
    }
}

/// Keyboard-interactive in progress (prompts are waiting for answers).
pub struct KbdInteractive {
    conn: SshConnection,
    rounds: u8,
}

pub enum KbdStep {
    Prompts {
        pending: Box<KbdInteractive>,
        prompts: Vec<KbdPrompt>,
    },
    Authenticated(Box<SshSession>),
}

impl SshConnection {
    pub fn host_key(&self) -> &HostKey {
        &self.host_key
    }

    pub fn target(&self) -> &SshTarget {
        &self.target
    }

    async fn fail(self, e: RemoteError) -> RemoteError {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        e
    }

    fn into_session(self) -> SshSession {
        tracing::debug!(profile_id = self.target.profile_id(), "ssh authenticated");
        SshSession {
            handle: self.handle,
            target: self.target,
            host_key: self.host_key,
            busy: Arc::new(AtomicBool::new(false)),
            cwd: Arc::new(Mutex::new(CwdState::Unknown)),
            shell: ShellState::Unchecked,
            channels: Arc::new(AtomicUsize::new(0)),
            opts: self.opts,
        }
    }

    async fn finish(self, r: Result<AuthResult, russh::Error>) -> Result<SshSession, RemoteError> {
        match r {
            Ok(AuthResult::Success) => Ok(self.into_session()),
            Ok(AuthResult::Failure { .. }) => Err(self.fail(RemoteError::AuthFailed).await),
            Err(_) => Err(self.fail(RemoteError::Closed).await),
        }
    }

    /// Password authentication. The caller's buffer is wiped before the request goes out,
    /// whatever the outcome.
    pub async fn authenticate_password(
        self,
        password: &mut Zeroizing<String>,
    ) -> Result<SshSession, RemoteError> {
        if self.target.auth_method() != AuthMethod::Password {
            wipe(password);
            return Err(self.fail(RemoteError::ProfileMismatch).await);
        }
        if let Err(e) = check_secret(password) {
            wipe(password);
            return Err(self.fail(e).await);
        }
        // The single copy russh needs. russh moves it into `auth::Method::Password`, which
        // zeroizes it on drop (after the server answers).
        let mut copy = String::with_capacity(password.len());
        copy.push_str(password);
        wipe(password);
        let user = self.target.endpoint().user().to_owned();
        let mut this = self;
        let r = tokio::time::timeout(
            this.opts.auth_timeout,
            this.handle.authenticate_password(user, copy),
        )
        .await;
        match r {
            Ok(r) => this.finish(r).await,
            Err(_) => Err(this.fail(RemoteError::Unreachable).await),
        }
    }

    /// Public-key authentication with an encrypted key. The passphrase buffer is wiped right
    /// after decryption; the decrypted key is moved into russh, which drops it when the server
    /// answers (see crate docs). No reference to it is kept here.
    pub async fn authenticate_key(
        self,
        key: &EncryptedKey,
        passphrase: &mut Zeroizing<String>,
    ) -> Result<SshSession, RemoteError> {
        self.authenticate_key_observed(key, passphrase, |_| {})
            .await
    }

    /// `observe` sees the decrypted key once, before it is handed to russh (tests keep a
    /// `Weak` to prove it is released).
    pub(crate) async fn authenticate_key_observed(
        self,
        key: &EncryptedKey,
        passphrase: &mut Zeroizing<String>,
        observe: impl FnOnce(&Arc<PrivateKey>),
    ) -> Result<SshSession, RemoteError> {
        if self.target.auth_method() != AuthMethod::Key
            || self.target.key_id() != Some(key.metadata().key_id.as_str())
        {
            wipe(passphrase);
            return Err(self.fail(RemoteError::ProfileMismatch).await);
        }
        let decrypted = match key.decrypt_blocking(passphrase).await {
            Ok(k) => k,
            Err(e) => return Err(self.fail(e).await),
        };
        observe(&decrypted);
        let k = PrivateKeyWithHashAlg::new(decrypted, None);
        let user = self.target.endpoint().user().to_owned();
        let mut this = self;
        let r = tokio::time::timeout(
            this.opts.auth_timeout,
            this.handle.authenticate_publickey(user, k),
        )
        .await;
        match r {
            Ok(r) => this.finish(r).await,
            Err(_) => Err(this.fail(RemoteError::Unreachable).await),
        }
    }

    /// Start keyboard-interactive. Each prompt round goes to the phone as `secret.request`.
    pub async fn start_keyboard_interactive(self) -> Result<KbdStep, RemoteError> {
        if self.target.auth_method() != AuthMethod::KeyboardInteractive {
            return Err(self.fail(RemoteError::ProfileMismatch).await);
        }
        let user = self.target.endpoint().user().to_owned();
        let mut this = self;
        let r = tokio::time::timeout(
            this.opts.auth_timeout,
            this.handle
                .authenticate_keyboard_interactive_start(user, None::<String>),
        )
        .await;
        KbdInteractive {
            conn: this,
            rounds: 0,
        }
        .step(r)
        .await
    }
}

impl KbdInteractive {
    async fn step(
        self,
        r: Result<
            Result<KeyboardInteractiveAuthResponse, russh::Error>,
            tokio::time::error::Elapsed,
        >,
    ) -> Result<KbdStep, RemoteError> {
        match r {
            Err(_) => Err(self.conn.fail(RemoteError::Unreachable).await),
            Ok(Err(_)) => Err(self.conn.fail(RemoteError::Closed).await),
            Ok(Ok(KeyboardInteractiveAuthResponse::Success)) => {
                Ok(KbdStep::Authenticated(Box::new(self.conn.into_session())))
            }
            Ok(Ok(KeyboardInteractiveAuthResponse::Failure { .. })) => {
                Err(self.conn.fail(RemoteError::AuthFailed).await)
            }
            Ok(Ok(KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. })) => {
                if self.rounds >= MAX_KBD_ROUNDS
                    || prompts.len() > MAX_KBD_PROMPTS
                    || prompts
                        .iter()
                        .any(|p| p.prompt.len() > MAX_KBD_PROMPT_BYTES)
                {
                    return Err(self.conn.fail(RemoteError::AuthFailed).await);
                }
                let prompts = prompts
                    .into_iter()
                    .map(|p| KbdPrompt {
                        prompt: p.prompt,
                        echo: p.echo,
                    })
                    .collect();
                Ok(KbdStep::Prompts {
                    pending: Box::new(self),
                    prompts,
                })
            }
        }
    }

    /// Give up without answering: the connection is closed.
    pub async fn give_up(self) {
        let _ = self.conn.fail(RemoteError::Closed).await;
    }

    /// Answer the current prompts, in order. Every answer buffer is wiped before the
    /// response is sent. russh drops its copies **without** zeroizing them (crate docs).
    pub async fn respond(
        mut self,
        answers: &mut [Zeroizing<String>],
    ) -> Result<KbdStep, RemoteError> {
        let bad = answers
            .iter()
            .any(|a| a.len() > MAX_SECRET_BYTES || a.contains('\0'));
        let copies: Vec<String> = answers.iter().map(|a| a.as_str().to_owned()).collect();
        answers.iter_mut().for_each(wipe);
        if bad {
            return Err(self.conn.fail(RemoteError::Invalid).await);
        }
        self.rounds += 1;
        let r = tokio::time::timeout(
            self.conn.opts.auth_timeout,
            self.conn
                .handle
                .authenticate_keyboard_interactive_respond(copies),
        )
        .await;
        self.step(r).await
    }
}

/// An authenticated SSH session bound to one profile.
pub struct SshSession {
    pub(crate) handle: client::Handle<ClientHandler>,
    pub(crate) target: SshTarget,
    pub(crate) host_key: HostKey,
    pub(crate) busy: Arc<AtomicBool>,
    pub(crate) cwd: Arc<Mutex<CwdState>>,
    pub(crate) shell: ShellState,
    /// Open channels (see [`ChannelSlot`]).
    pub(crate) channels: Arc<AtomicUsize>,
    pub(crate) opts: ConnectOptions,
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("profile_id", &self.target.profile_id())
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

/// Clears the session's busy flag when the command (or probe) ends or is dropped.
pub(crate) struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl SshSession {
    pub fn host_key(&self) -> &HostKey {
        &self.host_key
    }

    pub fn target(&self) -> &SshTarget {
        &self.target
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Close the SSH connection. Remote processes started by commands may keep running
    /// (detached, `nohup`, ignored signals); closing does not guarantee they end.
    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
    }

    pub(crate) fn acquire(&self) -> Result<BusyGuard, RemoteError> {
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| RemoteError::Busy)?;
        Ok(BusyGuard(Arc::clone(&self.busy)))
    }

    pub(crate) fn channel_slot(&self) -> Result<ChannelSlot, RemoteError> {
        ChannelSlot::acquire(&self.channels, self.opts.max_channels)
    }

    /// Open a session channel within `channel_timeout`. The slot is held by the caller for as
    /// long as the channel lives. A server that confirms after the timeout leaves a channel
    /// russh knows about but nobody uses; it ends with the connection.
    pub(crate) async fn open_session_channel(
        &self,
    ) -> Result<(Channel<client::Msg>, ChannelSlot), RemoteError> {
        let slot = self.channel_slot()?;
        let ch = tokio::time::timeout(
            self.opts.channel_timeout,
            self.handle.channel_open_session(),
        )
        .await
        .map_err(|_| RemoteError::Unreachable)?
        .map_err(|e| crate::error::from_russh(&e))?;
        Ok((ch, slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostkey::MemoryHostKeyStore;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn handler(store: Arc<MemoryHostKeyStore>) -> (ClientHandler, Arc<Mutex<Option<Seen>>>) {
        let seen = Arc::new(Mutex::new(None));
        let h = ClientHandler {
            host: "h".into(),
            port: 22,
            store,
            seen: Arc::clone(&seen),
        };
        (h, seen)
    }

    /// A host certificate (never asked for, but a server may still send one) is refused as
    /// unsupported, and nothing is queued for approval.
    #[tokio::test]
    async fn host_certificate_is_unsupported() {
        let ca = PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]));
        let host = PrivateKey::from(Ed25519Keypair::from_seed(&[4; 32]));
        let mut b =
            Builder::new([0u8; 16], host.public_key().key_data().clone(), 0, u64::MAX).unwrap();
        b.cert_type(CertType::Host).unwrap();
        b.all_principals_valid().unwrap();
        let cert = b.sign(&ca).unwrap();
        let store = Arc::new(MemoryHostKeyStore::new());
        let (mut h, seen) = handler(Arc::clone(&store));
        let ok =
            client::Handler::check_server_key(&mut h, &PublicKeyOrCertificate::Certificate(cert))
                .await
                .unwrap();
        assert!(!ok);
        assert!(matches!(*seen.lock().unwrap(), Some(Seen::Unsupported)));
        assert!(store.pending().is_empty());
        assert_eq!(RemoteError::HostKeyUnsupported.code(), "hostkey.unknown");
    }

    #[test]
    fn preferred_algorithms_follow_the_pinned_keys() {
        let k = |a: &str| HostKey {
            algorithm: a.into(),
            fingerprint: "SHA256:x".into(),
        };
        assert_eq!(preferred_host_key_algorithms(&[]), None);
        assert_eq!(
            preferred_host_key_algorithms(&[k("ssh-ed25519")]),
            Some(vec![Algorithm::Ed25519])
        );
        let ecdsa = preferred_host_key_algorithms(&[k("ecdsa-sha2-nistp256")]).unwrap();
        assert_eq!(ecdsa.len(), 1);
        assert!(matches!(ecdsa[0], Algorithm::Ecdsa { .. }));
        let rsa = preferred_host_key_algorithms(&[k("ssh-rsa")]).unwrap();
        assert_eq!(rsa.len(), 3, "every RSA signature variant");
        assert_eq!(preferred_host_key_algorithms(&[k("made-up")]), None);
    }
}
