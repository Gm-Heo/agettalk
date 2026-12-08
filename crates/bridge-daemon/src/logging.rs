//! The daemon's log setup.
//!
//! Some dependencies log whole frames, packets or bodies at debug or trace level: tungstenite
//! writes every WebSocket frame and message (a `secret.submit` carries a password) at trace, and
//! the TLS, HTTP/2, SSH and DB client crates log handshake and packet detail. Those targets are
//! cut off here by a filter of their own, applied after the level filter, so no log level, no
//! `RUST_LOG` and no future env-based filter can bring them back: whatever the first filter
//! allows, this one still refuses them.
//!
//! # Where the log goes (B3)
//!
//! A Bridge started from a console logs to standard output, as always. A Bridge started with
//! `--log-dir` (the GUI does that: it gives the child null standard streams) logs to
//! [`LOG_FILE`] in that folder instead, through the same capped subscriber:
//! * The folder is private to this user. Windows: created with a protected DACL for its owner,
//!   SYSTEM and Administrators only, which the files inherit (the same set the data directory
//!   allows). Linux and macOS: mode 0700, files 0600, and an existing folder must belong to this
//!   user and be closed to everyone else. A folder that is a link is refused everywhere.
//! * Size rotation: at [`LOG_FILE_BYTES`] the file becomes `bridge.log.1`, the others move up
//!   one, and the oldest of [`LOG_FILES`] goes. Every event is written whole, so it never
//!   spans two files.
//! * What reaches the file: the daemon's `tracing` events (the capped subscriber, so no frames
//!   or packets) and the lines of `exit::say_error` ([`note_error`]). **Never** what `exit::say`
//!   prints: the console's own lines carry the pairing QR, its token and the code. The daemon's
//!   own events log a token hint at most, never a token, an OTP, a secret or a command.
//! * If the folder can't be used, the Bridge logs to standard output and says why there.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, TryLockError};

use tracing::Subscriber;
use tracing::metadata::LevelFilter;
use tracing_subscriber::filter::{FilterExt, filter_fn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Layer, SubscriberExt};

/// The level the daemon logs at.
pub const LEVEL: LevelFilter = LevelFilter::INFO;

/// The log file's name in the `--log-dir` folder.
pub const LOG_FILE: &str = "bridge.log";
/// The size at which the log file is rotated.
pub const LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// How many files are kept: [`LOG_FILE`] and `bridge.log.1` up to `bridge.log.4`.
pub const LOG_FILES: u32 = 5;

/// Targets (and everything below them) that may log frames, packets or bodies, with the most
/// they may ever log. Matched as `name` or `name::…`.
pub const CAPPED: [(&str, LevelFilter); 15] = [
    // WebSocket frames and messages, including `secret.submit`.
    ("tungstenite", LevelFilter::OFF),
    ("tokio_tungstenite", LevelFilter::OFF),
    ("rustls", LevelFilter::WARN),
    ("tokio_rustls", LevelFilter::WARN),
    ("h2", LevelFilter::WARN),
    ("hyper", LevelFilter::WARN),
    ("hyper_util", LevelFilter::WARN),
    ("axum", LevelFilter::WARN),
    ("tower", LevelFilter::WARN),
    // SSH packets (passwords and key passphrases go through them) and DB protocol detail.
    ("russh", LevelFilter::WARN),
    ("russh_sftp", LevelFilter::WARN),
    ("russh_cryptovec", LevelFilter::WARN),
    ("mysql_async", LevelFilter::WARN),
    ("tokio_postgres", LevelFilter::WARN),
    ("postgres_protocol", LevelFilter::WARN),
];

/// Whether an event of `target` at `level` may be logged at all, whatever the level filter says.
pub fn allowed(target: &str, level: &tracing::Level) -> bool {
    for (name, cap) in CAPPED {
        let under = target
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"));
        if under {
            return cap >= *level;
        }
    }
    true
}

/// The subscriber: `max` as the level filter, then the hard cap on [`CAPPED`] targets.
pub fn subscriber<W>(max: LevelFilter, writer: W) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let cap = filter_fn(|m| allowed(m.target(), m.level())).with_max_level_hint(max);
    tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_target(false)
            .with_ansi(false)
            .with_writer(writer)
            .with_filter(max.and(cap)),
    )
}

/// The log file, once [`init`] has opened it.
static FILE: OnceLock<RotatingFile> = OnceLock::new();

/// Installs the daemon's subscriber (and the `log` bridge, so `log` records pass the same
/// filters). Called once, in `main`, right after the command line is read. `log_dir`: the
/// `--log-dir` folder, or `None` for standard output.
pub fn init(log_dir: Option<&Path>) {
    use tracing_subscriber::util::SubscriberInitExt;
    let Some(dir) = log_dir else {
        subscriber(LEVEL, std::io::stdout).init();
        return;
    };
    match RotatingFile::open(dir) {
        Ok(file) => {
            let file = FILE.get_or_init(|| file).clone();
            subscriber(LEVEL, file).init();
        }
        Err(e) => {
            subscriber(LEVEL, std::io::stdout).init();
            tracing::warn!(error = %e, "cannot use the log folder; logging to standard output");
        }
    }
}

/// Writes `text`, one of `exit::say_error`'s lines, to the log file as well, if there is one.
/// Never waits: if the file is busy, the line is left out of it (it still goes to standard
/// error). Not for `exit::say`: see the module docs.
pub fn note_error(text: &str) {
    if let Some(file) = FILE.get() {
        let at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let line = format!("{at} ERROR agettalk-bridge: {text}\n");
        file.try_write(line.as_bytes());
    }
}

/// The log file with size rotation (see the module docs). Cheap to clone; every clone writes to
/// the same file, one whole event at a time.
#[derive(Clone)]
pub struct RotatingFile(Arc<Mutex<Rotation>>);

struct Rotation {
    dir: PathBuf,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    files: u32,
}

impl RotatingFile {
    /// [`LOG_FILE`] in `dir`, which must be an absolute path. Creates `dir` privately if it is
    /// missing and checks it if not.
    pub fn open(dir: &Path) -> io::Result<Self> {
        Self::with_limits(dir, LOG_FILE_BYTES, LOG_FILES)
    }

    /// Like [`Self::open`], with other limits (tests). `files` counts [`LOG_FILE`] too.
    pub fn with_limits(dir: &Path, max_bytes: u64, files: u32) -> io::Result<Self> {
        if !dir.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the log folder must be an absolute path",
            ));
        }
        private_dir(dir)?;
        let file = open_log(&dir.join(LOG_FILE))?;
        let size = file.metadata()?.len();
        Ok(Self(Arc::new(Mutex::new(Rotation {
            dir: dir.to_path_buf(),
            file: Some(file),
            size,
            max_bytes: max_bytes.max(1),
            files: files.max(1),
        }))))
    }

    fn write(&self, buf: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(buf)
    }

    fn try_write(&self, buf: &[u8]) {
        let mut g = match self.0.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let _ = g.write(buf);
    }
}

impl Rotation {
    fn path(&self, n: u32) -> PathBuf {
        if n == 0 {
            self.dir.join(LOG_FILE)
        } else {
            self.dir.join(format!("{LOG_FILE}.{n}"))
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let len = buf.len() as u64;
        if self.size > 0 && self.size.saturating_add(len) > self.max_bytes {
            self.rotate();
        }
        let file = match &mut self.file {
            Some(f) => f,
            None => {
                let f = open_log(&self.path(0))?;
                self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
                self.file.insert(f)
            }
        };
        file.write_all(buf)?;
        self.size = self.size.saturating_add(len);
        Ok(())
    }

    /// Best effort. If the current file can't be moved (another program holds it open without
    /// delete sharing), it is emptied instead, so the folder never grows past its limit.
    fn rotate(&mut self) {
        // Windows can't rename an open file.
        self.file = None;
        let _ = fs::remove_file(self.path(self.files - 1));
        for n in (0..self.files - 1).rev() {
            let _ = fs::rename(self.path(n), self.path(n + 1));
        }
        let current = self.path(0);
        let full = fs::metadata(&current).is_ok_and(|m| m.len() >= self.max_bytes);
        let reopened = if full {
            open_log(&current).and_then(|f| f.set_len(0).map(|()| f))
        } else {
            open_log(&current)
        };
        if let Ok(f) = reopened {
            self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(f);
        }
    }
}

/// One event, buffered and written whole when the subscriber is done with it.
pub struct EventWriter {
    file: RotatingFile,
    buf: Vec<u8>,
}

impl Write for EventWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for EventWriter {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let _ = self.file.write(&self.buf);
        }
    }
}

impl<'a> MakeWriter<'a> for RotatingFile {
    type Writer = EventWriter;

    fn make_writer(&'a self) -> EventWriter {
        EventWriter {
            file: self.clone(),
            buf: Vec::new(),
        }
    }
}

fn not_private(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what.to_owned())
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() {
        return Err(not_private("the log folder is not a folder (or is a link)"));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if m.uid() != bridge_os::ids::ProcessIds::current().euid {
        return Err(not_private("the log folder belongs to another user"));
    }
    if m.mode() & 0o077 != 0 {
        return Err(not_private("other users can open the log folder"));
    }
    Ok(())
}

/// Appends, creating the file owner-only. The folder is private, so nobody else can have put a
/// link in its place.
#[cfg(unix)]
fn open_log(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

/// Full access for the folder's owner (this user), SYSTEM and Administrators, inherited by the
/// files, and protected from what the parent would pass on.
#[cfg(windows)]
const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[cfg(windows)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    create_private_dir(dir)?;
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(not_private("the log folder is not a folder (or is a link)"));
    }
    // Review B7: a folder that was there already is trusted only if its owner and DACL are as
    // private as the data directory's (the store's own check); else the log goes to standard
    // output (see `init`), and the folder is left as it is.
    if let Some(why) = bridge_storage::private_dir_problem(dir)? {
        return Err(not_private(&format!(
            "other accounts can open the log folder ({why})"
        )));
    }
    Ok(())
}

/// Creates `dir` with [`PRIVATE_SDDL`] from the start. An existing folder is left as it is (and
/// checked by the caller).
#[cfg(windows)]
#[allow(unsafe_code)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let sddl: Vec<u16> = PRIVATE_SDDL.encode_utf16().chain(Some(0)).collect();
    let mut sd = null_mut();
    // SAFETY: `sddl` is NUL-terminated and outlives the call, `sd` is writable, and the optional
    // size output is null.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated; `attributes` and the descriptor it points to outlive the
    // call, which only reads them.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0;
    let error = io::Error::last_os_error();
    // SAFETY: `sd` came from the conversion above, which says to free it with `LocalFree`; it is
    // not used after this.
    unsafe { LocalFree(sd) };
    if created || error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) {
        return Ok(());
    }
    Err(error)
}

/// Appends, creating the file with the folder's inherited, private DACL.
#[cfg(windows)]
fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::subscriber::with_default;

    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        n.sort();
        n
    }

    /// B3: at the size limit the file moves to `.1`, the others up one, and the oldest goes; an
    /// event is never split; the folder never holds more than the limit allows.
    #[test]
    fn the_log_rotates_by_size_and_keeps_a_fixed_number_of_files() {
        let root = bridge_storage::test_support::TestRoot::new();
        let dir = root.path().join("logs");
        let log = RotatingFile::with_limits(&dir, 100, 3).unwrap();
        let line = |n: usize| format!("{n:03} {}\n", "x".repeat(35));
        for n in 0..20 {
            let mut w = log.make_writer();
            // Written in pieces, like the subscriber does; one event all the same.
            let l = line(n);
            w.write_all(&l.as_bytes()[..10]).unwrap();
            w.write_all(&l.as_bytes()[10..]).unwrap();
        }
        assert_eq!(names(&dir), ["bridge.log", "bridge.log.1", "bridge.log.2"]);
        let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
        // 40 bytes a line, 100 a file: two lines each, newest in `bridge.log`.
        assert_eq!(read("bridge.log"), line(18) + &line(19));
        assert_eq!(read("bridge.log.1"), line(16) + &line(17));
        assert_eq!(read("bridge.log.2"), line(14) + &line(15));
        // An event longer than the limit is written whole, in a file of its own.
        let long = "y".repeat(250) + "\n";
        log.make_writer().write_all(long.as_bytes()).unwrap();
        assert_eq!(read("bridge.log"), long);
        // A new start appends to what is there and goes on counting from its size.
        drop(log);
        let again = RotatingFile::with_limits(&dir, 300, 3).unwrap();
        again.make_writer().write_all(b"z\n").unwrap();
        assert_eq!(read("bridge.log"), long.clone() + "z\n");
        again.make_writer().write_all(&[b'w'; 60]).unwrap();
        assert_eq!(read("bridge.log.1"), long + "z\n");
    }

    /// B3: the file gets the same capped subscriber: a frame logged at trace by tungstenite, or
    /// any other capped target, never reaches it; the daemon's own events do. `note_error`
    /// writes nothing while no file was opened by `init`.
    #[test]
    fn the_log_file_is_filtered_like_standard_output() {
        const SECRET: &str = "pw-7f3a9c-never-in-logs";
        let root = bridge_storage::test_support::TestRoot::new();
        let dir = root.path().join("logs");
        let log = RotatingFile::open(&dir).unwrap();
        with_default(subscriber(LevelFilter::TRACE, log.clone()), || {
            let frame = format!(r#"{{"type":"secret.submit","value":"{SECRET}"}}"#);
            tracing::trace!(target: "tungstenite::protocol", "Received message {frame}");
            tracing::debug!(target: "tokio_tungstenite", "frame {frame}");
            tracing::debug!(target: "rustls::conn", "{frame}");
            tracing::debug!(target: "russh::client", "{frame}");
            tracing::info!(target: "bridge_daemon::service", "canary-info");
        });
        note_error(SECRET);
        let text = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(text.contains("canary-info"), "{text}");
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains("secret.submit"), "{text}");
        // Plain text: no colour codes.
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }

    #[test]
    fn a_relative_log_folder_is_refused() {
        let e = RotatingFile::open(Path::new("logs")).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// B3: the folder is private from the start and the file inherits that.
    #[cfg(windows)]
    #[test]
    fn the_log_folder_and_file_are_private() {
        let root = bridge_storage::test_support::TestRoot::new();
        let dir = root.path().join("logs");
        drop(RotatingFile::open(&dir).unwrap());
        let folder = sddl_of(&dir);
        assert!(folder.starts_with("D:P"), "{folder}");
        for ace in folder.split('(').skip(1) {
            let sid = ace.trim_end_matches(')').rsplit(';').next().unwrap();
            assert!(["OW", "SY", "BA"].contains(&sid), "{folder}");
        }
        let file = sddl_of(&dir.join(LOG_FILE));
        for ace in file.split('(').skip(1) {
            let sid = ace.trim_end_matches(')').rsplit(';').next().unwrap();
            assert!(["OW", "SY", "BA"].contains(&sid), "{file}");
        }
        // An existing private folder is used as it is.
        assert!(RotatingFile::open(&dir).is_ok());
    }

    /// Review B7: an existing folder whose DACL lets another account in is not used (the log
    /// then goes to standard output, `init`), and it is left as it is.
    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn an_existing_log_folder_open_to_others_is_refused() {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
        let root = bridge_storage::test_support::TestRoot::new();
        let dir = root.path().join("logs");
        // Read access for Everyone (WD), besides this user's own.
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)(A;OICI;FR;;;WD)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd = null_mut();
        // SAFETY: `sddl` is NUL-terminated, `sd` is writable, the size output is null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated; `attributes` and its descriptor outlive the call.
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0;
        // SAFETY: from the conversion above, freed once, not used after.
        unsafe { LocalFree(sd) };
        assert!(created);
        let e = RotatingFile::open(&dir).err().expect("refused");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert!(!dir.join(LOG_FILE).exists());
        assert!(sddl_of(&dir).contains(";WD)"), "left as it is");
    }

    /// The DACL of `path` as SDDL.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn sddl_of(path: &Path) -> String {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut sd = null_mut();
        // SAFETY: `wide` is NUL-terminated, `sd` is writable, the other outputs are null.
        let code = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(code, 0);
        let (mut text, mut len) = (null_mut(), 0);
        // SAFETY: `sd` is the descriptor from above; `text` and `len` are writable.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut len,
            )
        };
        assert_ne!(ok, 0);
        // SAFETY: `text` holds `len` UTF-16 units (with the NUL), from the call above.
        let s = unsafe { std::slice::from_raw_parts(text, len as usize) };
        let s = String::from_utf16_lossy(s)
            .trim_end_matches('\0')
            .to_owned();
        // SAFETY: both came from Windows functions that say to free them with `LocalFree`.
        unsafe {
            LocalFree(text.cast());
            LocalFree(sd);
        }
        s
    }

    #[cfg(unix)]
    #[test]
    fn the_log_folder_and_file_are_private() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = bridge_storage::test_support::TestRoot::new();
        let dir = root.path().join("logs");
        drop(RotatingFile::open(&dir).unwrap());
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(dir.join(LOG_FILE)).unwrap().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(RotatingFile::open(&dir).is_err());
    }
}
