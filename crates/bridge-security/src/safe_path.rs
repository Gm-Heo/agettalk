//! Safe file access under an allowed root (THREAT_MODEL T19).
//!
//! Defense layers:
//! 1. Lexical validation of the client-supplied relative path: no absolute/drive/UNC/device
//!    prefixes, no `.`/`..`, no `:` (blocks NTFS alternate data streams and drive-relative
//!    paths), no Windows reserved device names, no trailing dot/space, no control characters.
//! 2. Open the final component WITHOUT following links (Windows `FILE_FLAG_OPEN_REPARSE_POINT`,
//!    Unix `O_NOFOLLOW`) and reject if the opened object is itself a reparse point / symlink.
//! 3. Verify the *opened handle's* real path is inside the root (Windows
//!    `GetFinalPathNameByHandleW`; Unix canonical path + dev/ino match against the handle).
//!    This catches intermediate symlinks/junctions and races that swap a component after the
//!    lexical check: the decision is made on what was actually opened.
//!
//! Known limits: hard links inside the root that point to files outside it cannot be
//! distinguished by path (same-user attacker required). Only read-open is implemented; safe
//! create/upload (staging + atomic commit) is not implemented yet.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("invalid file name")]
    InvalidName,
    #[error("absolute, drive, UNC or device path not allowed")]
    Absolute,
    #[error("path traversal component not allowed")]
    Traversal,
    #[error("alternate data streams / ':' not allowed")]
    AlternateDataStream,
    #[error("reserved device name")]
    ReservedName,
    #[error("path too long or too deep")]
    TooLong,
    #[error("target is a link / reparse point")]
    IsLink,
    #[error("target is not a regular file")]
    NotAFile,
    #[error("resolved path escapes the allowed root")]
    EscapesRoot,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

const MAX_COMPONENT_BYTES: usize = 255;
const MAX_REL_BYTES: usize = 1024;
const MAX_DEPTH: usize = 32;

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    ["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p).is_some_and(|rest| {
            matches!(
                rest,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

/// Validate a single file name (one path component). Returns it unchanged if acceptable.
/// Applies Windows rules on every OS so files stay portable between Bridge platforms.
pub fn sanitize_filename(name: &str) -> Result<&str, PathError> {
    if name.is_empty() || name.len() > MAX_COMPONENT_BYTES {
        return Err(PathError::InvalidName);
    }
    if name == "." || name == ".." {
        return Err(PathError::Traversal);
    }
    if name.contains(':') {
        return Err(PathError::AlternateDataStream);
    }
    if name.contains(['/', '\\']) {
        return Err(PathError::Traversal);
    }
    if name.chars().any(|c| {
        bridge_protocol::text::is_forbidden_display_char(c)
            || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
    }) {
        return Err(PathError::InvalidName);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(PathError::InvalidName);
    }
    if is_reserved_windows_name(name) {
        return Err(PathError::ReservedName);
    }
    Ok(name)
}

/// Validate a client-supplied relative path and split it into components.
pub fn validate_relative(rel: &str) -> Result<Vec<&str>, PathError> {
    if rel.is_empty() || rel.len() > MAX_REL_BYTES {
        return Err(PathError::TooLong);
    }
    if rel.starts_with(['/', '\\']) {
        return Err(PathError::Absolute); // also covers \\server\share and \\?\ prefixes
    }
    let b = rel.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(PathError::Absolute); // C:\x and drive-relative C:x
    }
    let parts: Vec<&str> = rel.split(['/', '\\']).collect();
    if parts.len() > MAX_DEPTH {
        return Err(PathError::TooLong);
    }
    for p in &parts {
        sanitize_filename(p)?;
    }
    Ok(parts)
}

/// An allowed root directory. Construction resolves the root's real path once; the root itself
/// is trusted configuration (chosen on the PC).
pub struct SafeRoot {
    root: PathBuf,
    root_real: PathBuf,
}

impl SafeRoot {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, PathError> {
        let root = root.as_ref().to_path_buf();
        let root_real = platform::real_dir_path(&root)?;
        Ok(Self { root, root_real })
    }

    /// Open an existing regular file under the root for reading.
    pub fn open_read(&self, rel: &str) -> Result<File, PathError> {
        let parts = validate_relative(rel)?;
        let mut full = self.root.clone();
        for p in parts {
            full.push(p);
        }
        let file = platform::open_nofollow_read(&full)?;
        platform::verify_handle_under(&file, &full, &self.root_real)?;
        Ok(file)
    }
}

/// True if `real` is strictly below `root`, comparing `\`-separated components EXACTLY (no case
/// folding). Both inputs must come from `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED)`, which
/// returns the on-disk spelling of every component, so a legitimate child always matches its
/// root byte-for-byte. Unicode case folding is deliberately avoided: it does not match NTFS's
/// upcase table (e.g. KELVIN SIGN U+212A lowercases to `k` in Rust but is distinct on NTFS), nor
/// per-directory case-sensitive directories.
#[cfg(any(windows, test))]
fn is_strictly_under_exact(real: &str, root: &str) -> bool {
    let mut real_parts = real.split('\\').filter(|c| !c.is_empty());
    let mut matched_any = false;
    for root_part in root.split('\\').filter(|c| !c.is_empty()) {
        match real_parts.next() {
            Some(p) if p == root_part => matched_any = true,
            _ => return false,
        }
    }
    // Must have at least one further component (the root itself is not a file under the root).
    matched_any && real_parts.next().is_some()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use super::PathError;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    /// Normalized final path of an open handle. Fails closed (no lossy conversion) if the
    /// returned UTF-16 is not valid Unicode (e.g. unpaired surrogates in a component name).
    fn final_path(file: &File) -> io::Result<String> {
        let handle = file.as_raw_handle();
        let mut buf: Vec<u16> = vec![0; 512];
        loop {
            // SAFETY: `handle` is a valid open handle owned by `file` for the duration of the call;
            // `buf` is a writable buffer of `buf.len()` u16s.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            } as usize;
            if n == 0 {
                return Err(io::Error::last_os_error());
            }
            if n < buf.len() {
                buf.truncate(n);
                return String::from_utf16(&buf).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "final path is not valid Unicode",
                    )
                });
            }
            if n > 32 * 1024 {
                return Err(io::Error::other("final path too long"));
            }
            buf.resize(n + 1, 0);
        }
    }

    pub fn real_dir_path(root: &Path) -> Result<PathBuf, PathError> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(root)?;
        if !dir.metadata()?.is_dir() {
            return Err(PathError::NotAFile);
        }
        // Same handle-based normalization as the targets compared against it.
        Ok(PathBuf::from(final_path(&dir)?))
    }

    pub fn open_nofollow_read(path: &Path) -> Result<File, PathError> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let md = f.metadata()?;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PathError::IsLink);
        }
        if !md.is_file() {
            return Err(PathError::NotAFile);
        }
        Ok(f)
    }

    pub fn verify_handle_under(
        file: &File,
        _requested: &Path,
        root_real: &Path,
    ) -> Result<(), PathError> {
        // Fail closed on any non-Unicode path rather than converting lossily.
        let real = final_path(file).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData {
                PathError::EscapesRoot
            } else {
                PathError::Io(e)
            }
        })?;
        let root = root_real.to_str().ok_or(PathError::EscapesRoot)?;
        if super::is_strictly_under_exact(&real, root) {
            Ok(())
        } else {
            Err(PathError::EscapesRoot)
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::PathError;
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    pub fn real_dir_path(root: &Path) -> Result<PathBuf, PathError> {
        let p = std::fs::canonicalize(root)?;
        if !p.is_dir() {
            return Err(PathError::NotAFile);
        }
        Ok(p)
    }

    pub fn open_nofollow_read(path: &Path) -> Result<File, PathError> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    PathError::IsLink
                } else {
                    PathError::Io(e)
                }
            })?;
        if !f.metadata()?.is_file() {
            return Err(PathError::NotAFile);
        }
        Ok(f)
    }

    pub fn verify_handle_under(
        file: &File,
        requested: &Path,
        root_real: &Path,
    ) -> Result<(), PathError> {
        // Canonical path of what the name resolves to now, then require that it is the same
        // inode as the handle we hold (detects component swaps between open and check).
        let canon = std::fs::canonicalize(requested)?;
        if canon == root_real || !canon.starts_with(root_real) {
            return Err(PathError::EscapesRoot);
        }
        let (h, c) = (file.metadata()?, std::fs::metadata(&canon)?);
        if h.dev() != c.dev() || h.ino() != c.ino() {
            return Err(PathError::EscapesRoot);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("agettalk-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Layout: <t>/root/{ok.txt, sub/inner.txt}, <t>/outside/secret.txt
    fn layout() -> (TempDir, PathBuf, PathBuf) {
        let t = TempDir::new();
        let root = t.0.join("root");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("ok.txt"), b"ok").unwrap();
        std::fs::write(root.join("sub").join("inner.txt"), b"inner").unwrap();
        std::fs::write(outside.join("secret.txt"), b"SECRET").unwrap();
        (t, root, outside)
    }

    fn read_all(mut f: File) -> String {
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn normal_files_open() {
        let (_t, root, _) = layout();
        let r = SafeRoot::new(&root).unwrap();
        assert_eq!(read_all(r.open_read("ok.txt").unwrap()), "ok");
        assert_eq!(read_all(r.open_read("sub/inner.txt").unwrap()), "inner");
        assert_eq!(read_all(r.open_read("sub\\inner.txt").unwrap()), "inner");
        // Directories are refused (NotAFile, or access denied when opened without backup semantics).
        assert!(matches!(
            r.open_read("sub"),
            Err(PathError::NotAFile | PathError::Io(_))
        ));
        assert!(matches!(r.open_read("missing.txt"), Err(PathError::Io(_))));
    }

    /// SEC-FILE-01: traversal.
    #[test]
    fn sec_file_01_traversal_rejected() {
        let (_t, root, _) = layout();
        let r = SafeRoot::new(&root).unwrap();
        for p in [
            "../outside/secret.txt",
            "sub/../../outside/secret.txt",
            "..\\outside\\secret.txt",
            "./ok.txt",
            "sub//inner.txt",
        ] {
            let e = r.open_read(p).unwrap_err();
            assert!(
                matches!(e, PathError::Traversal | PathError::InvalidName),
                "{p}: {e:?}"
            );
        }
    }

    /// SEC-FILE-02: absolute, drive, UNC, device-namespace paths.
    #[test]
    fn sec_file_02_absolute_unc_rejected() {
        let (_t, root, outside) = layout();
        let r = SafeRoot::new(&root).unwrap();
        let abs = outside.join("secret.txt").to_string_lossy().to_string();
        for p in [
            abs.as_str(),
            "/etc/passwd",
            "\\\\server\\share\\x",
            "\\\\?\\C:\\Windows\\win.ini",
            "\\\\.\\PhysicalDrive0",
            "C:\\Windows\\win.ini",
            "C:secret.txt",
        ] {
            assert!(
                matches!(r.open_read(p).unwrap_err(), PathError::Absolute),
                "{p}"
            );
        }
    }

    /// SEC-FILE-03: NTFS alternate data streams, reserved names, trailing dot/space.
    #[test]
    fn sec_file_03_ads_reserved_names_rejected() {
        let (_t, root, _) = layout();
        let r = SafeRoot::new(&root).unwrap();
        for p in ["ok.txt:hidden", "ok.txt::$DATA", "sub/inner.txt:x:$DATA"] {
            assert!(
                matches!(r.open_read(p).unwrap_err(), PathError::AlternateDataStream),
                "{p}"
            );
        }
        for p in ["CON", "nul.txt", "com1", "LPT9.log", "sub/AUX", "CONIN$"] {
            assert!(
                matches!(r.open_read(p).unwrap_err(), PathError::ReservedName),
                "{p}"
            );
        }
        for p in [
            "ok.txt.",
            "ok.txt ",
            "a\u{0}b",
            "a\u{1b}[2Jb",
            "x\u{202E}txt.exe",
            "a\u{200B}b",
            "\u{FEFF}x.txt",
            "a*b",
            "a?b",
        ] {
            assert!(r.open_read(p).is_err(), "{p:?}");
        }
        assert!(sanitize_filename("보고서 v2.pdf").is_ok());
        assert!(sanitize_filename("CONSOLE.txt").is_ok());
    }

    /// SEC-FILE-04 (Windows): directory junction inside the root pointing outside. Junctions
    /// can be created without admin rights, so this test always runs on Windows.
    #[cfg(windows)]
    #[test]
    fn sec_file_04_junction_escape_rejected() {
        let (_t, root, outside) = layout();
        let link = root.join("jlink");
        let st = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        // Sanity: the OS really follows the junction.
        assert_eq!(
            std::fs::read_to_string(link.join("secret.txt")).unwrap(),
            "SECRET"
        );
        let r = SafeRoot::new(&root).unwrap();
        assert!(matches!(
            r.open_read("jlink/secret.txt").unwrap_err(),
            PathError::EscapesRoot
        ));
        // Junction to a directory *inside* the root stays allowed.
        let inner_link = root.join("jsub");
        let st = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&inner_link)
            .arg(root.join("sub"))
            .output()
            .unwrap();
        assert!(st.status.success());
        assert_eq!(read_all(r.open_read("jsub/inner.txt").unwrap()), "inner");
    }

    /// Root containment compares components exactly, never Unicode-case-folded.
    #[test]
    fn exact_containment_comparison() {
        let root = "\\\\?\\C:\\work";
        // Legit child (and deeper child) accepted.
        assert!(is_strictly_under_exact("\\\\?\\C:\\work\\a.txt", root));
        assert!(is_strictly_under_exact("\\\\?\\C:\\work\\sub\\b.txt", root));
        // KELVIN SIGN sibling: Rust to_lowercase() maps it to 'k'; NTFS does not.
        assert!(!is_strictly_under_exact(
            "\\\\?\\C:\\wor\u{212A}\\secret.txt",
            root
        ));
        // Prefix-string sibling.
        assert!(!is_strictly_under_exact(
            "\\\\?\\C:\\root2\\x",
            "\\\\?\\C:\\root"
        ));
        // Different case is a different name (no folding).
        assert!(!is_strictly_under_exact("\\\\?\\C:\\WORK\\a.txt", root));
        // The root itself, and an empty root, are not "under".
        assert!(!is_strictly_under_exact(root, root));
        assert!(!is_strictly_under_exact("\\\\?\\C:\\work\\", root));
        assert!(!is_strictly_under_exact("\\\\?\\C:\\x", ""));
        // Drive root with trailing separator works as a root.
        assert!(is_strictly_under_exact("\\\\?\\D:\\x.txt", "\\\\?\\D:\\"));
        assert!(!is_strictly_under_exact("\\\\?\\C:\\x.txt", "\\\\?\\D:\\"));
    }

    /// M2 (Windows): junction inside the root pointing at a sibling whose name differs from the
    /// root only by KELVIN SIGN (U+212A). Unicode lowercasing would treat it as inside the root.
    #[cfg(windows)]
    #[test]
    fn kelvin_sign_sibling_junction_rejected() {
        let t = TempDir::new();
        let root = t.0.join("work");
        let sibling = t.0.join("wor\u{212A}");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(root.join("ok.txt"), b"ok").unwrap();
        std::fs::write(sibling.join("secret.txt"), b"SECRET").unwrap();
        let link = root.join("j");
        let st = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&sibling)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(link.join("secret.txt")).unwrap(),
            "SECRET"
        );
        let r = SafeRoot::new(&root).unwrap();
        assert_eq!(read_all(r.open_read("ok.txt").unwrap()), "ok");
        assert!(matches!(
            r.open_read("j/secret.txt").unwrap_err(),
            PathError::EscapesRoot
        ));
    }

    /// SEC-FILE-04 (Windows): file symlink inside root -> outside file. Creating symlinks needs
    /// SeCreateSymbolicLinkPrivilege (admin or Developer Mode), hence ignored by default.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs SeCreateSymbolicLinkPrivilege (Developer Mode or admin); run with --ignored"]
    fn sec_file_04_file_symlink_rejected() {
        let (_t, root, outside) = layout();
        std::os::windows::fs::symlink_file(outside.join("secret.txt"), root.join("slink.txt"))
            .expect("symlink creation requires Developer Mode/admin");
        std::os::windows::fs::symlink_dir(&outside, root.join("sdir")).unwrap();
        let r = SafeRoot::new(&root).unwrap();
        assert!(matches!(
            r.open_read("slink.txt").unwrap_err(),
            PathError::IsLink
        ));
        assert!(matches!(
            r.open_read("sdir/secret.txt").unwrap_err(),
            PathError::EscapesRoot
        ));
    }

    /// SEC-FILE-04 (Unix): symlink escape. Not executed on the Windows dev machine.
    #[cfg(unix)]
    #[test]
    fn sec_file_04_symlink_escape_rejected_unix() {
        let (_t, root, outside) = layout();
        std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("slink.txt")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sdir")).unwrap();
        let r = SafeRoot::new(&root).unwrap();
        assert!(matches!(
            r.open_read("slink.txt").unwrap_err(),
            PathError::IsLink
        ));
        assert!(matches!(
            r.open_read("sdir/secret.txt").unwrap_err(),
            PathError::EscapesRoot
        ));
    }
}
