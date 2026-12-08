//! Encrypted backup files of the SSH/DB configuration (gap L5, request §2A "백업").
//!
//! # What is in a backup, and what is not
//! **In it:** the enabled connection profiles (every field, the DB TLS trust anchors and the
//! sensitive column patterns included) and the imported SSH keys **as the encrypted OpenSSH
//! files they were imported as**, with their metadata.
//!
//! **Not in it:** any password, key passphrase or decrypted key (the Bridge never has one on
//! disk); paired devices and their certificates, approval keys, rooms and their permissions;
//! trusted host keys (a restored profile asks the PC again at its first connection); network
//! settings, execution profiles of AI rooms, the AI conversation history, the audit log; the
//! store's own keys. A key that was removed after the backup stays in the backup file: delete
//! old backups too, and remove the public key from the server's `authorized_keys`.
//!
//! # File format (version 1)
//! `"AGTBKP01" ‖ u8 format = 1 ‖ u8 kdf = 1 (PBKDF2-HMAC-SHA256) ‖ u32be iterations ‖ salt[16]
//! ‖ nonce[12] ‖ AES-256-GCM(key, nonce, aad = the 42 header bytes, JSON contents)`. The key is
//! `PBKDF2-HMAC-SHA256(passphrase UTF-8, salt, iterations, 32 bytes)` (ring). A new file always
//! uses [`ITERATIONS`]; a file is read with any count in `MIN_ITERATIONS..=MAX_ITERATIONS`. No
//! plaintext is ever written: the contents exist in clear only in memory buffers that are wiped
//! on drop. A wrong passphrase and a changed file can't be told apart (the tag fails).
//!
//! PBKDF2 and not Argon2: the same file must open on Windows, Linux and macOS, and Argon2 is a
//! dependency of the Linux build only. The passphrase must be long ([`MIN_PASSPHRASE_CHARS`]):
//! a stolen backup file can be attacked offline without any limit.
//!
//! # File access
//! The file is created new (never over an existing name or link) with access for the current
//! user only: Windows owner = the user and a protected DACL with one ACE (the user, full
//! access), checked again after writing; Linux and macOS mode `0600` (`fsutil::write_new`). The
//! folder it is in is the owner's choice and is not checked; put it somewhere private.
//!
//! # Restore and the rollback rules
//! This module only reads and writes backup files. A restore goes through the daemon's normal
//! configuration change (`bridge-daemon` `rooms::backup`): one forward commit with an audit
//! entry, a new generation, the anchor and the rollback record updated as for any change. It
//! never writes `bridge.db`, the anchor or the rollback record directly, never brings back an
//! older generation, devices, revocations or the lock state, so rollback detection
//! (`docs/design/storage-rollback-and-acl.md`) is unchanged.

use std::io::{self, Read};
use std::path::Path;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
/// Re-exported for callers that hold a passphrase (the daemon has no `zeroize` of its own).
pub use zeroize::Zeroizing;

use crate::rooms::{ProfileRecord, SshKeyRecord};

pub const MAGIC: &[u8; 8] = b"AGTBKP01";
pub const FORMAT: u8 = 1;
const KDF_PBKDF2_SHA256: u8 = 1;
/// PBKDF2 iterations of a new file (OWASP 2023 for PBKDF2-HMAC-SHA256). Test builds (never
/// shipped: `test-hooks` refuses a release build) use fewer, to keep the debug tests fast.
#[cfg(not(any(test, feature = "test-hooks")))]
pub const ITERATIONS: u32 = 600_000;
#[cfg(any(test, feature = "test-hooks"))]
pub const ITERATIONS: u32 = 1_000;
/// Fewest iterations a file may say. Tests write files with fewer through
/// `seal_with_iterations`, so this is lower in test builds.
#[cfg(not(any(test, feature = "test-hooks")))]
pub const MIN_ITERATIONS: u32 = 100_000;
#[cfg(any(test, feature = "test-hooks"))]
pub const MIN_ITERATIONS: u32 = 1;
/// Most iterations a file may say (a bound on the time a crafted file can cost).
pub const MAX_ITERATIONS: u32 = 10_000_000;
/// Largest backup file read or written.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Fewest characters (Unicode scalar values) of a new backup's passphrase.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
/// Most profiles and keys in one file (the daemon's own limits).
pub const MAX_PROFILES: usize = 256;
pub const MAX_SSH_KEYS: usize = 64;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 8 + 1 + 1 + 4 + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

/// What a backup holds. Records as the store keeps them (each checked like a store write).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BackupContents {
    /// Always 1.
    pub format: u32,
    /// RFC 3339, when it was made.
    pub created_at: String,
    /// The Bridge it was made on. A restore on another Bridge is allowed (new PC).
    pub bridge_id: String,
    pub profiles: Vec<ProfileRecord>,
    pub ssh_keys: Vec<SshKeyRecord>,
}

impl std::fmt::Debug for BackupContents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupContents")
            .field("created_at", &self.created_at)
            .field("profiles", &self.profiles.len())
            .field("ssh_keys", &self.ssh_keys.len())
            .finish_non_exhaustive()
    }
}

impl BackupContents {
    /// Format, bounds, every record well formed as a store write, no id twice.
    pub fn check(&self) -> Result<(), BackupError> {
        let mut profile_ids = std::collections::BTreeSet::new();
        let mut key_ids = std::collections::BTreeSet::new();
        let ok = self.format == u32::from(FORMAT)
            && !self.created_at.is_empty()
            && self.created_at.len() <= 64
            && self.created_at.bytes().all(|b| b.is_ascii_graphic())
            && !self.bridge_id.is_empty()
            && self.bridge_id.len() <= 64
            && self.bridge_id.bytes().all(|b| b.is_ascii_graphic())
            && self.profiles.len() <= MAX_PROFILES
            && self.ssh_keys.len() <= MAX_SSH_KEYS
            && self
                .profiles
                .iter()
                .all(|p| p.well_formed_strict() && profile_ids.insert(p.row_id()))
            && self
                .ssh_keys
                .iter()
                .all(|k| k.well_formed_strict() && key_ids.insert(k.row_id()));
        if ok {
            Ok(())
        } else {
            Err(BackupError::Malformed)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackupError {
    #[error("the backup file can't be read or written: {0}")]
    Io(String),
    #[error("the file already exists")]
    Exists,
    #[error("the file is larger than a backup can be")]
    TooLarge,
    #[error("not an AGETTALK backup file")]
    NotABackup,
    #[error("a backup format or key derivation that this version doesn't read")]
    Unsupported,
    /// Wrong passphrase, or the file was changed. These can't be told apart.
    #[error("wrong passphrase, or the file was changed or damaged")]
    Decrypt,
    #[error("the backup's contents break a rule")]
    Malformed,
    #[error("the passphrase is too short or too long")]
    WeakPassphrase,
    #[error("the backup file's permissions are not limited to this user")]
    NotPrivate,
    #[error("internal error")]
    Internal,
}

/// A passphrase that a new backup may use: at least [`MIN_PASSPHRASE_CHARS`] characters, at
/// most [`MAX_PASSPHRASE_BYTES`] bytes, no control character.
pub fn check_new_passphrase(p: &str) -> Result<(), BackupError> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS
        || p.len() > MAX_PASSPHRASE_BYTES
        || p.chars().any(char::is_control)
    {
        return Err(BackupError::WeakPassphrase);
    }
    Ok(())
}

fn derive(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let n = std::num::NonZeroU32::new(iterations).ok_or(BackupError::Unsupported)?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        n,
        salt,
        passphrase.as_bytes(),
        &mut *key,
    );
    Ok(key)
}

fn aead_key(key: &[u8; 32]) -> Result<LessSafeKey, BackupError> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| BackupError::Internal)
}

/// Encrypt `contents` with a key derived from `passphrase` ([`ITERATIONS`]). Slow (PBKDF2): call
/// it on a blocking thread.
pub fn seal(contents: &BackupContents, passphrase: &str) -> Result<Vec<u8>, BackupError> {
    check_new_passphrase(passphrase)?;
    seal_with_iterations(contents, passphrase, ITERATIONS)
}

/// [`seal`] with another iteration count (tests; the reader accepts
/// `MIN_ITERATIONS..=MAX_ITERATIONS`). Checks the contents, not the passphrase's length.
pub fn seal_with_iterations(
    contents: &BackupContents,
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>, BackupError> {
    contents.check()?;
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(BackupError::Unsupported);
    }
    let salt: [u8; SALT_LEN] =
        bridge_security::rng::random_bytes().map_err(|_| BackupError::Internal)?;
    let nonce: [u8; NONCE_LEN] =
        bridge_security::rng::random_bytes().map_err(|_| BackupError::Internal)?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(FORMAT);
    header.push(KDF_PBKDF2_SHA256);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut body = Zeroizing::new(serde_json::to_vec(contents).map_err(|_| BackupError::Internal)?);
    if HEADER_LEN + body.len() + TAG_LEN > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    let key = derive(passphrase, &salt, iterations)?;
    let tag = aead_key(&key)?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header),
            &mut body[..],
        )
        .map_err(|_| BackupError::Internal)?;
    // `body` is ciphertext now: copying it out reveals nothing.
    let mut file = header;
    file.extend_from_slice(&body);
    file.extend_from_slice(tag.as_ref());
    Ok(file)
}

/// Decrypt and check a backup file. Slow (PBKDF2): call it on a blocking thread.
pub fn open(file: &[u8], passphrase: &str) -> Result<BackupContents, BackupError> {
    if file.len() > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    if file.len() < HEADER_LEN + TAG_LEN || &file[..8] != MAGIC {
        return Err(BackupError::NotABackup);
    }
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(BackupError::Decrypt);
    }
    let (header, sealed) = file.split_at(HEADER_LEN);
    let iterations = u32::from_be_bytes([header[10], header[11], header[12], header[13]]);
    if header[8] != FORMAT
        || header[9] != KDF_PBKDF2_SHA256
        || !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations)
    {
        return Err(BackupError::Unsupported);
    }
    let salt = &header[14..14 + SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&header[14 + SALT_LEN..HEADER_LEN]);
    let key = derive(passphrase, salt, iterations)?;
    let mut buf = Zeroizing::new(sealed.to_vec());
    let plain = aead_key(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header),
            &mut buf[..],
        )
        .map_err(|_| BackupError::Decrypt)?;
    let contents: BackupContents =
        serde_json::from_slice(plain).map_err(|_| BackupError::Malformed)?;
    contents.check()?;
    Ok(contents)
}

/// SHA-256 of a whole backup file: what the owner confirms before a restore, so the restore
/// uses exactly the file that was shown.
pub fn file_digest(file: &[u8]) -> [u8; 32] {
    bridge_security::rng::sha256(file)
}

/// Write a new backup file with access for the current user only (module docs). Fails if the
/// name exists. A file that could not be written in full, or whose access is not as intended
/// (Windows, checked after writing), is removed again.
pub fn write_new_private(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    if data.len() > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    if !path.is_absolute() {
        return Err(BackupError::Io("the path must be absolute".into()));
    }
    write_platform(path, data)
}

#[cfg(windows)]
fn write_platform(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    use std::io::Write;
    let mut f = match crate::acl::create_owner_only_file(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(BackupError::Exists),
        Err(e) => return Err(BackupError::Io(e.kind().to_string())),
    };
    let written = (|| -> Result<(), BackupError> {
        f.write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(|e| BackupError::Io(e.kind().to_string()))?;
        match crate::acl::is_owner_only(&f) {
            Ok(true) => Ok(()),
            Ok(false) => Err(BackupError::NotPrivate),
            Err(e) => Err(BackupError::Io(e.kind().to_string())),
        }
    })();
    drop(f);
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_platform(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    match crate::fsutil::write_new(path, data) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(BackupError::Exists),
        // Not removed here: this can't tell whether the name was ours. A partial file holds
        // only part of the ciphertext and never opens (its tag is missing).
        Err(e) => Err(BackupError::Io(e.kind().to_string())),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn write_platform(_: &Path, _: &[u8]) -> Result<(), BackupError> {
    Err(BackupError::Io("unsupported platform".into()))
}

/// Read a backup file: a regular file (not a link), at most [`MAX_FILE_BYTES`].
pub fn read_file(path: &Path) -> Result<Vec<u8>, BackupError> {
    if !path.is_absolute() {
        return Err(BackupError::Io("the path must be absolute".into()));
    }
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| BackupError::Io(e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(BackupError::Io("not a regular file".into()));
    }
    if meta.len() > MAX_FILE_BYTES as u64 {
        return Err(BackupError::TooLarge);
    }
    let f = std::fs::File::open(path).map_err(|e| BackupError::Io(e.kind().to_string()))?;
    let mut out = Vec::new();
    f.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| BackupError::Io(e.kind().to_string()))?;
    if out.len() > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rooms::{DbTlsRecord, ProfileRecord, SshKeyRecord};

    const PASS: &str = "correct horse battery staple";

    fn contents() -> BackupContents {
        BackupContents {
            format: 1,
            created_at: "2026-12-08T10:00:00Z".into(),
            bridge_id: "00000000-0000-4000-8000-000000000001".into(),
            profiles: vec![ProfileRecord {
                profile_id: "prof-1".into(),
                kind: "db".into(),
                env_label: "prod".into(),
                user: "ro".into(),
                host: "zqx-backup-host.example".into(),
                port: 3306,
                database: Some("shop".into()),
                tunnel: None,
                auth_method: "password".into(),
                key_id: None,
                read_only: true,
                registered_logs: vec![],
                db_tls: Some(DbTlsRecord {
                    anchor_der: vec![0x30, 3, 1, 2, 3],
                    server_name: None,
                }),
                db_channel_binding: None,
                sensitive_columns: Some(vec!["password".into()]),
                dialect: Some("mysql".into()),
                enabled: true,
                digest: [3; 32],
            }],
            ssh_keys: vec![SshKeyRecord {
                key_id: "key-1".into(),
                name: "deploy".into(),
                algorithm: "ssh-ed25519".into(),
                fingerprint: "SHA256:abc".into(),
                cipher: "aes256-ctr".into(),
                imported_at: "2026-12-01T00:00:00Z".into(),
                blob: b"-----BEGIN OPENSSH PRIVATE KEY-----zqxkeymarker".to_vec(),
            }],
        }
    }

    fn find(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn round_trip_and_nothing_in_clear() {
        let c = contents();
        let file = seal_with_iterations(&c, PASS, 1000).unwrap();
        assert_eq!(&file[..8], MAGIC);
        for marker in [
            &b"zqx-backup-host"[..],
            b"zqxkeymarker",
            b"password",
            b"prof-1",
        ] {
            assert!(
                !find(&file, marker),
                "{:?} in clear",
                String::from_utf8_lossy(marker)
            );
        }
        assert_eq!(open(&file, PASS).unwrap(), c);
        // Two files of the same contents differ (salt and nonce).
        assert_ne!(seal_with_iterations(&c, PASS, 1000).unwrap(), file);
    }

    #[test]
    fn wrong_passphrase_and_any_changed_byte_fail_alike() {
        let file = seal_with_iterations(&contents(), PASS, 1000).unwrap();
        assert_eq!(open(&file, "wrong passphrase!!"), Err(BackupError::Decrypt));
        assert_eq!(open(&file, ""), Err(BackupError::Decrypt));
        // Header fields are authenticated too (salt, nonce), and so is the body.
        for at in [20, HEADER_LEN - 1, HEADER_LEN, file.len() - 1] {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert_eq!(open(&bad, PASS), Err(BackupError::Decrypt), "byte {at}");
        }
        let mut other = file.clone();
        other[8] = 2;
        assert_eq!(open(&other, PASS), Err(BackupError::Unsupported));
        let mut other = file.clone();
        other[10..14].copy_from_slice(&(MAX_ITERATIONS + 1).to_be_bytes());
        assert_eq!(open(&other, PASS), Err(BackupError::Unsupported));
        assert_eq!(open(b"not a backup", PASS), Err(BackupError::NotABackup));
        assert_eq!(
            open(&file[..HEADER_LEN + 3], PASS),
            Err(BackupError::NotABackup)
        );
    }

    #[test]
    fn passphrase_and_contents_rules() {
        assert_eq!(seal(&contents(), "short"), Err(BackupError::WeakPassphrase));
        assert_eq!(
            check_new_passphrase("twelve chars"),
            Ok(()),
            "12 characters are enough"
        );
        assert_eq!(check_new_passphrase("열두글자의한국어암호입니다"), Ok(()));
        assert_eq!(
            check_new_passphrase("a\u{7}bcdefghijklmn"),
            Err(BackupError::WeakPassphrase)
        );
        let mut twice = contents();
        twice.profiles.push(twice.profiles[0].clone());
        assert_eq!(
            seal_with_iterations(&twice, PASS, 1000),
            Err(BackupError::Malformed)
        );
        let mut bad = contents();
        bad.ssh_keys[0].blob.clear();
        assert_eq!(
            seal_with_iterations(&bad, PASS, 1000),
            Err(BackupError::Malformed)
        );
        let mut format = contents();
        format.format = 2;
        assert_eq!(
            seal_with_iterations(&format, PASS, 1000),
            Err(BackupError::Malformed)
        );
    }

    /// The file is new, private and refused over an existing name.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn written_files_are_private_and_never_replace_anything() {
        let root = crate::test_support::TestRoot::new();
        let path = root.join("config.agtbak");
        let file = seal_with_iterations(&contents(), PASS, 1000).unwrap();
        write_new_private(&path, &file).unwrap();
        assert_eq!(read_file(&path).unwrap(), file);
        assert_eq!(write_new_private(&path, b"x"), Err(BackupError::Exists));
        assert_eq!(read_file(&path).unwrap(), file, "unchanged");
        #[cfg(windows)]
        {
            let f = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
            assert!(crate::acl::is_owner_only(&f).unwrap());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(write_new_private(std::path::Path::new("relative.agtbak"), b"x").is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
