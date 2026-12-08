//! Owner-made encrypted backups of the SSH/DB configuration (gap L5, request §2A "백업").
//!
//! The file format, what is and is not in a backup, and the file access rules are in
//! `bridge_storage::backup`. This module runs the three steps on a running Bridge:
//!
//! * [`create`]: a [`ChangeRequest::BackupCreate`] through the normal change pipeline (its
//!   audit entry `backupCreate` is committed first; refused during the emergency lock), then the
//!   encryption (PBKDF2 on a blocking thread) and a new owner-only file. If the file can't be
//!   written, the audit entry stays: it records that a backup was asked for.
//! * [`inspect`]: decrypt and check a file without changing anything; returns what it holds
//!   and the file's SHA-256, which the owner confirms for a restore.
//! * [`restore`]: the file must still have the confirmed SHA-256 (the bytes that were shown are
//!   the bytes that are restored), then a [`ChangeRequest::BackupRestore`] through the normal
//!   pipeline: **one forward commit** with an audit entry, a new generation, the anchor and
//!   rollback record updated as for any change. It only adds profiles and keys that are not
//!   here; it never writes the database, anchor or rollback record directly and never brings
//!   back devices, revocations, rooms, approval keys, trusted host keys or the lock state, so the
//!   rollback rules (`docs/design/storage-rollback-and-acl.md`) are untouched. Host keys of
//!   restored profiles must be approved on the PC again at the first connection.
//!
//! The passphrase lives in [`Zeroizing`] buffers only and is never logged. It is not stored.
//!
//! Entry points for the admin channel and the PC tools. Not wired to `agettalk-admin` yet (see
//! the gap audit L5 note).

use std::path::PathBuf;

use bridge_storage::backup::{self, BackupContents, BackupError, Zeroizing};

use super::{ChangeDone, ChangeError, ChangeOutcome, ChangeRequest};
use crate::BridgeHandle;

/// What a backup file holds, without any secret: shown before a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSummary {
    pub created_at: String,
    pub bridge_id: String,
    /// `(profile id, kind, env label)` of each profile.
    pub profiles: Vec<(String, String, String)>,
    /// `(key id, name, fingerprint)` of each key.
    pub ssh_keys: Vec<(String, String, String)>,
    /// SHA-256 of the whole file.
    pub file_digest: [u8; 32],
}

impl BackupSummary {
    fn of(contents: &BackupContents, file_digest: [u8; 32]) -> Self {
        Self {
            created_at: contents.created_at.clone(),
            bridge_id: contents.bridge_id.clone(),
            profiles: contents
                .profiles
                .iter()
                .map(|p| (p.profile_id.clone(), p.kind.clone(), p.env_label.clone()))
                .collect(),
            ssh_keys: contents
                .ssh_keys
                .iter()
                .map(|k| (k.key_id.clone(), k.name.clone(), k.fingerprint.clone()))
                .collect(),
            file_digest,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackupFailure {
    #[error(transparent)]
    File(#[from] BackupError),
    #[error(transparent)]
    Change(#[from] ChangeError),
    /// The file is not the one whose digest the owner confirmed.
    #[error("the backup file changed after it was checked")]
    DigestMismatch,
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, BackupFailure> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| BackupFailure::Change(ChangeError::Internal))
}

/// Make a new backup file at `path` (absolute, must not exist).
pub async fn create(
    bridge: &BridgeHandle,
    path: PathBuf,
    passphrase: Zeroizing<String>,
) -> Result<BackupSummary, BackupFailure> {
    backup::check_new_passphrase(&passphrase)?;
    if !path.is_absolute() {
        return Err(BackupError::Io("the path must be absolute".into()).into());
    }
    let done = bridge.config_change(ChangeRequest::BackupCreate).await?;
    let ChangeOutcome::BackupSnapshot(contents) = done.outcome else {
        return Err(ChangeError::Internal.into());
    };
    blocking(move || {
        let file = backup::seal(&contents, &passphrase)?;
        backup::write_new_private(&path, &file)?;
        Ok(BackupSummary::of(&contents, backup::file_digest(&file)))
    })
    .await?
}

/// Decrypt and check a backup file. Changes nothing.
pub async fn inspect(
    path: PathBuf,
    passphrase: Zeroizing<String>,
) -> Result<BackupSummary, BackupFailure> {
    blocking(move || {
        let file = backup::read_file(&path)?;
        let contents = backup::open(&file, &passphrase)?;
        Ok(BackupSummary::of(&contents, backup::file_digest(&file)))
    })
    .await?
}

/// Add what the backup file at `path` holds, if the file still has `expected_digest`.
pub async fn restore(
    bridge: &BridgeHandle,
    path: PathBuf,
    passphrase: Zeroizing<String>,
    expected_digest: [u8; 32],
) -> Result<ChangeDone, BackupFailure> {
    let contents = blocking(move || -> Result<BackupContents, BackupFailure> {
        let file = backup::read_file(&path)?;
        // Not secret: a plain comparison.
        if backup::file_digest(&file) != expected_digest {
            return Err(BackupFailure::DigestMismatch);
        }
        Ok(backup::open(&file, &passphrase)?)
    })
    .await??;
    Ok(bridge
        .config_change(ChangeRequest::BackupRestore(Box::new(contents)))
        .await?)
}
